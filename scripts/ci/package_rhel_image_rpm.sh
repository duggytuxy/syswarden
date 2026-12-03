#!/bin/bash
# Assemble the optional v4.10.4 RHEL image RPM from the already checked AMD64 payload.
set -euo pipefail
umask 077
if [[ $# != 4 || ${4} != 4.10.4 || ! ${SOURCE_DATE_EPOCH:-} =~ ^[0-9]+$ ]]; then
    echo 'Expected the validated AMD64 stage, a new workspace, a new RPM path and version 4.10.4.' >&2
    exit 2
fi
source_root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
shared=$(realpath -e -- "$1")
workspace=$(realpath -m -- "$2")
output=$(realpath -m -- "$3")
VERSION=$4
[[ ! -e $2 && ! -L $2 && ! -e $3 && ! -L $3 ]]
[[ $(basename -- "$output") == "syswarden-${VERSION}-1.rhelpo.x86_64.rpm" ]]
mkdir -m 0700 -- "$workspace"
RHEL_PROFILE_STAGING="$workspace/staging"
RHEL_PROFILE_RPM_SCRIPTS="$workspace/rpm-scripts"
RHEL_PROFILE_ASSETS="$workspace/assets"
RHEL_PROFILE_RPM_CHANGELOG="$workspace/rpm-changelog"
mkdir -m 0755 -- "$RHEL_PROFILE_STAGING"
mkdir -m 0700 -- "$RHEL_PROFILE_RPM_SCRIPTS" "$RHEL_PROFILE_ASSETS"

# Select the shared files in the frozen image profile. Its verifier also checks
# the complete final RPM inventory, native metadata and original scriptlets.
shared_files=(
    opt/syswarden/bin/syswarden-cli opt/syswarden/bin/syswarden-core
    opt/syswarden/bin/syswarden-tui opt/syswarden/signatures.json
    usr/local/bin/syswarden usr/local/bin/syswarden-tui
    usr/share/bash-completion/completions/syswarden
    usr/share/doc/syswarden/GEOIP-DATA-LICENSE.txt usr/share/doc/syswarden/LICENSE.txt
    usr/lib/systemd/system/syswarden-firewall.service.d/10-syswarden-wireguard-ordering.conf
)
(
    cd -- "$shared"
    cp -a --parents -- "${shared_files[@]}" "$RHEL_PROFILE_STAGING/"
)
python3 -B "$source_root/extensions/rhel-package-owned/stage.py" \
    --enable-rhel-package-owned-profile --shared-base-payload "$RHEL_PROFILE_STAGING" \
    --output "$workspace/extension"
cp -a -- "$workspace/extension/payload/." "$RHEL_PROFILE_STAGING/"
for phase in pre-install post-install pre-uninstall post-uninstall; do
    script="$workspace/extension/rpm-scriptlets/$phase.sh"
    [[ -f $script && ! -L $script ]]
    LC_ALL=C sed 's/%/%%/g' -- "$script" > "$RHEL_PROFILE_RPM_SCRIPTS/$phase.sh"
    chmod 0755 -- "$RHEL_PROFILE_RPM_SCRIPTS/$phase.sh"
done
changelog_date=$(LC_ALL=C date -u -d "@$SOURCE_DATE_EPOCH" '+%a %b %d %Y')
printf '* %s SysWarden Engineering - %s-1.rhelpo\n- Package created with FPM\n' \
    "$changelog_date" "$VERSION" > "$RHEL_PROFILE_RPM_CHANGELOG"
find "$workspace" -depth -exec touch -h -d "@$SOURCE_DATE_EPOCH" -- {} +
umask 022
fpm -s dir -t rpm \
  -n syswarden \
  -v "${VERSION}" \
  --iteration 1.rhelpo \
  -p "${RHEL_PROFILE_ASSETS}/syswarden-${VERSION}-1.rhelpo.x86_64.rpm" \
  --vendor "SysWarden Security" \
  --maintainer "SysWarden Engineering" \
  --description "SysWarden package-owned runtime profile for RHEL images" \
  --url "https://github.com/duggytuxy/syswarden" \
  --license "GPL-3.0-or-later" \
  --architecture x86_64 \
  --source-date-epoch-default "${SOURCE_DATE_EPOCH}" \
  --rpm-changelog "${RHEL_PROFILE_RPM_CHANGELOG}" \
  --rpm-digest sha256 \
  --rpm-rpmbuild-define "_build_id_links none" \
  --rpm-rpmbuild-define "_binary_filedigest_algorithm 8" \
  --rpm-rpmbuild-define "_source_filedigest_algorithm 8" \
  --rpm-rpmbuild-define "use_source_date_epoch_as_buildtime 1" \
  --rpm-rpmbuild-define "clamp_mtime_to_source_date_epoch 1" \
  --rpm-rpmbuild-define "_buildhost syswarden-build.invalid" \
  -d "nftables" -d "systemd" -d "ipset" -d "curl" -d "wget" -d "rsyslog" -d "cronie" -d "bash-completion" \
  -d "wireguard-tools" -d "jq" -d "checkpolicy" -d "policycoreutils-python-utils" \
  -d "dnf-automatic" -d "procps-ng" -d "e2fsprogs" \
  --before-install "${RHEL_PROFILE_RPM_SCRIPTS}/pre-install.sh" \
  --after-install "${RHEL_PROFILE_RPM_SCRIPTS}/post-install.sh" \
  --before-remove "${RHEL_PROFILE_RPM_SCRIPTS}/pre-uninstall.sh" \
  --after-remove "${RHEL_PROFILE_RPM_SCRIPTS}/post-uninstall.sh" \
  --directories /etc/syswarden \
  --directories /etc/syswarden/config \
  --directories /etc/syswarden/config/modules \
  --directories /etc/syswarden/lists \
  --directories /etc/syswarden/tls \
  --directories /var/lib/syswarden \
  --directories /var/lib/syswarden/ui \
  --directories /var/log/syswarden \
  --directories /usr/lib/systemd/system/syswarden-firewall.service.d \
  --rpm-attr "0755,root,root:/usr/lib/systemd/system/syswarden-firewall.service.d" \
  --rpm-attr "0750,root,root:/etc/syswarden" \
  --rpm-attr "0750,root,root:/etc/syswarden/config" \
  --rpm-attr "0750,root,root:/etc/syswarden/config/modules" \
  --rpm-attr "0750,root,root:/etc/syswarden/lists" \
  --rpm-attr "0750,root,root:/etc/syswarden/tls" \
  --rpm-attr "0750,root,root:/var/lib/syswarden" \
  --rpm-attr "0750,root,root:/var/lib/syswarden/ui" \
  --rpm-attr "0750,root,root:/var/log/syswarden" \
  --rpm-attr "0755,root,root:/usr/share/doc/syswarden" \
  --directories /usr/share/doc/syswarden \
  -C "${RHEL_PROFILE_STAGING}" .
profile="$RHEL_PROFILE_ASSETS/syswarden-${VERSION}-1.rhelpo.x86_64.rpm"
read -r digest _ < <(sha256sum -- "$profile")
python3 -B "$source_root/extensions/rhel-package-owned/verify-rpm.py" --rpm "$profile" --sha256 "$digest"
for member in opt/syswarden/bin/syswarden-cli opt/syswarden/bin/syswarden-core \
    opt/syswarden/bin/syswarden-tui opt/syswarden/signatures.json; do
    rpm2cpio "$profile" | cpio --quiet --extract --to-stdout "./$member" | cmp -s -- "$shared/$member" -
done
# Publish only the validated artifact, without replacing an earlier result.
ln -- "$profile" "$output"
unlink -- "$profile"
