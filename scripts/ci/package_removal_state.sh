# shellcheck shell=sh

syswarden_attest_state_root() {
    [ ! -L /var/lib/syswarden ] && [ -d /var/lib/syswarden ] || return 1
    case "$(stat -c '%u:%g:%a' /var/lib/syswarden)" in
        0:0:700|0:0:750|0:0:755) ;;
        *) return 1 ;;
    esac
}

syswarden_attest_marker_file() {
    syswarden_marker_path="$1"
    [ ! -L "${syswarden_marker_path}" ] && [ -f "${syswarden_marker_path}" ] || return 1
    [ "$(stat -c '%u:%g:%a:%h' "${syswarden_marker_path}")" = '0:0:600:1' ] || return 1
    [ "$(LC_ALL=C wc -c < "${syswarden_marker_path}" | tr -d '[:space:]')" = '39' ] || return 1
    printf 'SYSWARDEN_REMOVAL_V1\nstate=in-progress\n' | \
        cmp - "${syswarden_marker_path}" >/dev/null 2>&1
}

syswarden_attest_removal_marker() {
    syswarden_attest_state_root || return 1
    syswarden_attest_marker_file "$1"
}

syswarden_attest_removal_tombstone() {
    syswarden_attest_removal_marker /var/lib/syswarden/removal-in-progress-v1
}

syswarden_attest_deferred_purge_marker() {
    syswarden_attest_removal_marker /var/lib/syswarden/removed-awaiting-purge-v1
}

syswarden_attest_finalizing_marker() {
    [ ! -L /var/lib ] && [ -d /var/lib ] || return 1
    case "$(stat -c '%u:%g:%a' /var/lib)" in
        0:0:700|0:0:710|0:0:711|0:0:750|0:0:751|0:0:755) ;;
        *) return 1 ;;
    esac
    syswarden_attest_marker_file /var/lib/.syswarden-removal-finalizing-v1
}

syswarden_assert_product_binaries_absent() {
    for syswarden_binary in \
        /opt/syswarden/bin/syswarden-cli \
        /opt/syswarden/bin/syswarden-core \
        /opt/syswarden/bin/syswarden-tui; do
        syswarden_path_absent "${syswarden_binary}" || {
            printf 'Refusing removal finalization while a product binary remains: %s\n' "${syswarden_binary}" >&2
            return 1
        }
    done
}

syswarden_select_removal_barrier() {
    syswarden_active_tombstone=/var/lib/syswarden/removal-in-progress-v1
    syswarden_deferred_tombstone=/var/lib/syswarden/removed-awaiting-purge-v1
    syswarden_finalizing_tombstone=/var/lib/.syswarden-removal-finalizing-v1
    syswarden_barrier_count=0
    syswarden_active_barrier=
    syswarden_barrier_kind=
    syswarden_active_present=0
    syswarden_deferred_present=0
    syswarden_finalizing_present=0
    if ! syswarden_path_absent "${syswarden_active_tombstone}"; then
        syswarden_attest_removal_tombstone || {
            printf '%s\n' 'Refusing an ambiguous active package-removal barrier.' >&2
            return 1
        }
        syswarden_active_barrier=${syswarden_active_tombstone}
        syswarden_barrier_kind=active
        syswarden_active_present=1
        syswarden_barrier_count=$((syswarden_barrier_count + 1))
    fi
    if ! syswarden_path_absent "${syswarden_deferred_tombstone}"; then
        syswarden_attest_deferred_purge_marker || {
            printf '%s\n' 'Refusing an ambiguous deferred package-removal barrier.' >&2
            return 1
        }
        syswarden_active_barrier=${syswarden_deferred_tombstone}
        syswarden_barrier_kind=deferred
        syswarden_deferred_present=1
        syswarden_barrier_count=$((syswarden_barrier_count + 1))
    fi
    if ! syswarden_path_absent "${syswarden_finalizing_tombstone}"; then
        syswarden_attest_finalizing_marker || {
            printf '%s\n' 'Refusing an ambiguous final package-removal barrier.' >&2
            return 1
        }
        syswarden_active_barrier=${syswarden_finalizing_tombstone}
        syswarden_barrier_kind=finalizing
        syswarden_finalizing_present=1
        syswarden_barrier_count=$((syswarden_barrier_count + 1))
    fi
    [ "${syswarden_barrier_count}" -eq 0 ] && return 2
    if [ "${syswarden_finalizing_present}" -eq 0 ] && \
       [ "${syswarden_active_present}" -eq 1 ] && \
       [ "${syswarden_deferred_present}" -eq 1 ]; then
        syswarden_refuse_mounted_path_tree /var/lib/syswarden || return 1
        syswarden_attest_removal_tombstone || return 1
        syswarden_attest_deferred_purge_marker || return 1
        rm -f -- "${syswarden_deferred_tombstone}" || return 1
        sync || return 1
        syswarden_path_absent "${syswarden_deferred_tombstone}" || return 1
        syswarden_attest_removal_tombstone || return 1
        syswarden_active_barrier=${syswarden_active_tombstone}
        syswarden_barrier_kind=active
        syswarden_barrier_count=1
    fi
    if [ "${syswarden_deferred_present}" -eq 0 ] && \
       [ "${syswarden_active_present}" -eq 1 ] && \
       [ "${syswarden_finalizing_present}" -eq 1 ]; then
        syswarden_refuse_mounted_path_tree /var/lib/syswarden || return 1
        syswarden_attest_removal_tombstone || return 1
        syswarden_attest_finalizing_marker || return 1
        rm -f -- "${syswarden_finalizing_tombstone}" || return 1
        sync || return 1
        syswarden_path_absent "${syswarden_finalizing_tombstone}" || return 1
        syswarden_attest_removal_tombstone || return 1
        syswarden_active_barrier=${syswarden_active_tombstone}
        syswarden_barrier_kind=active
        syswarden_barrier_count=1
    fi
    [ "${syswarden_barrier_count}" -eq 1 ] || {
        printf '%s\n' 'Refusing simultaneous package-removal barriers.' >&2
        return 1
    }
}

syswarden_transition_to_deferred_purge() {
    syswarden_active_tombstone=/var/lib/syswarden/removal-in-progress-v1
    syswarden_deferred_tombstone=/var/lib/syswarden/removed-awaiting-purge-v1
    syswarden_assert_product_binaries_absent || return 1
    syswarden_select_removal_barrier || return 1
    [ "${syswarden_barrier_kind}" = deferred ] && return 0
    [ "${syswarden_barrier_kind}" = active ] || return 1
    syswarden_path_absent "${syswarden_deferred_tombstone}" || return 1
    syswarden_refuse_mounted_path_tree /var/lib/syswarden || return 1
    syswarden_state_identity="$(stat -c '%d:%i' /var/lib/syswarden)" || return 1
    mv -- "${syswarden_active_tombstone}" "${syswarden_deferred_tombstone}" || return 1
    sync || return 1
    [ "$(stat -c '%d:%i' /var/lib/syswarden)" = "${syswarden_state_identity}" ] || return 1
    syswarden_path_absent "${syswarden_active_tombstone}" || return 1
    syswarden_attest_deferred_purge_marker
}

syswarden_empty_removal_state() {
    syswarden_state_root=/var/lib/syswarden
    syswarden_attest_removal_marker "${syswarden_active_barrier}" || return 1
    syswarden_refuse_mounted_path_tree "${syswarden_state_root}" || return 1
    for syswarden_state_entry in \
        "${syswarden_state_root}"/* \
        "${syswarden_state_root}"/.[!.]* \
        "${syswarden_state_root}"/..?*; do
        syswarden_path_absent "${syswarden_state_entry}" && continue
        [ "${syswarden_state_entry}" = "${syswarden_active_barrier}" ] && continue
        printf '%s\n' 'Refusing finalization while unretired state remains. Preserve the removal evidence and complete verified file retirement.' >&2
        return 1
    done
    syswarden_attest_removal_marker "${syswarden_active_barrier}" || return 1
    syswarden_state_count=0
    for syswarden_state_entry in \
        "${syswarden_state_root}"/* \
        "${syswarden_state_root}"/.[!.]* \
        "${syswarden_state_root}"/..?*; do
        syswarden_path_absent "${syswarden_state_entry}" && continue
        [ "${syswarden_state_entry}" = "${syswarden_active_barrier}" ] || return 1
        syswarden_state_count=$((syswarden_state_count + 1))
    done
    [ "${syswarden_state_count}" -eq 1 ]
}

# Reviewed configuration decisions survive native binary removal. These
# records grant only retention at original paths, never deletion authority.
syswarden_operator_retention_record_has_path() (
    retention_record="$1"
    retention_target="$2"
    [ ! -L "${retention_record}" ] && [ -f "${retention_record}" ] || exit 1
    case "$(stat -c '%u:%g:%a:%h' "${retention_record}")" in 0:0:600:1) ;; *) exit 1 ;; esac
    retention_size=$(stat -c '%s' "${retention_record}") || exit 1
    [ "${retention_size}" -gt 0 ] && [ "${retention_size}" -le 65536 ] || exit 1
    retention_identity=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "${retention_record}") || exit 1
    exec 3<"${retention_record}" || exit 1
    [ "$(stat -Lc '%d:%i:%u:%g:%a:%h:%s:%y:%z' /proc/self/fd/3)" = "${retention_identity}" ] || exit 1
    retention_hash=$(sha256sum /proc/self/fd/3) || exit 1
    retention_hash=${retention_hash%% *}
    [ "${retention_record##*/}" = "${retention_hash}.retention" ] || exit 1
    retention_last=$(tail -c 1 /proc/self/fd/3) || exit 1
    [ -z "${retention_last}" ] || exit 1
    LC_ALL=C awk -F '\t' -v target="${retention_target}" '
        function bounded(value, maximum) {
            return value ~ /^(0|[1-9][0-9]*)$/ &&
                (length(value) < length(maximum) ||
                (length(value) == length(maximum) && "x" value <= "x" maximum))
        }
        NR == 1 { if ($0 != "SYSWARDEN_OPERATOR_CONFIGURATION_RETENTION_V1") bad = 1; next }
        NR == 2 { if ($0 != "explicit-operator-retention-at-original-paths") bad = 1; next }
        {
            path = $2
            prefix = "/etc/syswarden/config/modules/"
            name = substr(path, length(prefix) + 1)
            allowed = path == "/etc/syswarden/config/config.toml" ||
                (index(path, prefix) == 1 && length(name) >= 6 && length(name) <= 128 &&
                name ~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*[.]toml$/)
            if (NF != 13 || $1 != "file" || !allowed || NR > 130 ||
                (previous != "" && "x" previous >= "x" path) ||
                !bounded($3, "18446744073709551615") || !bounded($4, "18446744073709551615") || $4 == "0" ||
                ($5 != "33152" && $5 != "33184") || $6 != "0" || $7 != "0" ||
                !bounded($8, "262144") || !bounded($9, "9223372036854775807") ||
                !bounded($10, "999999999") || !bounded($11, "9223372036854775807") ||
                !bounded($12, "999999999") || length($13) != 64 || $13 !~ /^[0-9a-f]+$/) bad = 1
            previous = path
            if (path == target) found = 1
        }
        END { if (bad || NR < 3) exit 1; if (!found) exit 2 }
    ' /proc/self/fd/3
    retention_status=$?
    [ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "${retention_record}")" = "${retention_identity}" ] || exit 1
    [ "$(stat -Lc '%d:%i:%u:%g:%a:%h:%s:%y:%z' /proc/self/fd/3)" = "${retention_identity}" ] || exit 1
    exit "${retention_status}"
)

syswarden_operator_configuration_retained() (
    case "$1" in
        /etc/syswarden/config/modules/99-user.toml|/etc/syswarden/ssh-policy.json|/etc/syswarden/ssh-access-controller-v1.json|/etc/syswarden/ssh-restoration-access-controller-v1.json) exit 0 ;;
    esac
    retention_directory=/var/backups/syswarden-retired-v1/operator-configuration
    retention_seen=0
    retention_found=0
    for retention_parent in /var/backups /var/backups/syswarden-retired-v1 "${retention_directory}"; do
        syswarden_path_absent "${retention_parent}" && exit 1
        syswarden_attest_dedicated_root "${retention_parent}" || exit 1
        syswarden_refuse_mounted_path_tree "${retention_parent}" || exit 1
        if [ "${retention_parent}" != /var/backups ]; then
            [ "$(stat -c '%a' "${retention_parent}")" = 700 ] || exit 1
        fi
    done
    retention_directory_identity=$(stat -c '%d:%i:%u:%g:%a:%y:%z' "${retention_directory}") || exit 1
    for retention_record in "${retention_directory}"/* "${retention_directory}"/.[!.]* "${retention_directory}"/..?*; do
        syswarden_path_absent "${retention_record}" && continue
        retention_seen=$((retention_seen + 1))
        [ "${retention_seen}" -le 128 ] || exit 1
        retention_status=0
        syswarden_operator_retention_record_has_path "${retention_record}" "$1" || retention_status=$?
        case "${retention_status}" in 0) retention_found=1 ;; 2) ;; *) exit 1 ;; esac
    done
    [ "$(stat -c '%d:%i:%u:%g:%a:%y:%z' "${retention_directory}")" = "${retention_directory_identity}" ] || exit 1
    [ "${retention_found}" -eq 1 ]
)

# The documented operator module and explicitly reviewed additional files are
# retained. Neither gives deletion authority over adjacent or unknown entries.
# Subshells keep recursive inventory variables local on every supported shell.
syswarden_attest_retained_config_tree() (
    config_path="$1"
    config_logical="$2"
    syswarden_path_absent "${config_path}" && exit 0
    syswarden_attest_dedicated_root "${config_path}" || exit 1
    syswarden_refuse_mounted_path_tree "${config_path}" || exit 1
    for config_entry in "${config_path}"/* "${config_path}"/.[!.]* "${config_path}"/..?*; do
        syswarden_path_absent "${config_entry}" && continue
        config_name=${config_entry##*/}
        case "${config_logical}/${config_name}" in
            /etc/syswarden/config|/etc/syswarden/lists|/etc/syswarden/tls|/etc/syswarden/config/modules)
                syswarden_attest_retained_config_tree "${config_entry}" "${config_logical}/${config_name}" || exit 1 ;;
            *)
                if ! syswarden_operator_configuration_retained "${config_logical}/${config_name}"; then
                    printf 'Unretired configuration entry remains: %s\n' "${config_entry}" >&2
                    exit 1
                fi
                [ ! -L "${config_entry}" ] && [ -f "${config_entry}" ] || exit 1
                case "${config_logical}/${config_name}" in
                    /etc/syswarden/ssh-policy.json|/etc/syswarden/ssh-access-controller-v1.json|/etc/syswarden/ssh-restoration-access-controller-v1.json)
                        [ "$(stat -c '%a' "${config_entry}")" = 600 ] || exit 1 ;;
                esac
                case "$(stat -c '%u:%g:%a:%h' "${config_entry}")" in
                    0:0:600:1|0:0:640:1) ;;
                    *) exit 1 ;;
                esac ;;
        esac
    done
)

syswarden_finalize_retained_config_tree() (
    config_path="$1"
    config_logical="$2"
    syswarden_path_absent "${config_path}" && exit 0
    syswarden_attest_retained_config_tree "${config_path}" "${config_logical}" || exit 1
    config_identity=$(stat -c '%d:%i:%u:%g:%a' "${config_path}") || exit 1
    for config_entry in "${config_path}"/* "${config_path}"/.[!.]* "${config_path}"/..?*; do
        syswarden_path_absent "${config_entry}" && continue
        config_name=${config_entry##*/}
        if ! syswarden_operator_configuration_retained "${config_logical}/${config_name}"; then
            syswarden_finalize_retained_config_tree "${config_entry}" "${config_logical}/${config_name}" || exit 1
        fi
    done
    syswarden_attest_retained_config_tree "${config_path}" "${config_logical}" || exit 1
    [ "$(stat -c '%d:%i:%u:%g:%a' "${config_path}")" = "${config_identity}" ] || exit 1
    for config_entry in "${config_path}"/* "${config_path}"/.[!.]* "${config_path}"/..?*; do
        syswarden_path_absent "${config_entry}" || exit 0
    done
    # rmdir cannot remove or follow a concurrent file, link or nonempty tree.
    rmdir -- "${config_path}" || exit 1
    sync || exit 1
    syswarden_path_absent "${config_path}"
)

syswarden_assert_retained_operator_configuration() (
    syswarden_path_absent /etc/syswarden && exit 0
    syswarden_attest_retained_config_tree /etc/syswarden /etc/syswarden || exit 1
    syswarden_assert_nonempty_retained_config_tree /etc/syswarden
)

syswarden_assert_nonempty_retained_config_tree() (
    config_path="$1"
    config_count=0
    for config_entry in "${config_path}"/* "${config_path}"/.[!.]* "${config_path}"/..?*; do
        syswarden_path_absent "${config_entry}" && continue
        case "${config_entry}" in
            /etc/syswarden/config|/etc/syswarden/config/modules)
                syswarden_assert_nonempty_retained_config_tree "${config_entry}" || exit 1 ;;
            *) syswarden_operator_configuration_retained "${config_entry}" || exit 1 ;;
        esac
        config_count=$((config_count + 1))
    done
    [ "${config_count}" -gt 0 ]
)

syswarden_finalize_retained_operator_configuration() {
    syswarden_attest_retained_config_tree /etc/syswarden /etc/syswarden || return 1
    syswarden_finalize_retained_config_tree /etc/syswarden /etc/syswarden || return 1
    syswarden_assert_retained_operator_configuration
}

# The package manager or the original runtime owner already retired these
# names. A later hook can only observe them, including during a deferred purge.
# APK passes the removed version as its first post-deinstall argument. The
# Debian action words and RPM instance counts cannot enter this branch.
syswarden_native_postremove_version=${1:-}

syswarden_apk_private_record_hash() (
    record="$1"
    [ ! -L "${record}" ] && [ -f "${record}" ] || exit 1
    [ "$(stat -c '%u:%g:%a:%h' "${record}")" = '0:0:600:1' ] || exit 1
    size=$(stat -c '%s' "${record}") || exit 1
    [ "${size}" -gt 0 ] && [ "${size}" -le "$2" ] || exit 1
    before=$(stat -c '%d:%i:%f:%u:%g:%h:%s:%y:%z' "${record}") || exit 1
    exec 3<"${record}" || exit 1
    [ "$(stat -Lc '%d:%i:%f:%u:%g:%h:%s:%y:%z' /proc/self/fd/3)" = "${before}" ] || exit 1
    digest=$(head -c "$(($2 + 1))" /proc/self/fd/3 | sha256sum) || exit 1
    [ "$(stat -Lc '%d:%i:%f:%u:%g:%h:%s:%y:%z' /proc/self/fd/3)" = "${before}" ] || exit 1
    [ "$(stat -c '%d:%i:%f:%u:%g:%h:%s:%y:%z' "${record}")" = "${before}" ] || exit 1
    printf '%s\n' "${digest%% *}"
)

syswarden_apk_alias_rows() (
    for directory in / /usr /usr/local /usr/local/bin; do
        [ ! -L "${directory}" ] && [ -d "${directory}" ] || exit 1
        row=$(stat -c '%d:%i:%f:%u:%g' "${directory}") || exit 1
        printf 'parent %s\n' "${row}"
    done
    for alias_path in /usr/local/bin/syswarden /usr/local/bin/syswarden-tui; do
        if syswarden_path_absent "${alias_path}"; then
            printf '%s\n' absent
            continue
        fi
        tuple='%d:%i:%f:%u:%g:%h:%s:%y:%z'
        before=$(stat -c "${tuple}" "${alias_path}") || exit 1
        if [ -L "${alias_path}" ]; then
            bytes=$(readlink -n "${alias_path}" | sha256sum) || exit 1
        elif [ -f "${alias_path}" ]; then
            size=$(stat -c '%s' "${alias_path}") || exit 1
            [ "${size}" -le 1048576 ] || exit 1
            exec 4<"${alias_path}" || exit 1
            [ "$(stat -Lc "${tuple}" /proc/self/fd/4)" = "${before}" ] || exit 1
            bytes=$(head -c 1048577 /proc/self/fd/4 | sha256sum) || exit 1
            [ "$(stat -Lc "${tuple}" /proc/self/fd/4)" = "${before}" ] || exit 1
            exec 4<&-
        else
            exit 1
        fi
        [ "$(stat -c "${tuple}" "${alias_path}")" = "${before}" ] || exit 1
        printf 'present %s %s\n' "${before}" "${bytes%% *}"
    done
)

syswarden_apk_postremove_aliases() (
    export TZ=UTC0 LC_ALL=C
    lifecycle=/var/backups/syswarden-apk-launchers-v1
    transitions=/var/backups/syswarden-apk-transitions-v1
    private=/var/backups/syswarden-retired-v1
    missing=0
    if syswarden_path_absent /usr/local/bin/syswarden && syswarden_path_absent /usr/local/bin/syswarden-tui; then
        missing=1
    fi
    # A fresh package without a direct execution has no historical decision.
    if syswarden_path_absent "${lifecycle}/current.json"; then [ "${missing}" = 1 ]; exit; fi
    for directory in /var /var/backups "${lifecycle}"; do
        [ ! -L "${directory}" ] && [ -d "${directory}" ] || exit 1
        case "$(stat -c '%u:%g:%a' "${directory}")" in 0:0:700|0:0:750|0:0:755) ;; *) exit 1 ;; esac
    done
    [ "$(stat -c '%a' "${lifecycle}")" = 700 ] || exit 1
    current=$(syswarden_apk_private_record_hash "${lifecycle}/current.json" 4096) || exit 1
    ref=$(head -c 4097 "${lifecycle}/current.json") || exit 1
    control=$(printf '%s\n' "${ref}" | sha256sum) || exit 1
    [ "${control%% *}" = "${current}" ] || exit 1
    case "${ref}" in
        *'"kind":"fresh",'*) kind=fresh ;;
        *'"kind":"execution",'*) kind=execution ;;
        *) exit 1 ;;
    esac
    plan=$(printf '%s\n' "${ref}" | sed -n 's/.*"plan_sha256":"\([0-9a-f]\{64\}\)".*/\1/p') || exit 1
    receipt=$(printf '%s\n' "${ref}" | sed -n 's/.*"receipt_sha256":"\([0-9a-f]\{64\}\)".*/\1/p') || exit 1
    [ "${#plan}" = 64 ] && [ "${#receipt}" = 64 ] || exit 1
    expected=$(printf '{"schema":"syswarden-apk-fresh-launchers/v1","kind":"%s","plan_sha256":"%s","receipt_sha256":"%s"}' "${kind}" "${plan}" "${receipt}")
    [ "${ref}" = "${expected}" ] || exit 1
    if [ "${kind}" = fresh ]; then [ "${missing}" = 1 ]; exit; fi
    execdir="${transitions}/execution-${plan}"
    for directory in "${private}" "${transitions}" "${execdir}"; do
        [ ! -L "${directory}" ] && [ -d "${directory}" ] && [ "$(stat -c '%u:%g:%a' "${directory}")" = '0:0:700' ] || exit 1
    done
    witness="${private}/apk-launchers-${plan}-${receipt}.retention"
    if syswarden_path_absent "${witness}"; then [ "${missing}" = 1 ]; exit; fi
    held=$(syswarden_apk_private_record_hash "${witness}" 8192) || exit 1
    [ "$(syswarden_apk_private_record_hash "${execdir}/execution-plan.json" 1048576)" = "${plan}" ] || exit 1
    [ "$(syswarden_apk_private_record_hash "${execdir}/launcher-custody.json" 1048576)" = "${receipt}" ] || exit 1
    closed=$(syswarden_apk_private_record_hash "${execdir}/terminal-closed.json" 4096) || exit 1
    retired=$(syswarden_apk_private_record_hash "${execdir}/launcher-retirement.json" 4096) || exit 1
    set -- "${lifecycle}/current.json" "${execdir}/execution-plan.json" "${execdir}/launcher-custody.json" \
        "${execdir}/terminal-closed.json" "${execdir}/launcher-retirement.json"
    records=$(stat -c '%d:%i:%f:%u:%g:%h:%s:%y:%z' "$@") || exit 1
    rows=$(syswarden_apk_alias_rows) || exit 1
    live=$(printf '%s\n' SYSWARDEN_APK_RETAINED_LAUNCHERS_V1 "${plan}" "${receipt}" "${closed}" "${retired}" "${records}" "${rows}" | sha256sum) || exit 1
    [ "${live%% *}" = "${held}" ] || exit 1
    again=$(syswarden_apk_alias_rows) || exit 1
    [ "${again}" = "${rows}" ] &&
        [ "$(stat -c '%d:%i:%f:%u:%g:%h:%s:%y:%z' "$@")" = "${records}" ] &&
        [ "$(syswarden_apk_private_record_hash "${witness}" 8192)" = "${held}" ] &&
        [ "$(syswarden_apk_private_record_hash "${lifecycle}/current.json" 4096)" = "${current}" ] &&
        [ "$(syswarden_apk_private_record_hash "${execdir}/terminal-closed.json" 4096)" = "${closed}" ] &&
        [ "$(syswarden_apk_private_record_hash "${execdir}/launcher-retirement.json" 4096)" = "${retired}" ]
)

syswarden_assert_retired_runtime_paths() {
    set -- /usr/local/bin/syswarden /usr/local/bin/syswarden-tui /run/syswarden.sock /run/syswarden-control.sock
    case "${syswarden_native_postremove_version:-}" in
        5.[0-9][0-9].[0-9]*-r0)
            if [ -f /etc/alpine-release ] && printf '%s\n' "${syswarden_native_postremove_version}" | grep -Eq '^5\.[0-9]{2}\.(0|[1-9][0-9]*)-r0$'; then
                syswarden_apk_postremove_aliases || {
                    printf '%s\n' 'Preserving APK launchers whose original retirement evidence is incomplete or changed.' >&2
                    return 1
                }
                set -- /run/syswarden.sock /run/syswarden-control.sock
            fi ;;
    esac
    for syswarden_retired_name do
        syswarden_path_absent "${syswarden_retired_name}" || {
            printf 'Preserving a launcher or socket remaining after retirement: %s\n' "${syswarden_retired_name}" >&2
            return 1
        }
    done
}

syswarden_assert_external_removal_terminal() {
    syswarden_assert_product_binaries_absent || return 1
    syswarden_assert_retained_operator_configuration || return 1
    syswarden_assert_retired_runtime_paths || return 1
    for syswarden_terminal_path in \
        /opt/syswarden \
        /var/log/syswarden \
        /usr/share/bash-completion/completions/syswarden; do
        syswarden_path_absent "${syswarden_terminal_path}" || return 1
    done
}

syswarden_state_root_is_empty() {
    syswarden_attest_state_root || return 1
    syswarden_state_count=0
    for syswarden_state_entry in \
        /var/lib/syswarden/* \
        /var/lib/syswarden/.[!.]* \
        /var/lib/syswarden/..?*; do
        syswarden_path_absent "${syswarden_state_entry}" && continue
        syswarden_state_count=$((syswarden_state_count + 1))
    done
    [ "${syswarden_state_count}" -eq 0 ]
}

syswarden_finalize_removal_state_root() {
    syswarden_finalizing_barrier=/var/lib/.syswarden-removal-finalizing-v1
    syswarden_assert_external_removal_terminal || return 1
    syswarden_attest_removal_marker "${syswarden_active_barrier}" || return 1
    syswarden_empty_removal_state || return 1
    syswarden_refuse_mounted_path_tree /var/lib/syswarden || return 1
    syswarden_state_identity="$(stat -c '%d:%i' /var/lib/syswarden)" || return 1
    syswarden_path_absent "${syswarden_finalizing_barrier}" || return 1
    mv -- "${syswarden_active_barrier}" "${syswarden_finalizing_barrier}" || return 1
    syswarden_active_barrier=${syswarden_finalizing_barrier}
    sync || return 1
    syswarden_attest_finalizing_marker || return 1
    syswarden_state_root_is_empty || return 1
    [ "$(stat -c '%d:%i' /var/lib/syswarden)" = "${syswarden_state_identity}" ] || return 1
    rmdir -- /var/lib/syswarden || return 1
    syswarden_path_absent /var/lib/syswarden || return 1
    sync || return 1
    syswarden_attest_finalizing_marker || return 1
    rm -f -- "${syswarden_finalizing_barrier}" || return 1
    sync || return 1
    syswarden_path_absent "${syswarden_active_barrier}" || return 1
}

syswarden_resume_external_finalization() {
    syswarden_finalizing_barrier=/var/lib/.syswarden-removal-finalizing-v1
    syswarden_assert_external_removal_terminal || return 1
    syswarden_attest_finalizing_marker || return 1
    if ! syswarden_path_absent /var/lib/syswarden; then
        syswarden_refuse_mounted_path_tree /var/lib/syswarden || return 1
        syswarden_state_root_is_empty || return 1
        rmdir -- /var/lib/syswarden || return 1
        syswarden_path_absent /var/lib/syswarden || return 1
        sync || return 1
    fi
    syswarden_attest_finalizing_marker || return 1
    rm -f -- "${syswarden_finalizing_barrier}" || return 1
    sync || return 1
    syswarden_path_absent "${syswarden_finalizing_barrier}"
}

syswarden_resume_unmarked_terminal_state() {
    syswarden_assert_external_removal_terminal || return 1
    syswarden_path_absent /var/lib/syswarden && return 0
    syswarden_refuse_mounted_path_tree /var/lib/syswarden || return 1
    syswarden_state_root_is_empty || return 1
    syswarden_state_identity="$(stat -c '%d:%i' /var/lib/syswarden)" || return 1
    syswarden_state_root_is_empty || return 1
    [ "$(stat -c '%d:%i' /var/lib/syswarden)" = "${syswarden_state_identity}" ] || return 1
    rmdir -- /var/lib/syswarden || return 1
    sync || return 1
    syswarden_path_absent /var/lib/syswarden
}
