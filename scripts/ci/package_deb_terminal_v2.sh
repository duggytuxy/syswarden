# Executed only from the authenticated signed-prerm body, with fixed descriptors
# from its issuer. No public maintainer arguments select a terminal operation.
syswarden_deb_terminal_move() (
    /usr/bin/perl - "$@" <<'SYSWARDEN_DEB_TERMINAL_MOVE'
use strict;
use warnings;
use Fcntl qw(:mode);
use Errno qw(ENOENT);
my @paths = qw(/ /etc /opt /var /var/lib /var/log /opt/syswarden /opt/syswarden/bin
               /var/log/syswarden /etc/syswarden /etc/syswarden/config
               /etc/syswarden/config/modules /etc/syswarden/lists /etc/syswarden/tls /var/lib/syswarden);
my %fd;
@fd{@paths} = (7 .. 6 + @paths);
my ($op, $dir) = @ARGV;
sub named {
    my ($where) = @_;
    my @s = lstat($where);
    return @s if @s;
    return if $! == ENOENT;
    die "Cannot inspect terminal path: $!\n";
}
sub matches {
    my ($descriptor, $name) = @_;
    my @expected = stat("/proc/self/fd/$descriptor");
    my @found = named($name);
    return @expected && @found && $expected[0] == $found[0] && $expected[1] == $found[1]
        && $expected[2] == $found[2] && $expected[4] == $found[4] && $expected[5] == $found[5];
}
sub sync_dir {
    my ($fd) = @_;
    syscall(74, $fd) == 0 or die "Cannot sync terminal directory: $!\n";
}
sub move {
    my ($a, $n, $b, $m) = @_;
    syscall(316, $a, $n, $b, $m, 1) == 0 or die "Cannot move terminal original without replacement: $!\n";
}
sub attest_names {
    for my $path (@paths) {
        my @current = named($path);
        next if !@current && ($fd{$path} >= 13 || $path eq '/opt' || $path eq '/var/log');
        die "Terminal ancestry or directory generation changed: $path\n" unless matches($fd{$path}, $path);
    }
}
attest_names();
if ($op eq 'inspect' && @ARGV == 1) { exit 0 }
if ($op eq 'preflight' && @ARGV == 1) {
    sub mount_id {
        my ($n) = @_;
        open(my $info, '<', "/proc/self/fdinfo/$n") or die "Cannot inspect terminal mount: $!\n";
        while (<$info>) { return $1 if /\Amnt_id:\s*([1-9][0-9]*)\s*\z/ }
        die "Missing terminal mount identity\n";
    }
    my $txn_mount = mount_id(6);
    for my $path ('/var/lib', @paths[6 .. $#paths]) {
        next unless named($path);
        die "Refusing cross-mount terminal transition at $path\n" unless mount_id($fd{$path}) eq $txn_mount;
    }
    exit 0;
}
my ($from, $name, $to, $target, $original);
if ($op eq 'rmdir' && @ARGV == 2 && exists $fd{$dir} && $fd{$dir} >= 13) {
    my ($parent, $base) = $dir =~ m!\A(.+)/([^/]+)\z! or die "Invalid terminal directory\n";
    ($from, $name, $to, $target, $original) = ($fd{$parent}, $base, 6, "retiring-directory-$fd{$dir}", $fd{$dir});
} elsif ($op eq 'finalize' && @ARGV == 1) {
    ($from, $name, $to, $target, $original) =
        ($fd{'/var/lib/syswarden'}, 'removal-in-progress-v1', $fd{'/var/lib'}, '.syswarden-removal-finalizing-v1', 5);
} elsif ($op eq 'spend' && @ARGV == 1) {
    ($from, $name, $to, $target, $original) =
        ($fd{'/var/lib'}, '.syswarden-removal-finalizing-v1', 6, 'retired-barrier', 5);
} else { die "Unknown terminal operation\n" }
my $public = "/proc/self/fd/$from/$name";
my $private = "/proc/self/fd/$to/$target";
die "Original terminal object changed before transition\n" unless matches($original, $public);
if ($op eq 'rmdir') {
    opendir(my $contents, "/proc/self/fd/$original") or die "Cannot inspect original terminal directory: $!\n";
    while (defined(my $leaf = readdir($contents))) {
        die "Preserving a nonempty terminal directory\n" unless $leaf eq '.' || $leaf eq '..';
    }
    closedir($contents) or die "Cannot close original terminal inventory: $!\n";
}
move($from, $name, $to, $target);
if (!matches($original, $private)) {
    # A replacement reached the source just before rename. Never delete it.
    move($to, $target, $from, $name);
    sync_dir($from);
    sync_dir($to);
    die "Preserved a substituted terminal object\n";
}
sync_dir($from);
sync_dir($to);
die "Public terminal path reappeared\n" if named($public);
if ($op eq 'rmdir') {
    # The private transaction parent has exclusive custody. Concurrent adoption
    # can make an original directory nonempty. Restore it without clobbering.
    unless (rmdir($private)) {
        move($to, $target, $from, $name);
        sync_dir($from);
        sync_dir($to);
        die "Preserved a nonempty or busy original directory\n";
    }
    sync_dir($to);
}
attest_names();
SYSWARDEN_DEB_TERMINAL_MOVE
)

syswarden_deb_terminal_verify() {
    syswarden_deb_terminal_move inspect || return 1
    syswarden_verify_legacy_webtui_runtime_absent / || return 1
    syswarden_assert_external_removal_terminal || return 1
    syswarden_path_absent /var/lib/syswarden || return 1
    syswarden_path_absent /var/lib/.syswarden-removal-finalizing-v1 || return 1
    syswarden_attest_marker_file /proc/self/fd/6/retired-barrier || return 1
    syswarden_deb_shared_parent_custody verify / @DEB_PACKAGE@ || return 1
}

[ "$#" -eq 1 ] && [ ! -e /etc/alpine-release ] && [ ! -L /etc/alpine-release ] || exit 1
# A stopped no-replace transfer may leave its original directory staged.
# It requires separately reviewed recovery. Verification cannot consume it.
for residue in /proc/self/fd/6/retiring-directory-*; do
    syswarden_path_absent "$residue" || exit 1
done
case "$1" in
    verify) syswarden_deb_terminal_verify; exit $? ;;
    apply) ;;
    *) exit 1 ;;
esac
syswarden_deb_terminal_move preflight || exit 1
syswarden_path_absent /proc/self/fd/6/retired-barrier || exit 1
syswarden_path_absent /var/lib/syswarden/removed-awaiting-purge-v1 || exit 1
cleanup_generated_runtime_artifacts || exit 1
syswarden_assert_retired_runtime_paths || exit 1
syswarden_assert_product_binaries_absent || exit 1
syswarden_active_barrier=/var/lib/syswarden/removal-in-progress-v1
if ! syswarden_path_absent /var/lib/.syswarden-removal-finalizing-v1; then
    syswarden_path_absent "${syswarden_active_barrier}" || exit 1
    syswarden_attest_finalizing_marker || exit 1
    syswarden_resume_external_finalization || exit 1
else
    syswarden_attest_removal_tombstone || exit 1
    syswarden_empty_removal_state || exit 1
    syswarden_attest_retained_config_tree /etc/syswarden /etc/syswarden || exit 1
# GENERATED_ACTIVE_DEB_CLEANUP
fi
syswarden_deb_terminal_verify
