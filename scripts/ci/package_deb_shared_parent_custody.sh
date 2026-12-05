# Embedded in both Debian variants' maintainer scripts before unpack and after removal.
syswarden_deb_shared_parents() {
    [ "$#" -eq 0 ] || return 1
    cat <<'SYSWARDEN_DEB_SHARED_PARENTS'
/etc
/etc/dpkg
/etc/dpkg/dpkg.cfg.d
/opt
/usr
/usr/lib
/usr/lib/systemd
/usr/lib/systemd/system
/usr/lib/systemd/system/syswarden-core.service.d
/usr/lib/systemd/system/syswarden-firewall.service.d
/usr/local
/usr/local/bin
/usr/share
/usr/share/bash-completion
/usr/share/bash-completion/completions
/usr/share/doc
SYSWARDEN_DEB_SHARED_PARENTS
}

syswarden_deb_prepare_shared_parents() {
    [ "$#" -eq 2 ] || return 1
    syswarden_deb_shared_parent_custody prepare "$1" "$2"
}

syswarden_deb_retire_shared_parents() {
    [ "$#" -eq 2 ] || return 1
    syswarden_deb_shared_parent_custody retire "$1" "$2"
}

syswarden_deb_shared_parent_custody() (
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    parents=$(syswarden_deb_shared_parents) || exit 1
    exec /usr/bin/env -i PATH="$PATH" LC_ALL=C /usr/bin/perl - "$@" "$parents" <<'SYSWARDEN_DEB_CUSTODY_PERL'
use strict;
use warnings;
use Config;
use Fcntl qw(:DEFAULT :mode :flock);
use Errno qw(ENOENT ENODATA EOPNOTSUPP);

my ($operation, $root, $package, $policy) = @ARGV;
die "Invalid Debian shared-parent invocation\n" unless @ARGV == 4
    && $operation =~ /\A(?:prepare|retire)\z/ && $package =~ /\Asyswarden(?:-base)?\z/
    && ($root eq '/' || $root =~ m!\A/(?:[\w.-]+/)*[\w.-]+\z! && $root !~ m!(?:\A|/)\.{1,2}(?:/|\z)!)
    && ($root ne '/' || $> == 0) && $^O eq 'linux'
    && $Config{archname} =~ /\Ax86_64-/ && $Config{ptrsize} == 8;
my @paths = split /\n/, $policy;
my %index;
@index{@paths} = (0 .. $#paths);
my $attr = 'user.syswarden.deb.shared-parent.v1';
my $disk_name = "syswarden-deb-shared-parents-v1-$package";
my ($ledger, $generation, %claims);
my $id_pattern = qr/(?:0|[1-9][0-9]*):[1-9][0-9]*/;
my $attrs_pattern = qr/(?:-|(?:[0-9a-f]{2})+=(?:[0-9a-f]{2})*(?:,(?:[0-9a-f]{2})+=(?:[0-9a-f]{2})*)*)/;
my $mode_pattern = qr/[0-9]+:[0-9]+:[0-7]{4}/;
my $uuid_pattern = qr/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/;
my $mount_pattern = qr/$uuid_pattern:[1-9][0-9]*:(?:[0-9a-f]{2})+/;
umask 0022;

sub refuse { die "Debian shared-parent custody: $_[0]\n" }
sub identity { return "$_[0]:$_[1]" }
sub child { return '/proc/self/fd/' . fileno($_[0]) . '/' . $_[1] }
sub sync_fd { syscall(74, fileno($_[0])) == 0 or refuse("cannot sync $_[1]: $!") }
sub named_stat {
    my ($path) = @_;
    my @s = lstat($path);
    return @s if @s;
    return if $! == ENOENT;
    refuse("cannot inspect $path: $!");
}
sub directory {
    my ($name, $protected) = @_;
    sysopen(my $dir, $name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) or refuse("cannot open directory $name: $!");
    my @s = stat($dir);
    refuse("unprotected directory $name") unless @s && (!$protected || ($s[4] == $> && !($s[2] & 0022)));
    return $dir;
}
my $root_fd = directory($root, 1);
sub parent_and_name {
    my ($path) = @_;
    my @parts = split m!/!, substr($path, 1);
    my $name = pop @parts;
    my $parent = $root_fd;
    $parent = directory(child($parent, $_), 1) for @parts;
    return ($parent, $name);
}
# Mount IDs are namespace-local and can change across boots. Across boots use
# the mount's topology together with the original physical parent identity.
sub mount_id {
    my ($fh) = @_;
    open(my $info, '<', '/proc/self/fdinfo/' . fileno($fh)) or refuse('cannot inspect mount ID');
    while (<$info>) { return $1 if /\Amnt_id:\s*([1-9][0-9]*)\s*\z/ }
    refuse('missing mount ID');
}
sub mount_stamp {
    my ($fh) = @_;
    my $id = mount_id($fh);
    open(my $boot_file, '<', '/proc/sys/kernel/random/boot_id') or refuse('cannot identify current boot');
    chomp(my $boot = <$boot_file>);
    refuse('malformed boot ID') unless $boot =~ /\A$uuid_pattern\z/;
    open(my $mounts, '<', '/proc/self/mountinfo') or refuse('cannot inspect mount topology');
    while (<$mounts>) {
        next unless /\A\Q$id\E [0-9]+ ([0-9]+:[0-9]+) (\S+) (\S+) .*? - (\S+) /;
        return join ':', $boot, $id, unpack('H*', join(' ', $1, $2, $3, $4));
    }
    refuse('cannot identify original mount');
}
sub verify_parent {
    my ($claim, $path, $parent) = @_;
    my ($original_boot, $original_id, $original_topology) = split /:/, $claim->{mount};
    my ($boot, $id, $topology) = split /:/, mount_stamp($parent);
    my ($named) = parent_and_name($path);
    refuse("original parent or mount changed for $path") unless identity(stat($parent)) eq $claim->{parent}
        && identity(stat($named)) eq $claim->{parent} && mount_id($named) eq $id
        && $topology eq $original_topology && ($boot ne $original_boot || $id eq $original_id);
}
my ($var, $lib_name) = parent_and_name('/var/lib');
my $lib = directory(child($var, $lib_name), 1);
my $ledger_name = child($lib, $disk_name);
sub still_named {
    my ($fh, $name) = @_;
    my @held = stat($fh);
    my @named = named_stat($name);
    refuse("original object changed at $name") unless @held && @named && identity(@held) eq identity(@named);
}
sub check_ledger {
    my @s = stat($ledger);
    refuse('ledger is not a private original regular file') unless @s && S_ISREG($s[2])
        && ($s[2] & 07777) == 0600 && $s[3] == 1 && $s[4] == $> && $s[7] <= 131072;
    my ($named_var, $base) = parent_and_name('/var/lib');
    my $current_lib = directory(child($named_var, $base), 1);
    refuse('ledger parent or mount changed') unless identity(stat($current_lib)) eq identity(stat($lib))
        && mount_id($current_lib) eq mount_id($lib) && mount_id($ledger) eq mount_id($lib);
    still_named($ledger, $ledger_name);
}
sub append_line {
    my ($line) = @_;
    check_ledger();
    $line .= "\n";
    my $n = syswrite($ledger, $line);
    refuse('incomplete ledger write') unless defined $n && $n == length($line);
    sync_fd($ledger, 'ledger');
}
sub header { return join ' ', 'syswarden-deb-shared-parents/v1', $package, identity(stat($lib)), identity(stat($ledger)) }
sub open_ledger {
    my ($create) = @_;
    my $flags = O_RDWR | O_APPEND | O_NOFOLLOW | O_NONBLOCK;
    $flags |= O_CREAT | O_EXCL if $create;
    sysopen($ledger, $ledger_name, $flags, 0600) or refuse("cannot open private ledger: $!");
    flock($ledger, LOCK_EX | LOCK_NB) or refuse('ledger is busy');
    check_ledger();
    if ($create) {
        open(my $random, '<', '/proc/sys/kernel/random/uuid') or refuse('cannot obtain a fresh generation');
        chomp($generation = <$random>);
        refuse('invalid fresh generation') unless $generation =~ /\A$uuid_pattern\z/;
        append_line(header() . " $generation");
        sync_fd($lib, 'ledger parent');
        return;
    }
    seek($ledger, 0, 0) or refuse('cannot rewind ledger');
    local $/;
    my $body = <$ledger> // '';
    my $prefix = header();
    $body =~ s/\A\Q$prefix\E ($uuid_pattern)\n// or refuse('unrecognized or replaced ledger');
    $generation = $1;
    while (length $body) {
        $body =~ s/\A([^\n]+)\n// or refuse('incomplete ledger row');
        my $line = $1;
        my ($stage, $path, @values) = split / /, $line, -1;
        refuse('invalid ledger path') unless defined $path && exists $index{$path};
        my $claim = $claims{$path};
        if ($stage eq 'intent' && !$claim && @values == 2 && $values[0] =~ /\A$id_pattern\z/
            && $values[1] =~ /\A$mount_pattern\z/) {
            $claims{$path} = {stage => $stage, parent => $values[0], mount => $values[1]};
        } elsif ($stage eq 'staged' && $claim && $claim->{stage} eq 'intent' && @values == 3
                 && $values[0] =~ /\A$id_pattern\z/ && $values[1] =~ /\A$mode_pattern\z/
                 && $values[2] =~ /\A$attrs_pattern\z/) {
            @$claim{qw(stage inode mode attrs)} = ($stage, @values);
        } elsif ($claim && !@values && (
            ($stage eq 'created' && $claim->{stage} eq 'staged') ||
            ($stage eq 'discard' && $claim->{stage} eq 'staged') ||
            ($stage eq 'remove' && $claim->{stage} eq 'created') ||
            ($stage eq 'adopt' && $claim->{stage} =~ /\A(?:created|remove)\z/) ||
            ($stage eq 'done' && $claim->{stage} =~ /\A(?:intent|discard|remove|adopt)\z/))) {
            $claim->{stage} = $stage;
        } else {
            refuse('unrecognized ledger transition');
        }
    }
}
# Native Linux AMD64 syscall numbers. All xattr operations refer to the open directory.
sub read_attr {
    my ($dir, $key, $optional) = @_;
    my $value = "\0" x 65536;
    my $n = syscall(193, fileno($dir), $key, $value, length($value));
    return undef if $n < 0 && ($! == ENODATA || $optional && $! == EOPNOTSUPP);
    refuse("cannot read directory attribute: $!") if $n < 0;
    return substr($value, 0, $n);
}
sub other_attrs {
    my ($dir) = @_;
    my $list = "\0" x 65536;
    my $n = syscall(196, fileno($dir), $list, length($list));
    refuse("cannot list directory attributes: $!") if $n < 0;
    my @snapshot;
    for my $key (sort split /\0/, substr($list, 0, $n)) {
        next if $key eq $attr;
        my $value = read_attr($dir, $key);
        refuse('directory attributes changed during inspection') unless defined $value;
        push @snapshot, unpack('H*', $key) . '=' . unpack('H*', $value);
    }
    my $snapshot = @snapshot ? join(',', @snapshot) : '-';
    refuse('directory attribute snapshot exceeds limit') if length($snapshot) > 4096;
    return $snapshot;
}
sub metadata {
    my @s = stat($_[0]);
    return sprintf('%u:%u:%04o', $s[4], $s[5], $s[2] & 07777);
}
sub token {
    my ($path, $parent, $dir) = @_;
    return join ' ', $package, $generation, $path, identity(stat($parent)), identity(stat($dir)), @_[3 .. $#_];
}
sub contents_present {
    my ($dir) = @_;
    opendir(my $listing, child($dir, '.')) or refuse("cannot inspect directory contents: $!");
    while (1) {
        $! = 0;
        my $entry = readdir($listing);
        if (!defined $entry) {
            refuse("cannot enumerate directory contents: $!") if $!;
            return 0;
        }
        return 1 if $entry ne '.' && $entry ne '..';
    }
}
sub registered_elsewhere {
    my ($path) = @_;
    my $db = ($root eq '/' ? '' : $root) . '/var/lib/dpkg';
    my $dbdir = directory($db, 1);
    directory(child($dbdir, 'info'), 1);
    my @status = named_stat(child($dbdir, 'status'));
    refuse('cannot verify dpkg status database') unless @status && S_ISREG($status[2])
        && $status[4] == $> && !($status[2] & 0022);
    my $pid = open(my $output, '-|');
    defined $pid or refuse('cannot start dpkg-query');
    if (!$pid) {
        open(STDERR, '>&', STDOUT) or die "cannot capture dpkg-query diagnostics\n";
        exec '/usr/bin/dpkg-query', "--admindir=$db", '--search', '--', $path or die "cannot execute dpkg-query\n";
    }
    local $/;
    my $body = <$output> // '';
    close($output);
    my $result = $?;
    return 0 if $result == 256 && $body eq "dpkg-query: no path found matching pattern $path\n";
    refuse("cannot verify dpkg owners of $path") unless !$result && $body =~ /\A([^\n]+): \Q$path\E\n\z/;
    my @owners = split /, /, $1, -1;
    for (@owners) { refuse('unrecognized dpkg owner') unless /\A[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?\z/ }
    return scalar grep { $_ ne $package && $_ ne "$package:amd64" && $_ ne "$package:all" } @owners;
}
sub open_original {
    my ($name, $id, $parent) = @_;
    my $dir = directory($name, 0);
    refuse("unexpected mount at $name") unless mount_id($dir) eq mount_id($parent);
    refuse("original directory changed at $name") unless identity(stat($dir)) eq $id;
    still_named($dir, $name);
    return $dir;
}
# Stage the future public inode under a private parent. An administrator may create
# the public name at any time before publication. RENAME_NOREPLACE preserves it.
sub reject_orphan {
    my ($path, $dir) = @_;
    my $value = read_attr($dir, $attr, 1);
    refuse("ownership attribute lacks a matching live ledger row for $path")
        if defined $value && $value =~ /\A\Q$package\E /;
}
sub verify_terminal {
    my ($path) = @_;
    my $parent = $root_fd;
    for my $part (split m!/!, substr($path, 1)) {
        my $name = child($parent, $part);
        return unless named_stat($name);
        my $dir = directory($name, 0);
        $parent = $dir;
    }
    reject_orphan($path, $parent);
}
sub stage_name {
    my ($parent, $path) = @_;
    return child($parent, ".syswarden-deb-parent-$generation-$index{$path}");
}
sub staging_directory {
    my ($parent, $path, $create) = @_;
    my $name = stage_name($parent, $path);
    my @s = named_stat($name);
    my $new = !@s;
    return if $new && !$create;
    mkdir($name, 0700) or refuse("cannot exclusively create staging directory for $path: $!") if $new;
    my $stage = directory($name, 1);
    my @held = stat($stage);
    refuse("unexpected staging mount for $path") unless mount_id($stage) eq mount_id($parent);
    refuse("unsafe staging permissions for $path") unless ($held[2] & 0777) == 0700;
    my $expected = "staging " . token($path, $parent, $stage);
    if ($new) {
        syscall(190, fileno($stage), $attr, $expected, length($expected), 1) == 0
            or refuse("cannot establish staging ownership for $path: $!");
        sync_fd($stage, 'private staging directory');
        sync_fd($parent, 'staging parent');
    }
    my $value = read_attr($stage, $attr);
    refuse("unrecognized staging directory for $path") unless defined $value && $value eq $expected;
    still_named($stage, $name);
    return $stage;
}
sub clear_stage {
    my ($parent, $path) = @_;
    my $stage = staging_directory($parent, $path, 0) or return;
    my $name = stage_name($parent, $path);
    still_named($stage, $name);
    rmdir($name) or refuse("cannot retire private staging directory for $path: $!");
    sync_fd($parent, 'staging parent');
}
sub verify_token {
    my ($claim, $path, $parent, $dir) = @_;
    my $value = read_attr($dir, $attr);
    refuse("custody changed for $path") unless defined $value
        && $value eq token($path, $parent, $dir, @$claim{qw(mode attrs)});
}
sub seal_draft {
    my ($claim, $path, $parent, $stage, $create) = @_;
    my $draft_name = child($stage, 'directory');
    my @s = named_stat($draft_name);
    my $new = !@s;
    return if $new && !$create;
    mkdir($draft_name, 0755) or refuse("cannot exclusively stage $path: $!") if $new;
    my $dir = directory($draft_name, 1);
    refuse("unexpected staged directory mount for $path") unless mount_id($dir) eq mount_id($stage);
    my $prefix = token($path, $parent, $dir);
    if ($new) {
        my $value = "$prefix " . metadata($dir) . " " . other_attrs($dir);
        syscall(190, fileno($dir), $attr, $value, length($value), 1) == 0
            or refuse("cannot create exclusive ownership attribute for $path: $!");
    }
    my $value = read_attr($dir, $attr);
    refuse("incomplete staged ownership evidence for $path") unless defined $value
        && $value =~ /\A\Q$prefix\E ($mode_pattern) ($attrs_pattern)\z/;
    my ($mode, $attrs) = ($1, $2);
    still_named($dir, $draft_name);
    sync_fd($dir, 'staged directory');
    sync_fd($stage, 'private staging directory');
    @$claim{qw(stage inode mode attrs)} = ('staged', identity(stat($dir)), $mode, $attrs);
    append_line(join ' ', 'staged', $path, @$claim{qw(inode mode attrs)});
    return $dir;
}
sub move_exclusively {
    my ($source, $from, $target, $to) = @_;
    syscall(316, fileno($source), $from, fileno($target), $to, 1) == 0
        or refuse("cannot move $from to unoccupied $to: $!");
    sync_fd($source, 'rename source parent');
    sync_fd($target, 'rename destination parent');
}
sub publish_or_readback {
    my ($claim, $path, $parent, $base) = @_;
    my $name = child($parent, $base);
    my $stage = staging_directory($parent, $path, 0) or refuse("missing private staging directory for $path");
    if (!named_stat($name)) {
        my $draft_name = child($stage, 'directory');
        my $dir = open_original($draft_name, $claim->{inode}, $stage);
        verify_token($claim, $path, $parent, $dir);
        verify_parent($claim, $path, $parent);
        move_exclusively($stage, 'directory', $parent, $base);
    }
    my $dir = open_original($name, $claim->{inode}, $parent);
    verify_token($claim, $path, $parent, $dir);
    refuse("unexpected staged entry for $path") if contents_present($stage);
    sync_fd($stage, 'publication source parent');
    sync_fd($parent, 'published directory parent');
    append_line("created $path");
    $claim->{stage} = 'created';
    clear_stage($parent, $path);
}
sub prepare {
    my ($path) = @_;
    my ($parent, $base) = parent_and_name($path);
    my $name = child($parent, $base);
    my @s = named_stat($name);
    my $claim = $claims{$path};
    if (!$claim && @s) {
        my $dir = directory($name, 1);
        reject_orphan($path, $dir);
        return;
    }
    open_ledger(1) unless defined $generation;
    if (!$claim) {
        $claim = $claims{$path} = {stage => 'intent', parent => identity(stat($parent)), mount => mount_stamp($parent)};
        append_line("intent $path $claim->{parent} $claim->{mount}");
    }
    verify_parent($claim, $path, $parent);
    if ($claim->{stage} eq 'intent') {
        refuse("an unclaimed directory appeared at $path") if @s;
        my $stage = staging_directory($parent, $path, 1);
        seal_draft($claim, $path, $parent, $stage, 1);
    }
    if ($claim->{stage} eq 'staged') {
        publish_or_readback($claim, $path, $parent, $base);
    } elsif ($claim->{stage} eq 'created') {
        my $dir = open_original($name, $claim->{inode}, $parent);
        verify_token($claim, $path, $parent, $dir);
        refuse("directory permissions changed at $path") unless metadata($dir) eq $claim->{mode};
        clear_stage($parent, $path);
    } else {
        refuse("retirement already started for $path");
    }
}
sub adopted {
    my ($claim, $path, $dir) = @_;
    return metadata($dir) ne $claim->{mode} || contents_present($dir)
        || other_attrs($dir) ne $claim->{attrs} || registered_elsewhere($path);
}
# Remove only inside the original private staging directory. A raced public-name
# replacement is restored without clobbering any newer name and always refuses.
sub retire_empty {
    my ($claim, $path, $parent, $base) = @_;
    my $public = child($parent, $base);
    my $present = named_stat($public);
    my $stage = staging_directory($parent, $path, $present) or return;
    my $retiring = child($stage, 'retiring');
    unless (named_stat($retiring)) {
        return if !$present;
        my $dir = open_original($public, $claim->{inode}, $parent);
        verify_token($claim, $path, $parent, $dir);
        if (adopted($claim, $path, $dir)) {
            append_line("adopt $path");
            $claim->{stage} = 'adopt';
            return;
        }
        verify_parent($claim, $path, $parent);
        move_exclusively($parent, $base, $stage, 'retiring');
    }
    refuse("public name occupied while retiring $path") if named_stat($public);
    my $dir;
    my $original = eval {
        $dir = open_original($retiring, $claim->{inode}, $stage);
        verify_token($claim, $path, $parent, $dir);
        1;
    };
    if (!$original || adopted($claim, $path, $dir)) {
        verify_parent($claim, $path, $parent);
        move_exclusively($stage, 'retiring', $parent, $base);
        refuse("public entry changed before retirement of $path") unless $original;
        append_line("adopt $path");
        $claim->{stage} = 'adopt';
        return;
    }
    still_named($dir, $retiring);
    rmdir($retiring) or refuse("cannot retire original empty directory $path: $!");
    sync_fd($stage, 'empty directory retirement');
}
sub retire {
    my ($path) = @_;
    my $claim = $claims{$path};
    return if !$claim || $claim->{stage} eq 'done';
    my ($parent, $base) = parent_and_name($path);
    verify_parent($claim, $path, $parent);
    my $name = child($parent, $base);
    my @s = named_stat($name);
    if ($claim->{stage} eq 'intent') {
        refuse("an unclaimed name appeared at $path") if @s;
        if (my $stage = staging_directory($parent, $path, 0)) {
            seal_draft($claim, $path, $parent, $stage, 0);
        }
    }
    if ($claim->{stage} eq 'staged') {
        if (@s) {
            publish_or_readback($claim, $path, $parent, $base);
        } else {
            append_line("discard $path");
            $claim->{stage} = 'discard';
        }
    }
    if ($claim->{stage} eq 'discard') {
        refuse("unexpected public name during staging retirement for $path") if @s;
        if (my $stage = staging_directory($parent, $path, 0)) {
            my $draft_name = child($stage, 'directory');
            if (named_stat($draft_name)) {
                my $dir = open_original($draft_name, $claim->{inode}, $stage);
                verify_token($claim, $path, $parent, $dir);
                refuse("staged directory was modified for $path") unless metadata($dir) eq $claim->{mode}
                    && other_attrs($dir) eq $claim->{attrs};
                rmdir($draft_name) or refuse("cannot discard staged directory for $path: $!");
                sync_fd($stage, 'discarded staging entry');
            }
        }
    }
    if ($claim->{stage} eq 'created') {
        my $dir = open_original($name, $claim->{inode}, $parent);
        verify_token($claim, $path, $parent, $dir);
        my $action = adopted($claim, $path, $dir) ? 'adopt' : 'remove';
        append_line("$action $path");
        $claim->{stage} = $action;
    }
    retire_empty($claim, $path, $parent, $base) if $claim->{stage} eq 'remove';
    clear_stage($parent, $path);
    if ($claim->{stage} eq 'adopt') {
        my $dir = open_original($name, $claim->{inode}, $parent);
        my $value = read_attr($dir, $attr);
        if (defined $value) {
            verify_token($claim, $path, $parent, $dir);
            syscall(199, fileno($dir), $attr) == 0 or refuse("cannot release ownership of $path: $!");
        }
        sync_fd($dir, 'adopted directory');
    }
    sync_fd($parent, 'retired directory parent');
    append_line("done $path");
}
if (named_stat($ledger_name)) { open_ledger(0) }
if ($operation eq 'prepare') {
    prepare($_) for @paths;
} else {
    retire($_) for reverse @paths;
    verify_terminal($_) for @paths;
    if (defined $generation) {
        check_ledger();
        unlink($ledger_name) or refuse("cannot remove completed ledger: $!");
        sync_fd($lib, 'ledger parent');
    }
}
SYSWARDEN_DEB_CUSTODY_PERL
)
