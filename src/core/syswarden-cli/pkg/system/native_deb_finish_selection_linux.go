//go:build linux

package system

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Only a single explicit removal can acquire the post-invoke handoff. The
// APT form also requires a separate observation of the real frontend and pipe.
func nativeDEBFinishSelection(argv []string) (name, action string, err error) {
	if len(argv) != 3 && len(argv) != 8 || argv[0] != "dpkg" && argv[0] != "/usr/bin/dpkg" {
		return "", "", errors.New("Debian removal requires one explicit native package")
	}
	if len(argv) == 8 {
		fd, err := strconv.Atoi(argv[2])
		if argv[1] != "--status-fd" || err != nil || fd < 3 || fd > 1<<20 || strconv.Itoa(fd) != argv[2] ||
			!slices.Equal(argv[3:6], []string{"--no-triggers", "--force-depends", "--abort-after=1"}) {
			return "", "", errors.New("unrecognized APT removal invocation")
		}
	}
	name = strings.TrimSuffix(argv[len(argv)-1], ":amd64")
	if !validNativeProductPackageName(name) {
		return "", "", errors.New("Debian removal requires the exact product identity")
	}
	switch argv[len(argv)-2] {
	case "-r", "--remove":
		action = "remove"
	case "-P", "--purge":
		action = "purge"
	default:
		return "", "", errors.New("unsupported Debian removal action")
	}
	return name, action, nil
}

func nativeDEBFinishAPTRemoval(argv []string, frontend, name, backendAction string) error {
	if len(argv) < 3 || len(argv) > 5 || frontend != "/usr/bin/apt" && frontend != "/usr/bin/apt-get" {
		return errors.New("missing supported APT removal frontend")
	}
	if argv[0] != frontend && argv[0] != strings.TrimPrefix(frontend, "/usr/bin/") {
		return errors.New("APT frontend name differs from its executable")
	}
	if !validNativeProductPackageName(name) || (argv[len(argv)-1] != name && argv[len(argv)-1] != name+":amd64") {
		return errors.New("APT removal must select exactly the enrolled package")
	}
	for _, argument := range argv[1 : len(argv)-2] {
		switch argument {
		case "-y", "--assume-yes", "--no-download":
		default:
			return errors.New("unqualified APT removal option")
		}
	}
	action := argv[len(argv)-2]
	// With no postrm, APT purge can complete with a remove backend action.
	if action != "remove" && action != "purge" || backendAction != action && !(action == "purge" && backendAction == "remove") {
		return errors.New("APT frontend and backend removal actions disagree")
	}
	return nil
}
