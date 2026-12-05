//go:build linux

package system

import (
	"errors"
	"path/filepath"

	"syswarden-cli/config"
)

func observeAPKSharedHookDirectory(directory *pinnedServiceDirectory) (*config.APKHookDirectoryOrigin, error) {
	if directory == nil || directory.root == nil || directory.file == nil {
		return nil, errors.New("APK original hook directory is not held")
	}
	before, err := directory.file.Stat()
	id, statErr := apkLauncherIdentity(before)
	if err != nil || statErr != nil || !before.IsDir() {
		return nil, errors.Join(errors.New("APK original hook directory has invalid metadata"), err, statErr)
	}
	generation, err := config.ObserveAPKHookFileGeneration(directory.file)
	if err != nil {
		return nil, errors.Join(errors.New("APK original hook directory generation is unavailable"), err)
	}
	if err := verifyAPKPublicationParent(directory, id); err != nil {
		return nil, err
	}
	return &config.APKHookDirectoryOrigin{Schema: config.APKHookDirectoryOriginSchema, Disposition: config.APKHookDirectoryDisposition, Device: id.Device, Inode: id.Inode,
		HandleSHA256: generation.HandleSHA256, BirthSeconds: generation.BirthSeconds, BirthNanoseconds: generation.BirthNanoseconds}, nil
}

func captureAPKSharedHookDirectoryOrigin(host string, originalHooks []byte) (_ *config.APKHookDirectoryOrigin, result error) {
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(directory)) }()
	origin, err := observeAPKSharedHookDirectory(directory)
	if err != nil {
		return nil, err
	}
	if err := config.VerifyAPKHookDirectoryOriginInventory(origin, originalHooks); err != nil {
		return nil, err
	}
	return origin, nil
}

func verifyAPKSharedHookDirectoryOrigin(directory *pinnedServiceDirectory, approved *config.APKHookDirectoryOrigin) error {
	if approved == nil {
		return nil
	}
	current, err := observeAPKSharedHookDirectory(directory)
	if err != nil || *current != *approved {
		return errors.Join(errors.New("APK shared hook directory differs from its original generation"), err)
	}
	return nil
}
