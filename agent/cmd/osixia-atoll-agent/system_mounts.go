package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

const deploymentCaps = 1<<unix.CAP_CHOWN | 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_FOWNER | 1<<unix.CAP_FSETID | 1<<unix.CAP_LINUX_IMMUTABLE

var deploymentPaths = [...]string{systemDeploymentRoot, systemDeploymentRoot + "/ostree", systemDeploymentRoot + "/boot"}

func checkDeploymentMounts(ready bool) error {
	var mounts [len(deploymentPaths)]unix.Statx_t
	for i, path := range deploymentPaths {
		st := &mounts[i]

		if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, deploymentStatMask, st); err != nil {
			return err
		}
		var fs unix.Statfs_t
		if err := unix.Statfs(path, &fs); err != nil {
			return err
		}
		if err := validateDeploymentMount(mounts[:i+1], fs.Flags&unix.ST_RDONLY != 0, ready); err != nil {
			return err
		}
	}
	return nil
}

const deploymentStatMask = unix.STATX_TYPE | unix.STATX_MNT_ID

func validateDeploymentMount(mounts []unix.Statx_t, readonly, ready bool) error {
	i := len(mounts) - 1
	path, st := deploymentPaths[i], mounts[i]
	if st.Mask&deploymentStatMask != deploymentStatMask || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev_major != mounts[0].Dev_major || st.Dev_minor != mounts[0].Dev_minor {
		return fmt.Errorf("unexpected deployment directory %s", path)
	}
	for _, prev := range mounts[:i] {
		if prev.Mnt_id == st.Mnt_id {
			return fmt.Errorf("missing separate mount for %s", path)
		}
	}
	if (i == 0 && !readonly) || (ready && i != 0 && readonly) {
		return fmt.Errorf("unexpected mount permissions on %s", path)
	}
	return nil
}

func deploymentRights(mask uint32) [2]unix.CapUserData {
	return [2]unix.CapUserData{{Effective: mask, Permitted: mask}}
}

func runSystemPreparation(mode string) error {
	// Namespace and capability changes apply to the calling thread. Never
	// return it to the scheduler. On failure main exits, on success exec
	// discards all the other threads before any staged input is read.
	runtime.LockOSThread()
	if n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || n != 1 || os.Geteuid() != 0 {
		return errors.New("invalid system preparation context")
	}
	required := uint32(deploymentCaps)
	switch mode {
	case "--prepare-mounts":
		required |= 1 << unix.CAP_SYS_ADMIN
	case "--prepare-system-update":
	default:
		return errors.New("unknown system preparation mode")
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	if caps != deploymentRights(required) {
		return errors.New("unexpected system preparation capabilities")
	}
	if mode == "--prepare-system-update" {
		if err := checkDeploymentMounts(true); err != nil {
			return err
		}
		return prepareSystemUpdate(context.Background())
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("private mount namespace: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("private propagation: %w", err)
	}
	// mount_setattr acts on the entire containing mount. Check both
	// boundaries before changing either one.
	if err := checkDeploymentMounts(false); err != nil {
		return err
	}
	for _, path := range deploymentPaths[1:] {
		if err := unix.MountSetattr(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}); err != nil {
			return fmt.Errorf("allow deployment writes on %s: %w", path, err)
		}
	}
	caps = deploymentRights(deploymentCaps)
	if err := unix.Capset(&header, &caps[0]); err != nil {
		return err
	}
	return unix.Exec("/proc/self/exe", []string{"osixia-atoll-agent", "--prepare-system-update"}, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"})
}
