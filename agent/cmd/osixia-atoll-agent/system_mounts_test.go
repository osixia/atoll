package main

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestDeploymentMountBoundaries(t *testing.T) {
	var mounts [3]unix.Statx_t
	for i := range mounts {
		mounts[i] = unix.Statx_t{Mask: deploymentStatMask, Mode: unix.S_IFDIR, Mnt_id: uint64(i + 1)}
		if err := validateDeploymentMount(mounts[:i+1], true, false); err != nil {
			t.Fatal(err)
		}
		if err := validateDeploymentMount(mounts[:i+1], i == 0, true); err != nil {
			t.Fatal(err)
		}
		if err := validateDeploymentMount(mounts[:i+1], i != 0, true); err == nil {
			t.Fatal("wrong write access accepted")
		}
	}
	for _, change := range []func(*unix.Statx_t){
		func(st *unix.Statx_t) { st.Mnt_id = 1 },
		func(st *unix.Statx_t) { st.Mnt_id = 2 },
		func(st *unix.Statx_t) { st.Mask &^= unix.STATX_MNT_ID },
		func(st *unix.Statx_t) { st.Mode = unix.S_IFLNK },
		func(st *unix.Statx_t) { st.Dev_minor++ },
	} {
		bad := mounts
		change(&bad[2])
		if err := validateDeploymentMount(bad[:], true, false); err == nil {
			t.Errorf("accepted unexpected mount %+v", bad[2])
		}
	}
}
