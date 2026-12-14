package main

import (
	"errors"
	"log"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/osixia/atoll/contracts/agentipc"
	"golang.org/x/sys/unix"
)

// The guest gateway is a system service under its own account
// (ARCHITECTURE.md 7.1). osixia-atoll-agent decides who reaches it and what
// it reaches: the socket of the interface, to the account served alone; the
// guest agent channels, to the gateway for the islets of the person open
// alone. It never speaks to the gateway.

// giveGuestGateway gives the socket of the interface of the gateway, made
// by systemd and root's, to the account uid, root's alone for 0. The account
// given before may have changed its mode: it goes back to root first, for
// the agent, without CAP_FOWNER, to set it. Without the socket (the gateway
// not installed), nothing.
func giveGuestGateway(uid int) error {
	path := agentipc.GuestGatewaySocket
	var dir, socket unix.Stat_t
	if err := unix.Lstat(filepath.Dir(path), &dir); err != nil {
		return err
	}
	if dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Uid != 0 || dir.Mode&0o022 != 0 {
		return errors.New("unsafe directory of the guest gateway socket")
	}
	if err := unix.Lstat(path, &socket); err != nil {
		return err
	}
	if socket.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("the guest gateway socket is not a socket")
	}
	// The directory is root's: the entry cannot change between the calls.
	if err := unix.Fchownat(unix.AT_FDCWD, path, 0, 0, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if err := unix.Fchmodat(unix.AT_FDCWD, path, 0o600, 0); err != nil {
		return err
	}
	if uid <= 0 {
		return nil
	}
	return unix.Fchownat(unix.AT_FDCWD, path, uid, 0, unix.AT_SYMLINK_NOFOLLOW)
}

// openGuestGateway gives the socket of the gateway to the account served,
// told in the journal when it cannot: the islets then go without their
// guest agents, the computer protected all the same.
func openGuestGateway(uid int) {
	if err := giveGuestGateway(uid); err != nil {
		log.Printf("guest gateway: socket not given to the account %d: %v", uid, err)
	}
}

// guestGatewayGID is the group of the gateway, read at each use: its package
// may be installed after the agent started.
func guestGatewayGID() (int, error) {
	group, err := user.LookupGroup(agentipc.GuestGatewayGroup)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(group.Gid)
}

// guestChannel gives the guest agent channel of the islet id to the gateway,
// or takes it back for root (open false). The directory is root's
// (rootDirectory): the entry cannot change between the calls. Root's, the
// socket can change its mode without CAP_FOWNER, which the agent has not;
// QEMU, which listens on it, needs neither.
func (d *managedIslet) guestChannel(id string, open bool) error {
	path := agentipc.ManagedGuestAgentSocket(id)
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("unexpected guest agent channel")
	}
	// Given only when bound by root or by the QEMU of this islet, checked;
	// taken back whoever bound it.
	if open && stat.Uid != 0 && (d.display == nil || stat.Uid != d.display.hypervisorUID) {
		return errors.New("unexpected guest agent channel")
	}
	gid := 0
	if open {
		var err error
		if gid, err = guestGatewayGID(); err != nil {
			return err
		}
	}
	if err := unix.Fchownat(unix.AT_FDCWD, path, -1, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if stat.Uid != 0 {
		// QEMU's: its group alone grants nothing more than root's.
		return nil
	}
	return unix.Fchmodat(unix.AT_FDCWD, path, 0o660, 0)
}

// guestChannels gives the gateway the channels of the islets of owner, and
// takes back the others; none for "": at the start of the agent, before it
// serves an account, and when the person open changes. The gateway lets go
// of a channel taken back (gateway.recheckChannel).
func (m *managedIslets) guestChannels(owner string) {
	for id, d := range m.all() {
		err := d.guestChannel(id, owner != "" && d.owner == owner)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			log.Printf("managed islet %s: guest agent channel: %v", id, err)
		}
	}
}
