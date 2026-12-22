// Command osixia-atoll-sound-relay carries one direction of the sound of an
// islet between its sound server and the session (ARCHITECTURE.md 10.1,
// PA-114 3.6.3): with --speaker, from the pipe of its speaker (descriptor 3)
// to the session (descriptor 4); with --microphone, from the session
// (descriptor 3) to the pipe of its microphone (descriptor 4).
//
// osixia-atoll-agent has systemd start it, as a transient service, only while
// it allows that direction to that islet, and stops it to cut it: under a
// fresh account of its own, without network, device nor capability, its
// system calls filtered, under the AppArmor profile of Atoll attached to this
// executable (agent/deploy/apparmor/osixia-atoll-sound-relay). It opens no
// file: the agent passes both ends already open, and it reaches neither the
// session, nor the vaults, nor the other islets.
package main

import (
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/apparmor"
	"golang.org/x/sys/unix"
)

// confined accepts the Atoll profile alone, in complain mode while it is
// observed, never another, unconfined or stacked.
func confined(label string) bool {
	return label == "osixia-atoll-sound-relay (enforce)\n" || label == "osixia-atoll-sound-relay (complain)\n"
}

// identity accepts only an account systemd allocated for this unit
// (DynamicUser, 61184 through 65519), named as osixia-atoll-agent names it,
// without supplementary group of another account.
func identity(name string, uid int, groups []int) bool {
	if uid < 61184 || uid > 65519 || len(name) != 31 || name[:7] != "atoll-s" {
		return false
	}
	if _, err := hex.DecodeString(name[7:]); err != nil {
		return false
	}
	for _, group := range groups {
		if group != uid {
			return false
		}
	}
	return true
}

// kind tells whether fd is open on a file of type mode (unix.S_IFIFO or
// unix.S_IFSOCK).
func kind(fd int, mode uint32) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == mode
}

// discard drops what the session queued before the relay started, at most
// limit bytes: nothing recorded before the permission reaches the islet.
func discard(fd int, limit int) {
	var buf [4096]byte
	for limit > 0 {
		n, _, err := unix.Recvfrom(fd, buf[:min(len(buf), limit)], unix.MSG_DONTWAIT)
		if err != nil || n <= 0 {
			return
		}
		limit -= n
	}
}

// relay copies from to to until either ends, and until the session leaves:
// session is the socket of the session, which only reads (speaker) or only
// writes (microphone); its end or an error ends the relay.
func relay(from io.Reader, to io.Writer) error {
	var buf [4096]byte
	for {
		n, err := from.Read(buf[:])
		if n > 0 {
			if _, werr := to.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.EOF
		}
	}
}

func run(mode string) error {
	// Without its profile only in an added session whose Linux has
	// AppArmor off (apparmor.Waived), never on our ISO.
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	if (err != nil || !confined(string(label))) && !apparmor.Waived() {
		return errors.New("expected the Atoll profile")
	}
	uid := os.Getuid()
	groups, err := os.Getgroups()
	if err != nil || !identity(os.Getenv("USER"), uid, groups) {
		return errors.New("invalid relay account")
	}
	// No new privilege, no core, the system calls of a copy, on every thread.
	if err := vminit.RestrictProcess(uid); err != nil {
		return err
	}
	pipe, session := 3, 4
	if mode == "--microphone" {
		pipe, session = 4, 3
	}
	if !kind(pipe, unix.S_IFIFO) || !kind(session, unix.S_IFSOCK) {
		return errors.New("unexpected descriptors")
	}
	sessionFile := os.NewFile(uintptr(session), "session")
	pipeFile := os.NewFile(uintptr(pipe), "islet")
	if mode == "--microphone" {
		discard(session, 1<<20)
	}
	// The session starts only on this byte: what it sends then is recorded
	// under the permission.
	ready := agentipc.SpeakerReady
	if mode == "--microphone" {
		ready = agentipc.MicrophoneReady
	}
	if _, err := sessionFile.Write([]byte{ready}); err != nil {
		return err
	}
	if mode == "--speaker" {
		// The session only reads: its departure also ends a silent islet.
		go func() {
			var b [1]byte
			sessionFile.Read(b[:])
			os.Exit(0)
		}()
		return relay(pipeFile, sessionFile)
	}
	return relay(sessionFile, pipeFile)
}

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "--speaker" && os.Args[1] != "--microphone") {
		os.Exit(2)
	}
	// Never log a sample nor what the session sends: only the exit status.
	if err := run(os.Args[1]); err != nil && !errors.Is(err, io.EOF) {
		os.Exit(1)
	}
}
