package journalout

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	stdoutSocket  = "/run/systemd/journal/stdout"
	durableDir    = "/var/log/journal"
	volatileDir   = "/run/log/journal"
	machineIDFile = "/etc/machine-id"
)

var machineID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Open gives the output of the log package on the connection to journald
// systemd gave osixia-atoll-agent, nil without one, as from a terminal.
// durable: the journal must be on the disk, as on our ISO; otherwise it is
// where the distribution puts it, looked at only if it has a file now.
// changed tells that Failing changed.
func Open(durable bool, changed func()) *Writer {
	var st unix.Stat_t
	if os.Getenv("JOURNAL_STREAM") == "" || unix.Fstat(2, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil
	}
	id, _ := os.ReadFile(machineIDFile)
	return newWriter(sendStderr, func() error { return connect(stdoutSocket) },
		markOf(durableDir, volatileDir, strings.TrimSpace(string(id)), durable), changed)
}

// sendStderr never waits, even when journald reads nothing any more and
// the socket is full.
func sendStderr(b []byte) (int, error) {
	return unix.SendmsgN(2, b, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
}

// markOf looks at the file journald writes the lines of the services in: it
// sets its time at each entry (journal_file_post_change of systemd), a line
// it could not write leaving it as it was. Two looks are compared, never
// its time with the clock.
func markOf(durable, volatile, id string, onDisk bool) func() string {
	if !machineID.MatchString(id) {
		return nil
	}
	of := func(dir string) string {
		var st unix.Stat_t
		if unix.Stat(filepath.Join(dir, id, "system.journal"), &st) != nil {
			return ""
		}
		return fmt.Sprintf("%d %d %d", st.Ino, st.Mtim.Sec, st.Mtim.Nsec)
	}
	if onDisk {
		return func() string { return of(durable) }
	}
	mark := func() string { return of(durable) + "/" + of(volatile) }
	if mark() == "/" {
		return nil
	}
	return mark
}

// connect opens another stream to journald, as systemd does for a service
// (sd_journal_stream_fd), in place of the standard outputs: what Go writes
// itself as it crashes goes there too.
func connect(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	// The identifier, the unit (which journald finds itself), the priority
	// (info), its prefix read, and no copy to syslog, the kernel nor the
	// console.
	header := []byte("osixia-atoll-agent\n\n6\n1\n0\n0\n0\n")
	if n, err := unix.SendmsgN(fd, header, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL); err != nil || n != len(header) {
		return fmt.Errorf("journald: header not sent: %v", err)
	}
	// Go writes there itself, as on the one systemd gives.
	if err := unix.SetNonblock(fd, false); err != nil {
		return err
	}
	for _, out := range []int{1, 2} {
		if err := unix.Dup3(fd, out, 0); err != nil {
			return err
		}
	}
	return nil
}
