package vminit

import (
	"bufio"
	"errors"
	"io"
	"log"
	"os"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	"golang.org/x/sys/unix"
)

// clockTolerance is what the clock of the VM may differ from that of the
// computer without being set: the message takes a moment to come.
const clockTolerance = 500 * time.Millisecond

// SetClock sets the clock of the VM to the time osixia-atoll-agent gives
// (ARCHITECTURE.md 11.6, « Heure »), and returns by how much it moved, 0 when
// it was right already. A time out of bounds is refused.
func SetClock(nanoseconds int64) time.Duration {
	return setClock(nanoseconds, time.Now().UnixNano(), func(t unix.Timespec) error {
		return unix.ClockSettime(unix.CLOCK_REALTIME, &t)
	})
}

func setClock(given, now int64, set func(unix.Timespec) error) time.Duration {
	if !sysvm.ValidClock(given) {
		log.Print("clock: time out of bounds, refused")
		return 0
	}
	moved := time.Duration(given - now)
	if moved.Abs() < clockTolerance {
		return 0
	}
	if err := set(unix.NsecToTimespec(given)); err != nil {
		log.Printf("clock: %v", err)
		return 0
	}
	log.Printf("clock: set to that of the computer, moved by %v", moved.Round(time.Millisecond))
	return moved
}

// console is where the tools of the image write (Console).
var console = os.Stderr

// Console is the output to give the tools of the image, whose lines are
// dated on the console of the VM as those of its agent. A file, not a
// writer: a tool that leaves processes behind does not hold its Wait.
func Console() *os.File { return console }

// Stopped ends the VM, the tool at path having stopped with err: its last
// lines, which say why, reach the console first.
func Stopped(path string, err error) {
	time.Sleep(100 * time.Millisecond)
	log.Fatalf("%s stopped: %v", path, err)
}

// dateConsole has the lines of the tools dated; if it cannot, they go to the
// console as they are.
func dateConsole() {
	r, w, err := os.Pipe()
	if err != nil {
		log.Printf("console: %v", err)
		return
	}
	console = w
	go dateLines(r, os.Stderr, time.Now)
}

// dateFormat is the date before each line, that of package log.
const dateFormat = "2006/01/02 15:04:05 "

// maxLine bounds a line of a tool, longer ones being cut: the VM reads
// untrusted devices and networks, and its tools may repeat what they say.
const maxLine = 4096

// dateLines copies the lines of r to w, each after its date, as those of
// package log.
func dateLines(r io.Reader, w io.Writer, now func() time.Time) {
	lines := bufio.NewReaderSize(r, maxLine)
	for {
		line, err := lines.ReadSlice('\n')
		if len(line) > 0 {
			dated := append(now().UTC().AppendFormat(nil, dateFormat), line...)
			if dated[len(dated)-1] != '\n' {
				dated = append(dated, '\n')
			}
			_, _ = w.Write(dated)
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}
