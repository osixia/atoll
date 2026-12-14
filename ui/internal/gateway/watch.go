package gateway

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// watchChannels tells, through changed, when a directory of an instance
// appears in dir or a channel in one of them: QEMU creates the channel when
// the VM of the instance starts. A channel whose owner or mode changes, which
// osixia-atoll-agent does to give it to the gateway or take it back, is told
// to changed and to attrib, with the instance. Without inotify, it returns false, and the
// directory is read every scanInterval as before. A lost event (overflow)
// is told as a change: everything is read again. lost is closed when the
// watch ends, ctx ended or not.
func watchChannels(ctx context.Context, dir string, changed func(), attrib func(id string)) (lost <-chan struct{}, ok bool) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, false
	}
	const top = syscall.IN_CREATE | syscall.IN_MOVED_TO | syscall.IN_ONLYDIR
	const channel = syscall.IN_CREATE | syscall.IN_MOVED_TO | syscall.IN_ATTRIB
	root, err := syscall.InotifyAddWatch(fd, dir, top)
	if err != nil {
		syscall.Close(fd)
		return nil, false
	}
	// Read through the poller of Go: closing ends the read below.
	file := os.NewFile(uintptr(fd), "inotify")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, false
	}
	go func() { <-ctx.Done(); file.Close() }()
	// instances are the watches of the directories of the instances, with
	// their names, at most maxInstances.
	instances := map[int32]string{}
	add := func(name string) {
		if !instanceID.MatchString(name) || len(instances) >= maxInstances {
			return
		}
		// Through the file, never a descriptor closed meanwhile.
		_ = raw.Control(func(fd uintptr) {
			if wd, err := syscall.InotifyAddWatch(int(fd), filepath.Join(dir, name), channel|syscall.IN_ONLYDIR); err == nil {
				instances[int32(wd)] = name
			}
		})
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				add(e.Name())
			}
		}
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		buf := make([]byte, 64*(syscall.SizeofInotifyEvent+syscall.NAME_MAX+1))
		for ctx.Err() == nil {
			n, err := file.Read(buf)
			if err != nil || n <= 0 {
				return
			}
			tell := false
			var changedIDs []string
			for off := 0; off+syscall.SizeofInotifyEvent <= n; {
				e := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
				end := off + syscall.SizeofInotifyEvent + int(e.Len)
				if end > n {
					break
				}
				name := cString(buf[off+syscall.SizeofInotifyEvent : end])
				off = end
				switch {
				case e.Mask&syscall.IN_Q_OVERFLOW != 0:
					tell = true
				case e.Mask&syscall.IN_IGNORED != 0:
					delete(instances, e.Wd)
				case e.Wd == int32(root) && e.Mask&syscall.IN_ISDIR != 0:
					// Watched first: a channel made meanwhile is still
					// seen by the reading that follows.
					add(name)
					tell = true
				case instances[e.Wd] != "" && name == ChannelName:
					tell = true
					if e.Mask&syscall.IN_ATTRIB != 0 {
						changedIDs = append(changedIDs, instances[e.Wd])
					}
				}
			}
			for _, id := range changedIDs {
				attrib(id)
			}
			if tell {
				changed()
			}
		}
	}()
	return ended, true
}

// cString is the name of an inotify event, padded with NUL bytes.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
