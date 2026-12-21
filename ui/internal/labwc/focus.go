package labwc

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Active checks the compositor when a file offer arrives. No watcher at
// rest, and no cached activation surviving a change of window or session.
// An unavailable or ambiguous answer never authorizes an offer.
func Active(appID string) bool {
	name := os.Getenv("WAYLAND_DISPLAY")
	if name == "" || appID == "" {
		return false
	}
	if !filepath.IsAbs(name) {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if !filepath.IsAbs(dir) || filepath.Base(name) != name {
			return false
		}
		name = filepath.Join(dir, name)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	d := net.Dialer{Deadline: deadline}
	conn, err := d.Dial("unix", name)
	if err != nil {
		return false
	}
	defer conn.Close()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	return activeWindow(conn, appID)
}

// Two Wayland round trips on a private connection. Get the registry,
// then bind zwlr_foreign_toplevel_manager_v1 version 1 for its initial
// snapshot. Neither window titles nor any management requests are needed.
// https://wayland.app/protocols/wlr-foreign-toplevel-management-unstable-v1
const manager = "zwlr_foreign_toplevel_manager_v1"

var native = binary.NativeEndian

func request(id, opcode uint32, args []byte) []byte {
	data := native.AppendUint32(nil, id)
	data = native.AppendUint32(data, uint32(len(args)+8)<<16|opcode)
	return append(data, args...)
}

func wireString(data []byte) (string, bool) {
	if len(data) < 5 {
		return "", false
	}
	n := int(native.Uint32(data))
	if n < 1 || n > len(data)-4 || (n+3)&^3 != len(data)-4 || data[n+3] != 0 || bytes.IndexByte(data[4:3+n], 0) >= 0 {
		return "", false
	}
	return string(data[4 : 3+n]), true
}

type window struct {
	appID           string
	activated, done bool
}

func activeWindow(conn io.ReadWriter, appID string) bool {
	const display, registry, registryDone, managerID, snapshotDone = 1, 2, 3, 4, 5
	// wl_display.get_registry and wl_display.sync
	if _, err := conn.Write(append(request(display, 1, native.AppendUint32(nil, registry)), request(display, 0, native.AppendUint32(nil, registryDone))...)); err != nil {
		return false
	}
	in := io.LimitReader(conn, 512<<10)
	var global uint32
	bound := false
	windows := map[uint32]*window{}
	var header [8]byte
	for {
		if _, err := io.ReadFull(in, header[:]); err != nil {
			return false
		}
		id, word := native.Uint32(header[:]), native.Uint32(header[4:])
		op, size := uint16(word), int(word>>16)
		if size < 8 || size%4 != 0 {
			return false
		}
		data := make([]byte, size-8)
		if _, err := io.ReadFull(in, data); err != nil {
			return false
		}
		switch id {
		case display:
			if op != 1 || len(data) != 4 {
				return false
			} // delete_id, never an error
		case registry:
			if op == 1 { // global_remove
				if len(data) != 4 || native.Uint32(data) == global {
					return false
				}
				continue
			}
			if op != 0 || len(data) < 16 {
				return false
			}
			name, ok := wireString(data[4 : len(data)-4])
			if !ok {
				return false
			}
			if name == manager {
				if global != 0 || native.Uint32(data[len(data)-4:]) < 1 {
					return false
				}
				global = native.Uint32(data)
			}
		case registryDone:
			if bound || op != 0 || len(data) != 4 || global == 0 {
				return false
			}
			args := native.AppendUint32(nil, global)
			args = native.AppendUint32(args, uint32(len(manager)+1))
			args = append(args, manager...)
			args = append(args, 0)
			for len(args)%4 != 0 {
				args = append(args, 0)
			}
			args = native.AppendUint32(args, 1)
			args = native.AppendUint32(args, managerID)
			if _, err := conn.Write(append(request(registry, 0, args), request(display, 0, native.AppendUint32(nil, snapshotDone))...)); err != nil {
				return false
			}
			bound = true
		case managerID:
			if !bound || op != 0 || len(data) != 4 {
				return false
			}
			handle := native.Uint32(data)
			if handle < 0xff000000 || windows[handle] != nil || len(windows) >= 256 {
				return false
			}
			windows[handle] = &window{}
		case snapshotDone:
			if !bound || op != 0 || len(data) != 4 {
				return false
			}
			found := false
			for _, w := range windows {
				if !w.done {
					return false
				}
				if w.activated {
					if found || w.appID != appID {
						return false
					}
					found = true
				}
			}
			return found
		default:
			w := windows[id]
			if w == nil || !w.event(op, data) {
				return false
			}
			if op == 6 {
				delete(windows, id)
			}
		}
	}
}

func (w *window) event(op uint16, data []byte) bool {
	w.done = false
	switch op {
	case 0, 1: // title, app_id
		value, ok := wireString(data)
		if op == 1 {
			w.appID = value
		}
		return ok
	case 2, 3: // output_enter, output_leave
		return len(data) == 4
	case 4: // state
		if len(data) < 4 || int(native.Uint32(data)) != len(data)-4 {
			return false
		}
		w.activated = false
		for data = data[4:]; len(data) >= 4; data = data[4:] {
			if native.Uint32(data) == 2 {
				w.activated = true
			}
		}
		return true
	case 5, 6: // done, closed
		w.done = true
		return len(data) == 0
	}
	return false
}
