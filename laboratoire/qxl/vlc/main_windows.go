package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"syscall"
	"time"
	"unsafe"
)

var u = syscall.NewLazyDLL("user32.dll")
var g = syscall.NewLazyDLL("gdi32.dll")

func ptr[T any](s *T) uintptr { return uintptr(unsafe.Pointer(s)) }
func wide(s string) *uint16   { v, _ := syscall.UTF16PtrFromString(s); return v }
func show(s string) {
	os.WriteFile(`C:\Lab\last.txt`, []byte(s), 0600)
}
func logman(a ...string) error {
	c := exec.Command(`C:\Windows\System32\logman.exe`, a...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}
func parse(b []byte, w, h int) string {
	le := binary.LittleEndian
	type event struct {
		t    uint64
		id   uint16
		tid  uint32
		full bool
	}
	ev := []event{}
	for j := 0; j+64 <= len(b); j += 8 {
		if b[j+3] != 144 || le.Uint16(b[j+6:]) != 170 {
			continue
		}
		n := le.Uint16(b[j+4:])
		if n != 257 && n != 298 {
			continue
		}
		size := int(le.Uint16(b[j:]))
		if size < 60 || size > len(b)-j {
			continue
		}
		e := event{le.Uint64(b[j+24:]), n, le.Uint32(b[j+32:]), false}
		if n == 257 {
			e.full = int(le.Uint32(b[j+52:])-le.Uint32(b[j+48:])) >= w-40 && int(le.Uint32(b[j+44:])-le.Uint32(b[j+56:])) >= h-40
		}
		ev = append(ev, e)
		if len(ev) > 200000 {
			return "event limit"
		}
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].t < ev[j].t })
	open := map[uint32]uint64{}
	d := []float64{}
	var total float64
	var first, last uint64
	for _, e := range ev {
		if e.id == 257 {
			delete(open, e.tid)
			if e.full {
				open[e.tid] = e.t
			}
			continue
		}
		if start, ok := open[e.tid]; ok {
			delete(open, e.tid)
			if first == 0 {
				first = start
			}
			last = start
			v := float64(e.t-start) / 1e4
			d = append(d, v)
			total += v
		}
	}
	n := len(d)
	if n < 3 || last <= first {
		return fmt.Sprintf("ETW: %d events, %d full pairs", len(ev), n)
	}
	sort.Float64s(d)
	return fmt.Sprintf("ETW: %d events, %d full pairs, %.2f/s\nMean %.3f ms / p50 %.3f / p90 %.3f", len(ev), n, float64(n-1)*1e7/float64(last-first), total/float64(n), d[n/2], d[n*9/10])
}
func main() {
	runtime.LockOSThread()
	time.Sleep(19 * time.Second)
	path := fmt.Sprintf(`C:\Lab\diag-%d.etl`, os.Getpid())
	name := fmt.Sprintf("QxlTest%d", os.Getpid())
	err := logman("create", "trace", name, "-ets", "-ct", "system", "-p", "{756abe50-54e3-4a05-b5bb-f0112c75b18a}", "1", "4", "-o", path, "-max", "8")
	time.Sleep(15 * time.Second)
	if err == nil {
		err = logman("stop", name, "-ets")
	}
	if err != nil {
		show(err.Error())
		return
	}
	defer os.Remove(path)
	if st, e := os.Stat(path); e == nil && st.Size() <= 9<<20 {
		b, _ := os.ReadFile(path)
		show("VLC 15s " + parse(b, 1920, 1080))
	}
}
