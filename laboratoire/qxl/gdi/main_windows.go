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
			e.full = int(le.Uint32(b[j+52:])-le.Uint32(b[j+48:])) == w && int(le.Uint32(b[j+44:])-le.Uint32(b[j+56:])) == h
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
	u.NewProc("SetProcessDPIAware").Call()
	var dm [220]byte
	le := binary.LittleEndian
	le.PutUint16(dm[68:], 220)
	changed := false
	var dev [840]byte
	var primary uintptr
	for i := 0; i < 16; i++ {
		le.PutUint32(dev[:], 840)
		ok, _, _ := u.NewProc("EnumDisplayDevicesW").Call(0, uintptr(i), ptr(&dev[0]), 0)
		if ok == 0 {
			break
		}
		if le.Uint32(dev[324:])&4 != 0 {
			primary = ptr(&dev[4])
			break
		}
	}
	r := uintptr(999)
	modes := ""
	for _, dims := range [][2]uint32{{1920, 1080}, {1920, 1200}, {1920, 1440}} {
		if ok, _, _ := u.NewProc("EnumDisplaySettingsW").Call(primary, 0xffffffff, ptr(&dm[0])); ok == 0 {
			break
		}
		le.PutUint32(dm[72:], 0x180000)
		le.PutUint32(dm[172:], dims[0])
		le.PutUint32(dm[176:], dims[1])
		r, _, _ = u.NewProc("ChangeDisplaySettingsExW").Call(primary, ptr(&dm[0]), 0, 1, 0)
		modes += fmt.Sprintf("%d:%d ", dims[1], int32(r))
		if r == 0 {
			break
		}
	}
	runtime.KeepAlive(&dev)
	time.Sleep(2 * time.Second)
	sw, _, _ := u.NewProc("GetSystemMetrics").Call(0)
	sh, _, _ := u.NewProc("GetSystemMetrics").Call(1)
	w, h := min(int(sw), 1857), min(int(sh), 1045)
	if w < 640 || h < 400 {
		show("Resolution error")
		return
	}
	class := wide("STATIC")
	win, _, _ := u.NewProc("CreateWindowExW").Call(8, ptr(class), 0, 0x90000000, 0, 0, uintptr(w), uintptr(h), 0, 0, 0, 0)
	if win == 0 {
		show("Window error")
		return
	}
	dc, _, _ := u.NewProc("GetDC").Call(win)
	var info [40]byte
	le.PutUint32(info[:], 40)
	le.PutUint32(info[4:], uint32(w))
	le.PutUint32(info[8:], uint32(h))
	le.PutUint16(info[12:], 1)
	le.PutUint16(info[14:], 32)
	var frames [8][]uint32
	for i := range frames {
		frames[i] = make([]uint32, w*h)
		for j := range frames[i] {
			frames[i][j] = uint32((j%w+i*25)%256)<<16 | uint32((j/w+i*17)%256)<<8 | uint32((j%w+j/w+i*31)%256)
		}
	}
	put := g.NewProc("SetDIBitsToDevice")
	flush := g.NewProc("GdiFlush")
	peek := u.NewProc("PeekMessageW")
	dispatch := u.NewProc("DispatchMessageW")
	var msg [64]byte
	path := fmt.Sprintf(`C:\Lab\diag-%d.etl`, os.Getpid())
	name := fmt.Sprintf("QxlTest%d", os.Getpid())
	draw := func(i int) bool {
		for {
			ok, _, _ := peek.Call(ptr(&msg[0]), 0, 0, 0, 1)
			if ok == 0 {
				break
			}
			dispatch.Call(ptr(&msg[0]))
		}
		ok, _, _ := put.Call(dc, 0, 0, uintptr(w), uintptr(h), 0, 0, 0, uintptr(h), ptr(&frames[i%8][0]), ptr(&info[0]), 0)
		flush.Call()
		return int(ok) == h
	}
	draw(0)
	time.Sleep(time.Second)
	err := logman("create", "trace", name, "-ets", "-ct", "system", "-p", "{756abe50-54e3-4a05-b5bb-f0112c75b18a}", "1", "4", "-o", path, "-max", "8")
	start := time.Now()
	issued := 0
	for i := 0; i < 360; i++ {
		wait := time.Until(start.Add(time.Duration(i) * time.Second / 24))
		if wait > 0 {
			time.Sleep(wait)
		}
		if draw(i + 1) {
			issued++
		}
	}
	time.Sleep(time.Second / 24)
	duration := time.Since(start)
	if err == nil {
		err = logman("stop", name, "-ets")
	}
	u.NewProc("ReleaseDC").Call(win, dc)
	u.NewProc("DestroyWindow").Call(win)
	result := fmt.Sprintf("Display %dx%d / rectangle %dx%d\n%d GDI calls in %.3f s\n", sw, sh, w, h, issued, duration.Seconds())
	if err != nil {
		result += err.Error()
	} else if st, e := os.Stat(path); e == nil && st.Size() <= 9<<20 {
		if b, e := os.ReadFile(path); e == nil {
			result += parse(b, w, h)
			os.Remove(path)
		}
	}
	if changed {
		u.NewProc("ChangeDisplaySettingsW").Call(0, 0)
	}
	show(result + fmt.Sprintf("\nMode %d: %s", int32(r), modes))
}
