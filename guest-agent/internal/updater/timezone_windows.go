package updater

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"time"
	"unsafe"

	"github.com/osixia/atoll/contracts/regional"
	"golang.org/x/sys/windows"
)

// On Windows, the guest service runs as the system: it sets the time zone
// and the time itself, without its system part (setTimeZone and setTime
// refuse a request on the pipe).
func setTimeZone(string) error { return errRefused }
func setTime(int64) error      { return errRefused }

var (
	icu                  = windows.NewLazySystemDLL("icu.dll")
	getWindowsTimeZoneID = icu.NewProc("ucal_getWindowsTimeZoneID")
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	setSystemTime        = kernel32.NewProc("SetSystemTime")
	windowsZone          = regexp.MustCompile(`^[A-Za-z0-9 .()+-]{1,64}$`)
	errUnknownZone       = errors.New("time zone unknown to Windows")
)

// SetTimeZone sets the time zone of the islet to that of the computer: its
// IANA name, checked, translated by the ICU of Windows (Windows 10 1903 and
// later) to the name of Windows, given to tzutil as one argument.
func SetTimeZone(ctx context.Context, zone string) error {
	if !regional.ValidTimeZone(zone) {
		return errRefused
	}
	id, err := windows.UTF16FromString(zone)
	if err != nil {
		return errRefused
	}
	if err := getWindowsTimeZoneID.Find(); err != nil {
		return err
	}
	out := make([]uint16, 128)
	var status int32
	n, _, _ := getWindowsTimeZoneID.Call(uintptr(unsafe.Pointer(&id[0])), uintptr(len(id)-1), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&status)))
	if status > 0 || int32(n) <= 0 || int(n) >= len(out) {
		return errUnknownZone
	}
	name := windows.UTF16ToString(out[:n])
	if !windowsZone.MatchString(name) {
		return errUnknownZone
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "tzutil.exe", "/s", name).Run()
}

// drift is the difference from the time of the computer under which the
// clock stays as it is: the message took a moment to arrive.
const drift = time.Second

// systemTime is SYSTEMTIME.
type systemTime struct {
	Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds uint16
}

// SetTime sets the clock of the islet to the time of the computer, within
// bounds, as the system: the privilege of setting the time enabled for it.
func SetTime(_ context.Context, unixMillis int64) error {
	if !regional.ValidTime(unixMillis) {
		return errRefused
	}
	want := time.UnixMilli(unixMillis).UTC()
	if time.Until(want).Abs() < drift {
		return nil
	}
	if err := enablePrivilege("SeSystemtimePrivilege"); err != nil {
		return err
	}
	st := systemTime{Year: uint16(want.Year()), Month: uint16(want.Month()), DayOfWeek: uint16(want.Weekday()), Day: uint16(want.Day()),
		Hour: uint16(want.Hour()), Minute: uint16(want.Minute()), Second: uint16(want.Second()), Milliseconds: uint16(want.Nanosecond() / 1e6)}
	if ok, _, err := setSystemTime.Call(uintptr(unsafe.Pointer(&st))); ok == 0 {
		return err
	}
	return nil
}

func enablePrivilege(name string) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return err
	}
	p := windows.Tokenprivileges{PrivilegeCount: 1}
	p.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	return windows.AdjustTokenPrivileges(token, false, &p, 0, nil, nil)
}
