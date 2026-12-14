package link

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// DefaultDevice is the virtio-serial port of the guest agent channel, as the vioserial
// driver of Windows names it.
const DefaultDevice = `\\.\Global\net.osixia.atoll.guest-agent`

// Device opens a virtio-serial port. Overlapped I/O enables deadlines.
func Device(path string) func(context.Context) (Port, error) {
	return func(context.Context) (Port, error) {
		name, err := syscall.UTF16PtrFromString(path)
		if err != nil {
			return nil, err
		}
		handle, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
			syscall.OPEN_EXISTING, syscall.FILE_FLAG_OVERLAPPED, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(handle), path)
		if err := f.SetReadDeadline(time.Time{}); err != nil {
			f.Close()
			return nil, err
		}
		return f, nil
	}
}

// Listen only serves development on Linux.
func Listen(string) (func(context.Context) (Port, error), func(), error) {
	return nil, nil, errors.New("--listen is not available on Windows")
}
