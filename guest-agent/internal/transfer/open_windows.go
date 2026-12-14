package transfer

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultDevice is the virtio-serial files port, as the vioserial driver of
// Windows names it.
const DefaultDevice = `\\.\Global\net.osixia.atoll.files`

// zoneIdentifier is the mark of the web: a file come from elsewhere (zone 3),
// which Office opens in protected view and the system checks before running.
const zoneIdentifier = "[ZoneTransfer]\r\nZoneId=3\r\n"

// openRegular opens a file to send without following a reparse point
// (symbolic link, junction, or another) put in its place since the offer: the
// reparse point itself is opened, then refused.
func openRegular(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Shared with a program that has it open, such as Word. A change during the
	// send shows only in its size, as on Linux.
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, errors.New("not a regular file")
	}
	return os.NewFile(uintptr(h), path), nil
}

// freeSpace returns the bytes available to the person under path.
func freeSpace(path string) (uint64, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(name, &free, nil, nil); err != nil {
		return 0, err
	}
	return free, nil
}

func isNotEmpty(err error) bool { return errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) }

// markOrigin writes the mark of the web in the Zone.Identifier stream of f,
// opened by its handle, so that no name of the folder can lead it elsewhere.
func markOrigin(f *os.File) error {
	stream, err := windows.NewNTUnicodeString(":Zone.Identifier")
	if err != nil {
		return err
	}
	attrs := &windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(f.Fd()), ObjectName: stream}
	attrs.Length = uint32(unsafe.Sizeof(*attrs))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, windows.FILE_GENERIC_WRITE|windows.SYNCHRONIZE, attrs, &iosb, nil,
		windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_CREATE, windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE, 0, 0); err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var n uint32
	return windows.WriteFile(h, []byte(zoneIdentifier), &n, nil)
}
