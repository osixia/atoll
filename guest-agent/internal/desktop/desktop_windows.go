// Package desktop asks the session for the two things the send command
// cannot do on its own, having no window: the file chooser of Windows and a
// message when a send cannot start (ARCHITECTURE.md 11.7).
package desktop

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	comdlg32              = windows.NewLazySystemDLL("comdlg32.dll")
	getOpenFileName       = comdlg32.NewProc("GetOpenFileNameW")
	commDlgExtendedError  = comdlg32.NewProc("CommDlgExtendedError")
	errChooserTooManyFile = errors.New("too many files chosen")
)

const (
	// maxChosen bounds the files chosen, as the guest agent bounds a request.
	maxChosen = 4096
	// chooserChars holds the chosen names: a folder, then each name.
	chooserChars = 1 << 16

	ofnHideReadOnly       = 0x4
	ofnNoChangeDir        = 0x8
	ofnAllowMultiSelect   = 0x200
	ofnPathMustExist      = 0x800
	ofnFileMustExist      = 0x1000
	ofnExplorer           = 0x80000
	ofnNoDereferenceLinks = 0x100000
	fnerrBufferTooSmall   = 0x3003
	mbTopMost             = 0x40000
)

// openFileName is OPENFILENAMEW.
type openFileName struct {
	structSize    uint32
	owner         uintptr
	instance      uintptr
	filter        *uint16
	customFilter  *uint16
	maxCustFilter uint32
	filterIndex   uint32
	file          *uint16
	maxFile       uint32
	fileTitle     *uint16
	maxFileTitle  uint32
	initialDir    *uint16
	title         *uint16
	flags         uint32
	fileOffset    uint16
	fileExtension uint16
	defExt        *uint16
	custData      uintptr
	hook          uintptr
	templateName  *uint16
	reserved      uintptr
	reservedWord  uint32
	flagsEx       uint32
}

// ChooseFiles opens the file chooser of Windows and returns the chosen files;
// none when the person closes it. A shortcut is sent as it is, not followed.
func ChooseFiles(context.Context) ([]string, error) {
	// The chooser runs in a single-threaded COM apartment, on this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil {
		defer windows.CoUninitialize()
	}
	buf := make([]uint16, chooserChars)
	title, _ := windows.UTF16PtrFromString("Envoyer des fichiers")
	filter := windows.StringToUTF16("Tous les fichiers\x00*.*\x00")
	o := &openFileName{
		file: &buf[0], maxFile: uint32(len(buf)), title: title, filter: &filter[0], filterIndex: 1,
		flags: ofnExplorer | ofnAllowMultiSelect | ofnFileMustExist | ofnPathMustExist | ofnNoDereferenceLinks | ofnHideReadOnly | ofnNoChangeDir,
	}
	o.structSize = uint32(unsafe.Sizeof(*o))
	if r, _, _ := getOpenFileName.Call(uintptr(unsafe.Pointer(o))); r == 0 {
		code, _, _ := commDlgExtendedError.Call()
		switch code {
		case 0:
			return nil, nil
		case fnerrBufferTooSmall:
			return nil, errChooserTooManyFile
		}
		return nil, errors.New("file chooser failed")
	}
	return chosen(buf)
}

// chosen reads the answer of the chooser: one full path, or a folder then
// names, each ended by a NUL, the list by a second one.
func chosen(buf []uint16) ([]string, error) {
	var parts []string
	for start, i := 0, 0; i < len(buf); i++ {
		if buf[i] != 0 {
			continue
		}
		if i == start {
			break
		}
		parts = append(parts, windows.UTF16ToString(buf[start:i]))
		if len(parts) > maxChosen+1 {
			return nil, errChooserTooManyFile
		}
		start = i + 1
	}
	switch len(parts) {
	case 0:
		return nil, nil
	case 1:
		if !filepath.IsAbs(parts[0]) {
			return nil, errors.New("unexpected file chooser answer")
		}
		return parts, nil
	}
	dir := parts[0]
	if !filepath.IsAbs(dir) {
		return nil, errors.New("unexpected file chooser answer")
	}
	var paths []string
	for _, name := range parts[1:] {
		if name != filepath.Base(name) || name == "." || name == ".." {
			return nil, errors.New("unexpected file chooser answer")
		}
		paths = append(paths, filepath.Join(dir, name))
	}
	return paths, nil
}

// Notify shows a message to the person.
func Notify(summary, body string) error {
	text, err := windows.UTF16PtrFromString(body)
	if err != nil {
		return err
	}
	caption, err := windows.UTF16PtrFromString(summary)
	if err != nil {
		return err
	}
	_, err = windows.MessageBox(0, text, caption, windows.MB_OK|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND|mbTopMost)
	return err
}
