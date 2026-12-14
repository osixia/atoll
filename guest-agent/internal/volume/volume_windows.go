package volume

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"syscall"
	"unsafe"
)

// Core Audio of Windows, through COM, by the order of the methods in the
// interfaces of its SDK (mmdeviceapi.h, endpointvolume.h).
var (
	ole32            = syscall.NewLazyDLL("ole32.dll")
	coInitializeEx   = ole32.NewProc("CoInitializeEx")
	coUninitialize   = ole32.NewProc("CoUninitialize")
	coCreateInstance = ole32.NewProc("CoCreateInstance")

	clsidEnumerator = syscall.GUID{Data1: 0xBCDE0395, Data2: 0xE52F, Data3: 0x467C, Data4: [8]byte{0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E}}
	iidEnumerator   = syscall.GUID{Data1: 0xA95664D2, Data2: 0x9614, Data3: 0x4F35, Data4: [8]byte{0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6}}
	iidVolume       = syscall.GUID{Data1: 0x5CDF2C82, Data2: 0x841E, Data3: 0x4546, Data4: [8]byte{0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A}}
)

const (
	clsctxAll = 0x17
	eRender   = 0
	eCapture  = 1
	eConsole  = 0

	methodRelease           = 2
	enumeratorDefaultDevice = 4
	deviceActivate          = 3
	volumeSetMasterScalar   = 7
	volumeSetMute           = 14
)

// comObject is a COM object, whose first word points to its methods.
type comObject struct{ methods *[16]uintptr }

// call calls a method of a COM object.
func call(object *comObject, method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(object.methods[method], append([]uintptr{uintptr(unsafe.Pointer(object))}, args...)...)
	if int32(r) < 0 {
		return fmt.Errorf("COM error %#x", uint32(r))
	}
	return nil
}

func release(object *comObject) { _ = call(object, methodRelease) }

func pin(context.Context) error {
	// COM belongs to the thread that starts it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := coInitializeEx.Call(0, 0); int32(r) < 0 {
		return fmt.Errorf("COM error %#x", uint32(r))
	}
	defer coUninitialize.Call()
	var enumerator *comObject
	r, _, _ := coCreateInstance.Call(uintptr(unsafe.Pointer(&clsidEnumerator)), 0, clsctxAll,
		uintptr(unsafe.Pointer(&iidEnumerator)), uintptr(unsafe.Pointer(&enumerator)))
	if int32(r) < 0 {
		return fmt.Errorf("COM error %#x", uint32(r))
	}
	defer release(enumerator)
	return errors.Join(pinDevice(enumerator, eRender), pinDevice(enumerator, eCapture))
}

func pinDevice(enumerator *comObject, flow uintptr) error {
	var device, volume *comObject
	if err := call(enumerator, enumeratorDefaultDevice, flow, eConsole, uintptr(unsafe.Pointer(&device))); err != nil {
		return err
	}
	defer release(device)
	if err := call(device, deviceActivate, uintptr(unsafe.Pointer(&iidVolume)), clsctxAll, 0, uintptr(unsafe.Pointer(&volume))); err != nil {
		return err
	}
	defer release(volume)
	// A float goes in the register of its position, where SyscallN copies each
	// argument too.
	if err := call(volume, volumeSetMasterScalar, uintptr(math.Float32bits(1)), 0); err != nil {
		return err
	}
	return call(volume, volumeSetMute, 0, 0)
}
