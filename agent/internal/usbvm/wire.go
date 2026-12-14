// Package usbvm runs the USB system VM for osixia-atoll-agent (ARCHITECTURE.md
// 11.6.1): its libvirt definition, its start and restart, the inventory its
// agent sends over a virtio-serial port, and the relay of its devices to the
// environments. The VM is not trusted: every message is decoded strictly and
// validated.
package usbvm

import "regexp"

// Port is the name of the virtio-serial port between the VM and osixia-atoll-agent.
const Port = "net.osixia.atoll.usbvm"

// StreamPort is the vsock port of the VM where osixia-atoll-agent opens a stream
// for each device given to an environment, and for each listing or reading
// of the files of a storage device.
const StreamPort = 3240

// MaxFrame bounds the frames of the VM.
const MaxFrame = 64 << 10

// MaxFile bounds the frames of a list of files and of the content of a file,
// 512 KiB and its envelope.
const MaxFile = 512<<10 + 1024

// busID is a sysfs USB device identifier: bus, then ports through hubs.
var busID = regexp.MustCompile(`^[1-9][0-9]{0,2}-[1-9][0-9]{0,2}(\.[1-9][0-9]{0,2}){0,6}$`)

// ValidBusID tells whether s is a sysfs USB device identifier, such as
// "1-2.3".
func ValidBusID(s string) bool { return busID.MatchString(s) }

// MaxWrite bounds a part of a file written on a key (WriteFile), within
// MaxFile, the frame of a request of files, with its envelope; MaxWritten,
// the whole file, a picture of the policy.
const (
	MaxWrite   = 256 << 10
	MaxWritten = 9 << 40
)

// writeName is the name of a file written on a key: a letter or a digit,
// then letters, digits, dots, hyphens and underscores, an extension.
var writeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}(\.[A-Za-z0-9]{1,8})$`)

// ValidWriteName tells whether name may be written on a key: no path,
// nothing a file system of a key refuses.
func ValidWriteName(name string) bool { return writeName.MatchString(name) }

// writeDir is the name of a folder written on a key: as a name, without
// extension.
var writeDir = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ValidWriteDir tells whether dir may be a folder written at the root of a
// key, empty for none.
func ValidWriteDir(dir string) bool { return dir == "" || writeDir.MatchString(dir) }

// The raw sound of the sound cards of the VM (AudioPlay, AudioRecord):
// 48 kHz, signed 16 bits little endian, two channels played, one recorded.
const (
	AudioRate           = 48000
	AudioPlayChannels   = 2
	AudioRecordChannels = 1
)
