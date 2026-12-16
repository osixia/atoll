package main

import (
	"github.com/osixia/atoll/agent/internal/usbfiles"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// store lists and reads the files of the keys of the VM (ARCHITECTURE.md
// 11.6.1), one listing, reading or writing at a time; shared with
// osixia-atoll-agent, which reads the keys the same way when the computer holds the
// USB.
var store = &usbfiles.Store{Block: "/sys/block", Dev: "/dev", Mounts: "/mnt", Wake: wakeDisks, OpenISO: openUpdateISO, UpdateWrites: true}

func listFiles(r *usbvmv1.ListFiles) *usbvmv1.FileList { return store.List(r) }

func readFile(r *usbvmv1.ReadFile) *usbvmv1.FileContent { return store.Read(r) }
