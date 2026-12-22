// Command osixia-atoll-convertvm-agent is the init of the disposable
// conversion VM of a send made safe (ARCHITECTURE.md 11.7, « Rendre sûr »),
// started by package vminit. It receives the documents of one send over the
// virtio-serial port convertrender.Port and sends back nothing but the
// pixels of their pages (package convertrender). The VM has no network, no
// display, no disk: osixia-atoll-agent destroys it once the send ends, and
// nothing of it remains.
//
// The PDF tools of poppler-utils run under an account of their own, in a
// folder of their own; the images are decoded by Go. LibreOffice, on the
// read-only disk of the VM, checked by dm-verity, turns the office
// documents into PDF under the same account, in a root of its own
// (office.go). A document that takes the VM over can only send back
// pixels, which the relay bounds.
package main

import (
	"context"
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/convertrender"
	"github.com/osixia/atoll/agent/internal/vminit"
)

// work is the folder of the document and of the page being drawn, in the
// memory of the VM.
const work = "/work"

func main() {
	kernel := vminit.Start("osixia-atoll-convertvm-agent: ")
	if err := os.Mkdir(work, 0o700); err != nil {
		log.Fatalf("work: %v", err)
	}
	if err := os.Chown(work, vminit.WorkerUID, vminit.WorkerUID); err != nil {
		log.Fatalf("work: %v", err)
	}
	// Without LibreOffice, the PDF and the images are still converted.
	var office *convertrender.OfficeTools
	if root, err := mountOffice(work); err != nil {
		log.Printf("office: %v", err)
	} else {
		office = convertrender.VMOffice(root)
	}
	port, err := vminit.OpenPort(convertrender.Port)
	if err != nil {
		log.Fatal(err)
	}
	// One relay, one send: once it closes or breaks the contract, the VM
	// ends, and osixia-atoll-agent destroys it.
	if err := convertrender.Serve(context.Background(), port, kernel, work, convertrender.VMTools(work, vminit.WorkerUID, office)); err != nil {
		log.Fatal(err)
	}
	log.Fatal("relay closed")
}
