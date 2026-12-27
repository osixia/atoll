package main

import (
	"bytes"
	"errors"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	_ "embed"
)

// varsEntry is what the computer gives the VM at each opening
// (portalOpening of osixia-atoll-agent, browserVars of the tool of islet
// creation): a number of its own, then lines name=value, then new lines up
// to its size.
const (
	varsEntry = "/sys/firmware/qemu_fw_cfg/by_name/opt/net.osixia.atoll/vars/raw"
	varsSize  = 4096
	// varsPeriod: fw_cfg tells nothing when the entry changes, which only
	// happens as a snapshot is restored.
	varsPeriod = 200 * time.Millisecond
)

// The profiles of the browser: a captive portal, the most restricted, that
// of an unknown one; and the browser of islet creation.
const (
	profilePortal   = "portal"
	profileCreation = "creation"
)

// policies are the enterprise policies of Firefox for each profile, shared
// with scripts/vm.sh.
var policies = map[string][]byte{profilePortal: portalPolicies, profileCreation: creationPolicies}

var (
	//go:embed policies/portal.json
	portalPolicies []byte
	//go:embed policies/creation.json
	creationPolicies []byte
)

// opening is one opening of the VM.
type opening struct {
	number, profile, startURL string
}

// parseOpening reads the entry of an opening. A name the VM does not know is
// passed over, as is a page that is not one of the web: the browser stays on
// its blank page.
func parseOpening(b []byte) (opening, error) {
	o := opening{profile: profilePortal}
	if len(b) > varsSize {
		return o, errors.New("too long")
	}
	first, rest, _ := strings.Cut(string(b), "\n")
	if first == "" || len(first) > 64 || strings.ContainsAny(first, "= \x00") {
		return o, errors.New("no number")
	}
	o.number = first
	for line := range strings.SplitSeq(rest, "\n") {
		if line == "" {
			break
		}
		name, value, _ := strings.Cut(line, "=")
		switch name {
		case "profile":
			if value == profileCreation {
				o.profile = profileCreation
			}
		case "start_url":
			if webPage(value) {
				o.startURL = value
			}
		}
	}
	return o, nil
}

// webPage tells whether raw is an address of the web: it becomes an argument
// of Firefox, never one of its options.
func webPage(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && !strings.ContainsAny(raw, " \t\r\x00")
}

// waitOpening waits for an opening other than number.
func waitOpening(number string) opening {
	var last []byte
	for ; ; time.Sleep(varsPeriod) {
		b, err := os.ReadFile(varsEntry)
		if err != nil || bytes.Equal(b, last) {
			if err != nil && last == nil {
				log.Printf("opening: %v", err)
				last = []byte{}
			}
			continue
		}
		last = b
		o, err := parseOpening(b)
		if err != nil {
			log.Printf("opening: %v", err)
			continue
		}
		if o.number != number {
			return o
		}
	}
}
