package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"image/png"
	"io"
	"log"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// fileKinds are the files the interface may take from a key
// (ARCHITECTURE.md 11.6.1): their names, which only narrow the listing, and
// their size.
var fileKinds = map[agentv1.FileKind]struct {
	extensions []string
	maxSize    uint64
}{
	// A logo fits in the 256 KiB of its data URL (policy.MaxLogo).
	agentv1.FileKind_FILE_KIND_LOGO:      {[]string{".png", ".svg"}, 190 << 10},
	agentv1.FileKind_FILE_KIND_WIREGUARD: {[]string{".conf"}, 32 << 10},
	// The certificate of an IKEv2 server (vpn.CanonicalCA), or of the
	// authority of an enterprise network (policy.ReadAuthority).
	agentv1.FileKind_FILE_KIND_CERTIFICATE: {[]string{".pem", ".crt", ".cer", ".der"}, vpn.MaxCA},
	// An export of the policy, read by policy_transfer.go.
	agentv1.FileKind_FILE_KIND_POLICY:                 {[]string{".policy"}, policybundle.MaxFile},
	agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP: {[]string{enrollment.OrganizationExtension}, enrollment.MaxOrganization},
	agentv1.FileKind_FILE_KIND_ENROLLMENT_RESPONSE:    {[]string{enrollment.ResponseExtension}, enrollment.MaxResponse},
	agentv1.FileKind_FILE_KIND_SYSTEM_UPDATE:          {[]string{".iso", installmedia.ManifestName}, maxSystemISO},
	// A catalog of islets, which the interface reads by parts.
	agentv1.FileKind_FILE_KIND_UPDATES: {[]string{catalog.File}, catalog.MaxSize},
	// Read by parts (readIslet): the agent does not look at it.
	agentv1.FileKind_FILE_KIND_ISLET: {[]string{isletfile.Extension}, isletfile.MaxDisk + isletfile.MaxManifest + 1<<20},
	// Read by parts too: the interface decodes it and draws it again.
	agentv1.FileKind_FILE_KIND_WALLPAPER: {wallpaperExtensions, MaxWallpaper},
}

// storageFiles reads and writes the files of the keys (ARCHITECTURE.md
// 11.6.1, « Fichiers »): the USB VM (usbvm.Manager), or the computer when
// it holds the USB (computerFiles).
type storageFiles interface {
	Files(extensions []string, maxSize uint64) ([]*usbvmv1.File, []string, error)
	ReadFile(busID, filePath string, maxSize uint64) ([]byte, error)
	ReadPart(busID, filePath string, offset uint64, length uint32) ([]byte, error)
	NewWrite(busID, dir string) (*usbvm.Write, error)
}

// keysSide is the side that holds the USB: the computer, or the USB VM; nil
// without either.
func keysSide(usb *usbvm.Manager, computer func() storageFiles) storageFiles {
	if c := computer(); c != nil {
		return c
	}
	if usb != nil {
		return usb
	}
	return nil
}

var errNoKeys = errors.New("Les clés USB ne sont pas disponibles sur cet ordinateur.")

// The pictures of the background of the interface, by parts.
var wallpaperExtensions = []string{".png", ".jpg", ".jpeg"}

// MaxWallpaper bounds a picture for the background, as a photo.
const MaxWallpaper = 16 << 20

// maxLogoSide bounds the side of a PNG logo, in pixels.
const maxLogoSide = 4096

// withUSB adds the USB system VM to the local API of the network, call: its
// state to each response, the devices it gives to the environments, among
// those trusted, which the list of the environments says at each request,
// and the files of its keys.
//
// orgRequest gives the request of this computer for a private network of the
// organisation, which ACTION_SAVE_ORG_VPN_REQUEST writes on a key.
//
// The files of the keys are read on the side that holds the USB
// (ARCHITECTURE.md 11.6.1, « Fichiers »): computer gives the reader of the
// computer while it holds the USB, nil otherwise, the USB VM reading them
// then.
func withUSB(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, computer func() storageFiles, trusted func(string) bool, orgRequest func(string) (string, []byte, error), managed *managedIslets, person func() string, station *stationLock) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		// The USB VM of the moment (ARCHITECTURE.md 11.6.5).
		usb := usbNow()
		side := keysSide(usb, computer)
		if r.Action == agentv1.Action_ACTION_USB_READ {
			return readIslet(side, r)
		}
		var err error
		var files []*agentv1.UsbFile
		var unreadable []string
		var logo, authority string
		switch r.Action {
		case agentv1.Action_ACTION_SET_LEND_PREFERENCE:
			applied := lendPolicy.Load()
			if usb == nil || applied == nil {
				err = errors.New("Le réglage des stations d’accueil n’est pas disponible.")
			} else if err = usb.LendMemory.SetPreference((*applied)(), policy.Lend(r.Id)); err == nil {
				usb.LendPolicyChanged()
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		case agentv1.Action_ACTION_USB_FILES, agentv1.Action_ACTION_USB_LOGO, agentv1.Action_ACTION_USB_AUTHORITY:
			switch {
			case side == nil:
				err = errNoKeys
			case r.Action == agentv1.Action_ACTION_USB_FILES:
				files, unreadable, err = listFiles(side, r.FileKind)
			case r.Action == agentv1.Action_ACTION_USB_AUTHORITY:
				var data []byte
				if data, err = read(side, r.UsbFile, agentv1.FileKind_FILE_KIND_CERTIFICATE); err == nil {
					authority, err = policy.ReadAuthority(data)
				}
			default:
				logo, err = readLogo(side, r.UsbFile)
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		case agentv1.Action_ACTION_USB_ATTACH, agentv1.Action_ACTION_USB_DETACH,
			agentv1.Action_ACTION_USB_ACCEPT, agentv1.Action_ACTION_USB_REFUSE, agentv1.Action_ACTION_USB_LEND, agentv1.Action_ACTION_USB_UNLEND, agentv1.Action_ACTION_USB_LEND_FORGET:
			switch {
			// A device of the sockets the computer keeps (kept_usb.go).
			case keptDevice(r.Id):
				err = answerKept(r)
			case usb == nil:
				err = errors.New("Les clés et périphériques USB ne sont pas disponibles sur cet ordinateur.")
			case r.Action == agentv1.Action_ACTION_USB_ATTACH && !trusted(r.Environment):
				err = errors.New("Îlot inconnu.")
			case r.Action == agentv1.Action_ACTION_USB_ATTACH:
				// Only to an islet the agent drives, under its own identity
				// (ARCHITECTURE.md 11.1): no other process of the session may
				// take the stream of a device.
				if domain := managed.registered(r.Environment); domain == nil || domain.owner != person() {
					err = errors.New("Îlot inconnu.")
				} else if station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED {
					auditUSBAt(usb, r.Id, r.Environment, mdmjournal.DeviceRefused, mdmjournal.ReasonLocked)
					err = errComputerLocked
				} else if !domain.ready.Load() {
					auditUSBAt(usb, r.Id, r.Environment, mdmjournal.DeviceRefused, mdmjournal.ReasonIsletStopped)
					err = errors.New("Démarrez d’abord cet îlot.")
				} else if waits, waitErr := managed.usbWaits(ctx, r.Environment, domain, r); waits {
					err = waitErr
				} else {
					// Read again once given: the lock, the lid closed or
					// the vault closed may come meanwhile. One that waits
					// for the service of the islet is given once it
					// answers (managed_boot.go).
					err = domain.attachUSB(ctx, usb, r.Environment, r.Id, func() bool {
						return station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED || usb.IsletsLocked != nil && usb.IsletsLocked()
					})
					if err == nil {
						managed.usbGiven(domain, r)
					}
				}
			case r.Action == agentv1.Action_ACTION_USB_DETACH:
				managed.usbTaken(r)
				// A device goes back to the USB VM only from an islet of the
				// person opened; an islet not checked yet has no definition to
				// change.
				if holder := usb.Holder(r.Id); holder != "" {
					if domain := managed.registered(holder); domain == nil || domain.owner != person() {
						err = errors.New("Périphérique USB inconnu.")
					} else if domain.ready.Load() {
						err = domain.detachUSB(ctx, usb, holder, r.Id, mdmjournal.ReasonPerson)
					} else {
						usb.DetachBecause(r.Id, mdmjournal.ReasonPerson)
					}
				}
			case r.Action == agentv1.Action_ACTION_USB_ACCEPT:
				err = usb.Accept(r.Id)
			case r.Action == agentv1.Action_ACTION_USB_REFUSE:
				err = usb.Refuse(r.Id)
			case r.Action == agentv1.Action_ACTION_USB_LEND:
				err = usb.Lend(r.Id, r.Enabled)
			case r.Action == agentv1.Action_ACTION_USB_LEND_FORGET:
				err = usb.ForgetLend(r.Id)
			case r.Action == agentv1.Action_ACTION_USB_UNLEND:
				err = usb.Unlend(r.Id)
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		case agentv1.Action_ACTION_SAVE_ORG_VPN_REQUEST:
			// Public, written by osixia-atoll-agent: the interface chooses the key.
			var name string
			var data []byte
			if side == nil {
				err = errNoKeys
			} else if name, data, err = orgRequest(r.Id); err == nil {
				var w *usbvm.Write
				var written string
				if w, err = side.NewWrite(r.UsbDevice, ""); err == nil {
					if written, err = w.Write(name, data); err == nil {
						files = []*agentv1.UsbFile{{BusId: r.UsbDevice, Path: written, Size: uint64(len(data))}}
					}
				}
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		case agentv1.Action_ACTION_ENROL_ORG_VPN:
			// The certificate the organisation gave, on a key, read here.
			if r.UsbFile != nil {
				var cert []byte
				if side == nil {
					err = errNoKeys
				} else if cert, err = read(side, r.UsbFile, agentv1.FileKind_FILE_KIND_CERTIFICATE); err == nil {
					r.VpnCertificate, r.UsbFile = string(cert), nil
				}
				if err != nil {
					r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
				}
			}
		case agentv1.Action_ACTION_SAVE:
			// A configuration on a key is read here: its keys never reach the
			// interface.
			// So is the certificate of an IKEv2 server, which the network
			// service decodes strictly.
			if r.UsbFile != nil && r.Vpn.GetIkev2() != nil {
				var ca []byte
				if ca, err = read(side, r.UsbFile, agentv1.FileKind_FILE_KIND_CERTIFICATE); err == nil {
					r.Vpn.Ikev2.Ca, r.UsbFile = string(ca), nil
				} else {
					r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
				}
			} else if r.UsbFile != nil {
				var config string
				if config, err = readWireGuard(side, r.UsbFile); err == nil {
					r.ImportConfig, r.UsbFile = config, nil
				} else {
					r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
				}
			}
		}
		response := call(ctx, r)
		if usb != nil {
			response.UsbVm = usb.Agent()
		}
		if kept := keptInputs.Load(); kept != nil {
			response.UsbVm = usbvm.WithKept(response.UsbVm, kept.Agent())
		}
		response.UsbFiles, response.UsbUnreadable, response.UsbLogo, response.UsbAuthority = files, unreadable, logo, authority
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

// listFiles lists the files of kind on the keys, and the keys it could not
// read.
func listFiles(usb storageFiles, kind agentv1.FileKind) ([]*agentv1.UsbFile, []string, error) {
	k, ok := fileKinds[kind]
	if !ok {
		return nil, nil, errors.New("Type de fichier inconnu.")
	}
	found, unreadable, err := usb.Files(k.extensions, k.maxSize)
	if err != nil {
		return nil, nil, err
	}
	files := make([]*agentv1.UsbFile, 0, len(found))
	for _, f := range found {
		if kind == agentv1.FileKind_FILE_KIND_SYSTEM_UPDATE && !updateFile(f.Path, f.Size) {
			continue
		}
		files = append(files, &agentv1.UsbFile{BusId: f.BusId, Path: f.Path, Size: f.Size})
	}
	return files, unreadable, nil
}

func read(usb storageFiles, f *agentv1.UsbFile, kind agentv1.FileKind) ([]byte, error) {
	if usb == nil {
		return nil, errNoKeys
	}
	if f == nil {
		return nil, errors.New("Choisissez un fichier.")
	}
	return usb.ReadFile(f.BusId, f.Path, fileKinds[kind].maxSize)
}

// readLogo reads a logo and checks it is a PNG or SVG image, whatever its
// name says; it returns it as a data URL.
func readLogo(usb storageFiles, f *agentv1.UsbFile) (string, error) {
	data, err := read(usb, f, agentv1.FileKind_FILE_KIND_LOGO)
	if err != nil {
		return "", err
	}
	kind, err := imageKind(data)
	if err != nil {
		log.Printf("usb: logo %s: %v", f.Path, err)
		return "", errors.New("Ce fichier n’est pas une image PNG ou SVG lisible. Choisissez-en un autre.")
	}
	return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(data), nil
}

// imageKind tells the media type of a PNG or SVG image: a PNG whose
// header decodes within bounds, or an XML document whose root is svg.
func imageKind(data []byte) (string, error) {
	if c, err := png.DecodeConfig(bytes.NewReader(data)); err == nil {
		if c.Width < 1 || c.Height < 1 || c.Width > maxLogoSide || c.Height > maxLogoSide {
			return "", errors.New("PNG size out of bounds")
		}
		return "image/png", nil
	}
	if !utf8.Valid(data) {
		return "", errors.New("neither PNG nor UTF-8")
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	root := ""
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if s, ok := t.(xml.StartElement); ok && root == "" {
			root = s.Name.Local
		}
	}
	if root != "svg" {
		return "", errors.New("root is not svg")
	}
	return "image/svg+xml", nil
}

// readWireGuard reads a WireGuard configuration as text; the network
// service decodes it strictly (vpn.ParseImport).
func readWireGuard(usb storageFiles, f *agentv1.UsbFile) (string, error) {
	data, err := read(usb, f, agentv1.FileKind_FILE_KIND_WIREGUARD)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 || !strings.Contains(string(data), "[Interface]") {
		return "", errors.New("Ce fichier n’est pas une configuration WireGuard. Choisissez-en un autre.")
	}
	return string(data), nil
}

// maxIsletPart bounds a part of an islet file, well within a response of the
// local API. This asks neither the VPN service nor the state of the VMs: an
// import makes thousands of these.
const maxIsletPart = 128 << 10

// readIslet reads a part of an islet file on a key. The bytes go to the
// interface unread: they come from outside, which it knows (ARCHITECTURE.md
// 12.7), and only files named as islets, or as pictures for the background,
// which the interface decodes and draws again, may be read this way.
func readIslet(usb storageFiles, r *agentv1.Request) *agentv1.Response {
	switch {
	case usb == nil:
		return &agentv1.Response{Error: errNoKeys.Error()}
	case r.UsbFile == nil || r.UsbLength == 0 || r.UsbLength > maxIsletPart || !partRead(r.UsbFile.Path):
		return &agentv1.Response{Error: "Ce fichier ne peut pas être lu."}
	}
	data, err := usb.ReadPart(r.UsbFile.BusId, r.UsbFile.Path, r.UsbOffset, r.UsbLength)
	if err != nil {
		return &agentv1.Response{Error: err.Error()}
	}
	return &agentv1.Response{UsbData: data}
}

// partRead tells whether the file at path may be read by parts: an islet
// file or a part of one (a catalog splits the large ones: .atoll.0, .atoll.1…),
// a catalog and its signature, or a picture for the background.
func partRead(path string) bool {
	path = strings.ToLower(path)
	base := path[strings.LastIndexByte(path, '/')+1:]
	return strings.HasSuffix(path, isletfile.Extension) || splitPart.MatchString(path) ||
		base == catalog.File || base == catalog.SignatureFile ||
		slices.ContainsFunc(wallpaperExtensions, func(e string) bool { return strings.HasSuffix(path, e) })
}

// splitPart is a part of a large islet file of a catalog.
var splitPart = regexp.MustCompile(`\` + isletfile.Extension + `\.[0-9]{1,4}$`)
