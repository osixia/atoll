package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// vici, the control protocol of charon (strongSwan,
// src/libcharon/plugins/vici/README.md), read here rather than the text of
// swanctl: on its Unix socket, packets each of a length of 32 bits,
// big-endian, then a type of 8 bits, a name for the types that have one,
// and a message of elements. What charon says comes from what it read on
// the Internet: each packet is bounded, the message decoded strictly.

// Types of packets.
const (
	viciCmdRequest    = 0
	viciCmdResponse   = 1
	viciCmdUnknown    = 2
	viciEventRegister = 3
	viciEventConfirm  = 5
	viciEventUnknown  = 6
	viciEvent         = 7
)

// Elements of a message.
const (
	viciSectionStart = 1
	viciSectionEnd   = 2
	viciKeyValue     = 3
	viciListStart    = 4
	viciListItem     = 5
	viciListEnd      = 6
)

const (
	// maxViciPacket bounds a packet read, far above what charon says of a
	// connection of this agent, one tunnel each.
	maxViciPacket = 64 << 10
	// maxViciDepth bounds the sections in one another: a connection, its
	// tunnels, each tunnel.
	maxViciDepth = 8
	// maxViciEvents bounds the connections listed, as many as the tunnels
	// of the configuration (vpnvm.Validate), each with a connection being
	// replaced.
	maxViciEvents = 256
	// viciTimeout is the most a listing waits, as a command (run).
	viciTimeout = 8 * time.Second
)

// viciSection is a section of a message: its values, its lists and its
// sections, each name once.
type viciSection struct {
	values   map[string]string
	lists    map[string][]string
	sections map[string]*viciSection
}

func newViciSection() *viciSection {
	return &viciSection{values: map[string]string{}, lists: map[string][]string{}, sections: map[string]*viciSection{}}
}

func (s *viciSection) has(name string) bool {
	_, value := s.values[name]
	_, list := s.lists[name]
	_, section := s.sections[name]
	return value || list || section
}

// parseVici decodes a message strictly: elements known, closed in order,
// each name once in its section, nothing after.
func parseVici(b []byte) (*viciSection, error) {
	root := newViciSection()
	stack := []*viciSection{root}
	name := func() (string, error) {
		if len(b) < 1 || len(b) < 1+int(b[0]) || b[0] == 0 {
			return "", errors.New("vici: name cut")
		}
		n := string(b[1 : 1+int(b[0])])
		b = b[1+int(b[0]):]
		return n, nil
	}
	value := func() (string, error) {
		if len(b) < 2 || len(b) < 2+int(binary.BigEndian.Uint16(b)) {
			return "", errors.New("vici: value cut")
		}
		n := int(binary.BigEndian.Uint16(b))
		v := string(b[2 : 2+n])
		b = b[2+n:]
		return v, nil
	}
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		current := stack[len(stack)-1]
		switch kind {
		case viciSectionStart:
			n, err := name()
			if err != nil {
				return nil, err
			}
			if current.has(n) || len(stack) > maxViciDepth {
				return nil, fmt.Errorf("vici: section %q", n)
			}
			s := newViciSection()
			current.sections[n] = s
			stack = append(stack, s)
		case viciSectionEnd:
			if len(stack) == 1 {
				return nil, errors.New("vici: section closed twice")
			}
			stack = stack[:len(stack)-1]
		case viciKeyValue:
			n, err := name()
			if err != nil {
				return nil, err
			}
			v, err := value()
			if err != nil {
				return nil, err
			}
			if current.has(n) {
				return nil, fmt.Errorf("vici: value %q twice", n)
			}
			current.values[n] = v
		case viciListStart:
			n, err := name()
			if err != nil {
				return nil, err
			}
			if current.has(n) {
				return nil, fmt.Errorf("vici: list %q twice", n)
			}
			items := []string{}
			for {
				if len(b) == 0 {
					return nil, errors.New("vici: list cut")
				}
				kind := b[0]
				b = b[1:]
				if kind == viciListEnd {
					break
				}
				if kind != viciListItem {
					return nil, fmt.Errorf("vici: element %d in a list", kind)
				}
				v, err := value()
				if err != nil {
					return nil, err
				}
				items = append(items, v)
			}
			current.lists[n] = items
		default:
			return nil, fmt.Errorf("vici: element %d", kind)
		}
	}
	if len(stack) != 1 {
		return nil, errors.New("vici: section not closed")
	}
	return root, nil
}

// viciPacket is a packet of vici: its type, its name and its message.
func viciPacket(kind byte, name string, message []byte) []byte {
	b := make([]byte, 4, 4+2+len(name)+len(message))
	b = append(b, kind)
	if name != "" {
		b = append(b, byte(len(name)))
		b = append(b, name...)
	}
	b = append(b, message...)
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	return b
}

// readViciPacket reads a packet, bounded: its type, the name of an event,
// its message.
func readViciPacket(r io.Reader) (byte, string, []byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return 0, "", nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxViciPacket {
		return 0, "", nil, fmt.Errorf("vici: packet of %d bytes", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, "", nil, err
	}
	kind, b := b[0], b[1:]
	name := ""
	if kind == viciEvent {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return 0, "", nil, errors.New("vici: event without name")
		}
		name, b = string(b[1:1+int(b[0])]), b[1+int(b[0]):]
	}
	return kind, name, b, nil
}

// viciListSAs asks charon, on its socket, the connections it holds: an
// event list-sa for each, then the answer to the command.
func viciListSAs(socket string) (map[string]ikeSA, error) {
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(viciTimeout)); err != nil {
		return nil, err
	}
	return listSAs(conn)
}

// listSAs has the connections listed on conn, open to charon.
func listSAs(conn io.ReadWriter) (map[string]ikeSA, error) {
	if _, err := conn.Write(viciPacket(viciEventRegister, "list-sa", nil)); err != nil {
		return nil, err
	}
	if kind, _, _, err := readViciPacket(conn); err != nil {
		return nil, err
	} else if kind != viciEventConfirm {
		return nil, fmt.Errorf("vici: list-sa not registered (%d)", kind)
	}
	if _, err := conn.Write(viciPacket(viciCmdRequest, "list-sas", nil)); err != nil {
		return nil, err
	}
	sas := map[string]ikeSA{}
	for events := 0; ; {
		kind, name, message, err := readViciPacket(conn)
		if err != nil {
			return nil, err
		}
		switch {
		case kind == viciCmdResponse:
			return sas, nil
		case kind == viciCmdUnknown:
			return nil, errors.New("vici: list-sas unknown")
		case kind == viciEvent && name == "list-sa":
			if events++; events > maxViciEvents {
				return nil, errors.New("vici: too many connections")
			}
			m, err := parseVici(message)
			if err != nil {
				return nil, err
			}
			addSAs(sas, m)
		case kind == viciEvent:
			// Another event, of another client's registration: none here.
		default:
			return nil, fmt.Errorf("vici: packet %d", kind)
		}
	}
}

// addSAs adds to sas the connections of a list-sa event, those of the
// tunnels alone, by their exact keys. A connection is up once established
// with its tunnel, of its name, installed; its address is the first of
// IPv4 the server gave. One being replaced, of the same name, does not hide
// the other up.
func addSAs(sas map[string]ikeSA, m *viciSection) {
	for name, ike := range m.sections {
		if len(name) < 2 || name[0] != 't' || !vpnvm.ValidID(name[1:]) {
			continue
		}
		sa := ikeSA{}
		if ike.values["state"] == "ESTABLISHED" {
			if children := ike.sections["child-sas"]; children != nil {
				for _, child := range children.sections {
					if child.values["name"] == name && child.values["state"] == "INSTALLED" {
						sa.up = true
					}
				}
			}
		}
		for _, v := range ike.lists["local-vips"] {
			if a, err := netip.ParseAddr(v); err == nil && a.Is4() {
				sa.vip = a.String()
				break
			}
		}
		if before, ok := sas[name]; ok && before.up && !sa.up {
			continue
		}
		sas[name] = sa
	}
}
