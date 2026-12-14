package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// encodeVici writes a message as charon does, names in order.
func encodeVici(s *viciSection) []byte {
	var b bytes.Buffer
	name := func(n string) { b.WriteByte(byte(len(n))); b.WriteString(n) }
	value := func(v string) { _ = binary.Write(&b, binary.BigEndian, uint16(len(v))); b.WriteString(v) }
	for _, n := range sortedKeys(s.values) {
		b.WriteByte(viciKeyValue)
		name(n)
		value(s.values[n])
	}
	for _, n := range sortedKeys(s.lists) {
		b.WriteByte(viciListStart)
		name(n)
		for _, v := range s.lists[n] {
			b.WriteByte(viciListItem)
			value(v)
		}
		b.WriteByte(viciListEnd)
	}
	for _, n := range sortedKeys(s.sections) {
		b.WriteByte(viciSectionStart)
		name(n)
		b.Write(encodeVici(s.sections[n]))
		b.WriteByte(viciSectionEnd)
	}
	return b.Bytes()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// listSA is a list-sa event of charon: the connection name in state, with
// the address vip when given, and its tunnel, of child, in childState.
func listSA(name, state, vip, child, childState string) *viciSection {
	ike := newViciSection()
	ike.values["uniqueid"], ike.values["version"], ike.values["state"] = "1", "2", state
	ike.values["remote-host"] = "198.51.100.7"
	if vip != "" {
		ike.lists["local-vips"] = []string{vip}
	}
	children := newViciSection()
	if child != "" {
		c := newViciSection()
		c.values["name"], c.values["uniqueid"], c.values["state"] = child, "1", childState
		children.sections[child+"-1"] = c
	}
	ike.sections["child-sas"] = children
	root := newViciSection()
	root.sections[name] = ike
	return root
}

// fakeCharon answers list-sas on a socket, with the events sas gives at
// each listing.
func fakeCharon(t *testing.T, sas func() []*viciSection) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "charon.vici")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	t.Cleanup(func() { l.Close(); wait.Wait() })
	wait.Add(1)
	go func() {
		defer wait.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			serveVici(t, conn, sas())
		}
	}()
	return socket
}

// readRequest reads a packet a client sends: its type and its name.
func readRequest(r io.Reader) (byte, string, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return 0, "", err
	}
	b := make([]byte, binary.BigEndian.Uint32(size[:]))
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, "", err
	}
	return b[0], string(b[2 : 2+int(b[1])]), nil
}

func serveVici(t *testing.T, conn net.Conn, events []*viciSection) {
	defer conn.Close()
	if kind, name, err := readRequest(conn); err != nil || kind != viciEventRegister || name != "list-sa" {
		t.Errorf("register %d %q %v", kind, name, err)
		return
	}
	_, _ = conn.Write(viciPacket(viciEventConfirm, "", nil))
	if kind, name, err := readRequest(conn); err != nil || kind != viciCmdRequest || name != "list-sas" {
		t.Errorf("command %d %q %v", kind, name, err)
		return
	}
	for _, e := range events {
		_, _ = conn.Write(viciPacket(viciEvent, "list-sa", encodeVici(e)))
	}
	_, _ = conn.Write(viciPacket(viciCmdResponse, "", nil))
}

// The state charon gives, by vici: up only established with its own tunnel
// installed, its address; a connection not of a tunnel ignored; one being
// replaced does not hide the other up.
func TestViciListSAs(t *testing.T) {
	socket := fakeCharon(t, func() []*viciSection {
		return []*viciSection{
			listSA("t0123456789ab", "ESTABLISHED", "10.8.0.12", "t0123456789ab", "INSTALLED"),
			listSA("t0123456789ab", "CONNECTING", "", "", ""),
			listSA("tffffffffffff", "CONNECTING", "", "", ""),
			listSA("taaaaaaaaaaaa", "ESTABLISHED", "10.8.0.13", "other", "INSTALLED"),
			listSA("tbbbbbbbbbbbb", "ESTABLISHED", "10.8.0.14", "tbbbbbbbbbbbb", "REKEYING"),
			listSA("other", "ESTABLISHED", "", "other", "INSTALLED"),
		}
	})
	sas, err := viciListSAs(socket)
	if err != nil {
		t.Fatal(err)
	}
	if sa := sas["t0123456789ab"]; !sa.up || sa.vip != "10.8.0.12" {
		t.Fatalf("up %+v", sa)
	}
	if sas["tffffffffffff"].up || sas["taaaaaaaaaaaa"].up || sas["tbbbbbbbbbbbb"].up || len(sas) != 4 {
		t.Fatalf("%+v", sas)
	}
}

// A message is decoded strictly: element unknown, cut, not closed, closed
// twice, a name twice, too deep.
func TestParseViciStrict(t *testing.T) {
	good := encodeVici(listSA("t0123456789ab", "ESTABLISHED", "10.8.0.12", "t0123456789ab", "INSTALLED"))
	if _, err := parseVici(good); err != nil {
		t.Fatal(err)
	}
	deep := bytes.Repeat([]byte{viciSectionStart, 1, 'a'}, maxViciDepth+1)
	deep = append(deep, bytes.Repeat([]byte{viciSectionEnd}, maxViciDepth+1)...)
	for name, b := range map[string][]byte{
		"unknown":      {9},
		"cut":          good[:len(good)-3],
		"not closed":   {viciSectionStart, 1, 'a'},
		"closed twice": {viciSectionEnd},
		"value cut":    {viciKeyValue, 1, 'a', 0, 9, 'x'},
		"name cut":     {viciKeyValue, 9, 'a'},
		"empty name":   {viciKeyValue, 0, 0, 0},
		"twice":        {viciKeyValue, 1, 'a', 0, 0, viciKeyValue, 1, 'a', 0, 0},
		"list twice":   {viciKeyValue, 1, 'a', 0, 0, viciListStart, 1, 'a', viciListEnd},
		"list cut":     {viciListStart, 1, 'a', viciListItem, 0, 0},
		"in a list":    {viciListStart, 1, 'a', viciKeyValue, viciListEnd},
		"too deep":     deep,
	} {
		if _, err := parseVici(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A packet too long, or empty, is refused before it is read; a listing
// refused by charon fails.
func TestViciPacketsBounded(t *testing.T) {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(maxViciPacket+1))
	if _, _, _, err := readViciPacket(&b); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("too long: %v", err)
	}
	if _, _, _, err := readViciPacket(bytes.NewReader([]byte{0, 0, 0, 0})); err == nil {
		t.Fatal("empty accepted")
	}
	if _, _, _, err := readViciPacket(bytes.NewReader([]byte{0, 0, 0, 2, viciEvent, 5})); err == nil {
		t.Fatal("event name cut accepted")
	}
	refused := struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(viciPacket(viciEventUnknown, "", nil)), io.Discard}
	if _, err := listSAs(refused); err == nil {
		t.Fatal("registration refused, listed")
	}
	unknown := struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(append(viciPacket(viciEventConfirm, "", nil), viciPacket(viciCmdUnknown, "", nil)...)), io.Discard}
	if _, err := listSAs(unknown); err == nil {
		t.Fatal("command unknown, listed")
	}
}
