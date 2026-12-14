package frame

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

func hello() *guestagentv1.GuestMessage {
	return &guestagentv1.GuestMessage{Message: &guestagentv1.GuestMessage_Hello{Hello: &guestagentv1.Hello{ProtocolVersion: 3}}}
}

func raw(payload []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	return append(b, payload...)
}

func TestRoundTrip(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, hello(), MaxGuestAgentSize); err != nil {
		t.Fatal(err)
	}
	started := false
	var got guestagentv1.GuestMessage
	if err := Read(&b, &got, MaxGuestAgentSize, func() { started = true }); err != nil {
		t.Fatal(err)
	}
	if !started || got.GetHello().GetProtocolVersion() != 3 {
		t.Fatalf("got %v started=%v", &got, started)
	}
}

func TestRejects(t *testing.T) {
	valid, _ := proto.Marshal(hello())
	unknownField := protowire.AppendTag(append([]byte{}, valid...), 99, protowire.VarintType)
	unknownField = protowire.AppendVarint(unknownField, 1)
	// The removed open_section { section: 1 } is now unknown.
	inner := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	removed := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), inner)
	oversized := binary.BigEndian.AppendUint32(nil, MaxGuestAgentSize+1)
	cases := map[string][]byte{
		"empty frame":   raw(nil),
		"oversized":     oversized,
		"unknown field": raw(unknownField),
		"removed field": raw(removed),
		"garbage":       raw([]byte{0xff, 0xff, 0xff}),
		"truncated":     raw(valid)[:5],
	}
	for name, input := range cases {
		var m guestagentv1.GuestMessage
		if err := Read(bytes.NewReader(input), &m, MaxGuestAgentSize, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCleanEOF(t *testing.T) {
	var m guestagentv1.GuestMessage
	if err := Read(bytes.NewReader(nil), &m, MaxGuestAgentSize, nil); !errors.Is(err, io.EOF) {
		t.Fatalf("got %v, want io.EOF", err)
	}
}

func FuzzRead(f *testing.F) {
	var b bytes.Buffer
	_ = Write(&b, hello(), MaxGuestAgentSize)
	f.Add(b.Bytes())
	f.Add([]byte{0, 0, 0, 1, 0xff})
	f.Fuzz(func(t *testing.T, input []byte) {
		var m guestagentv1.GuestMessage
		_ = Read(bytes.NewReader(input), &m, MaxGuestAgentSize, nil)
	})
}
