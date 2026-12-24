package mdmfetch

import (
	"bytes"
	"io"
	"testing"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmfetch/v1"
	"github.com/osixia/atoll/contracts/mdmexchange/wire"
	"google.golang.org/protobuf/proto"
)

func TestOrigin(t *testing.T) {
	for s, want := range map[string]uint16{"https://mdm.example.org": 443, "https://mdm.example.org:8443": 8443, "https://[2001:db8::1]:444": 444} {
		if u, port, err := Origin(s); err != nil || port != want || u.String() != s {
			t.Error(s, port, err)
		}
	}
	for _, s := range []string{"", "http://example.org", "https://", "https://:443", "https://example.org:", "https://example.org:0", "https://example.org:65536",
		"https://u@example.org", "https://example.org/", "https://example.org/a", "https://example.org?", "https://example.org?q", "https://example.org#x",
		"https://example.org\n", "HTTPS://example.org", "https://[fe80::1%25eth0]"} {
		if _, _, err := Origin(s); err == nil {
			t.Errorf("%q taken", s)
		}
	}
}

// peer answers what it is given and drops what it is told.
type peer struct{ io.Reader }

func (peer) Write(b []byte) (int, error) { return len(b), nil }

func TestResultChecked(t *testing.T) {
	give := func(m proto.Message) peer {
		var b bytes.Buffer
		if err := frame.Write(&b, m, ResultSize+100); err != nil {
			t.Fatal(err)
		}
		return peer{&b}
	}
	for name, r := range map[string]*pb.Result{
		"nothing answered": {Outcome: pb.Outcome_OUTCOME_ANSWERED},
		"no outcome":       {Answer: []byte("x")},
		"unknown outcome":  {Outcome: 99},
		"stray answer":     {Outcome: pb.Outcome_OUTCOME_REFUSED, Answer: []byte("x")},
		"stray wait":       {Outcome: pb.Outcome_OUTCOME_CLOCK, AfterSeconds: 1},
		"long wait":        {Outcome: pb.Outcome_OUTCOME_BUSY, AfterSeconds: 3601},
		"too large":        {Outcome: pb.Outcome_OUTCOME_ANSWERED, Answer: make([]byte, wire.Max+1)},
	} {
		if _, err := Carry(give(r), nil, []byte("m")); err == nil {
			t.Error(name, "taken")
		}
	}
	largest := &pb.Result{Outcome: pb.Outcome_OUTCOME_ANSWERED, Answer: make([]byte, wire.Max)}
	if r, err := Carry(give(largest), make([]byte, wire.MaxCertificate), make([]byte, wire.Max)); err != nil || len(r.Answer) != wire.Max {
		t.Error(err)
	}
	for _, key := range [][]byte{{4}, make([]byte, 65), bytes.Repeat([]byte{4}, 65)} {
		if _, err := Begin(give(&pb.Key{Public: key}), "https://example.org", nil); err == nil {
			t.Errorf("key %x taken", key)
		}
	}
}
