package systemfetch

import (
	"bytes"
	"io"
	"testing"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/systemfetch/v1"
)

func TestPublication(t *testing.T) {
	for _, s := range []string{"http://example.org", "https://u@example.org", "https://example.org/?q", "https://example.org#x", "https://example.org/%2e", "https://example.org/a/../b", "https://example.org:8080", "https://example.org\n"} {
		if _, err := Base(s); err == nil {
			t.Fatalf("invalid root %q", s)
		}
	}
	base, err := Base("https://example.org/os")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "..", "/outside", "../outside", "a/b/..", "repo/%2f", "repo?x"} {
		var buf bytes.Buffer
		if _, err := Get(&buf, base, s, 12); err == nil || buf.Len() > 0 {
			t.Fatal(s)
		}
	}
}

func TestSystemReply(t *testing.T) {
	for _, msg := range []*pb.Reply{nil, {Data: []byte("x"), End: true}, {Data: []byte("abc")}, {Data: []byte("x")}} {
		var buf bytes.Buffer
		if msg != nil {
			if err := frame.Write(&buf, msg, ReplySize); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.ReadAll(&body{r: &buf, left: 2}); err == nil {
			t.Fatal("bad or truncated transfer accepted")
		}
	}
}
