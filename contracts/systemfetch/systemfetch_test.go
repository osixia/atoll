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

func TestRangeFrames(t *testing.T) {
	base, _ := Base("https://example.org")
	for _, offset := range []int64{-1, 6, 7} {
		var buf bytes.Buffer
		if _, _, err := GetFrom(&buf, base, "file", 6, offset); err == nil || buf.Len() != 0 {
			t.Fatal(offset)
		}
	}
	for _, seq := range [][]*pb.Reply{
		{{Data: []byte("ab"), Restart: true}},
		{{Data: []byte("a")}, {Data: []byte("b"), Restart: true}},
		{{End: true, Restart: true}},
	} {
		var buf bytes.Buffer
		for _, msg := range seq {
			if err := frame.Write(&buf, msg, ReplySize); err != nil {
				t.Fatal(err)
			}
		}
		if err := frame.Write(&buf, &pb.Reply{End: true}, ReplySize); err != nil {
			t.Fatal(err)
		}
		b := &body{r: &buf, left: 5}
		if len(seq) > 1 {
			offset := int64(1)
			if err := b.next(&offset); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.ReadAll(b); err == nil {
			t.Fatal("misplaced restart accepted")
		}
	}
}
