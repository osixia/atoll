package vpn

import (
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
)

// generationAnswer is an answer of the kernel: a generation, or an error.
func generationAnswer(seq uint32, kind uint16, payload []byte) []byte {
	b := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(payload))
	b = append(b, payload...)
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return b
}

func TestGenerationAnswerIsReadStrictly(t *testing.T) {
	newGen := uint16(nfnlSubsysNFTables<<8 | nftMsgNewGen)
	// nfgenmsg, then NFTA_GEN_ID (big endian) and NFTA_GEN_PROC_PID.
	payload := []byte{0, 0, 0, 0, 8, 0, 1, 0, 0, 0, 0x12, 0x34, 8, 0, 2, 0, 1, 0, 0, 0}
	if g, err := parseGeneration(generationAnswer(1, newGen, payload), 1); err != nil || g != 0x1234 {
		t.Fatalf("generation %#x, %v", g, err)
	}
	if _, err := parseGeneration(generationAnswer(2, newGen, payload), 1); err == nil {
		t.Fatal("answer to another request taken")
	}
	refused := make([]byte, 4)
	code := -int32(syscall.EPERM)
	binary.NativeEndian.PutUint32(refused, uint32(code))
	if _, err := parseGeneration(generationAnswer(1, syscall.NLMSG_ERROR, refused), 1); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("refusal: %v", err)
	}
	for _, bad := range [][]byte{
		{0, 0},
		{0, 0, 0, 0, 2, 0, 1, 0},
		{0, 0, 0, 0, 200, 0, 1, 0, 0, 0, 0, 1},
		{0, 0, 0, 0, 6, 0, 1, 0, 0, 1, 0, 0},
		{0, 0, 0, 0, 8, 0, 2, 0, 0, 0, 0, 1},
	} {
		if g, err := parseGeneration(generationAnswer(1, newGen, bad), 1); err == nil {
			t.Fatalf("malformed answer % x read as %d", bad, g)
		}
	}
}

func TestUnchangedRulesAreNotWrittenAgainWhileNothingChanged(t *testing.T) {
	generation, writes := uint32(7), 0
	l := &Linux{
		Run: func(_ context.Context, path, _ string, _ ...string) (string, error) {
			if path == "/usr/sbin/nft" {
				writes++
				generation++
			}
			return "", nil
		},
		Generation: func() (uint32, error) { return generation, nil },
	}
	ctx := context.Background()
	for range 3 {
		if err := l.nftKept(ctx, "rules"); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 1 {
		t.Fatalf("%d writes of the same rules, nothing changed", writes)
	}
	// Another program changes nf_tables: written again at once.
	generation++
	_ = l.nftKept(ctx, "rules")
	if writes != 2 {
		t.Fatalf("%d writes after another change", writes)
	}
	// Other rules are always written.
	_ = l.nftKept(ctx, "other")
	if writes != 3 {
		t.Fatalf("%d writes after a change of rules", writes)
	}
	// Another change during the write: unknown, written again next time.
	l.Run = func(_ context.Context, path, _ string, _ ...string) (string, error) {
		writes++
		generation += 2
		return "", nil
	}
	_ = l.nftKept(ctx, "third")
	_ = l.nftKept(ctx, "third")
	if writes != 5 {
		t.Fatalf("%d writes, a write mixed with another change kept", writes)
	}
}

func TestRulesWrittenEachTimeWithoutGeneration(t *testing.T) {
	writes := 0
	fail := false
	l := &Linux{Run: func(context.Context, string, string, ...string) (string, error) {
		writes++
		if fail {
			return "", errors.New("nft failed")
		}
		return "", nil
	}}
	_ = l.nftKept(context.Background(), "rules")
	_ = l.nftKept(context.Background(), "rules")
	if writes != 2 {
		t.Fatalf("%d writes without generation", writes)
	}
	// A generation that cannot be read, or a failed write, keeps nothing.
	generation := uint32(1)
	l.Generation = func() (uint32, error) { return generation, nil }
	fail = true
	l.Run = func(context.Context, string, string, ...string) (string, error) {
		writes++
		generation++
		return "", errors.New("nft failed")
	}
	_ = l.nftKept(context.Background(), "rules")
	_ = l.nftKept(context.Background(), "rules")
	if writes != 4 {
		t.Fatalf("%d writes, a failed write kept", writes)
	}
}
