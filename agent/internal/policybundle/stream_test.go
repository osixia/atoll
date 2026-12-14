package policybundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

func TestStreamAuthentication(t *testing.T) {
	data := bytes.Repeat([]byte("données"), ChunkSize/2)
	for i := range data {
		data[i] ^= byte(i / ChunkSize)
	}
	sum := sha256.Sum256(data)
	print := hex.EncodeToString(sum[:])
	for _, password := range []string{"", "password"} {
		manifest, sealed, err := Seal(policy.Policy{}, password, false)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := Open(manifest, password)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err = sealed.SealStream(print, int64(len(data)), bytes.NewReader(data), &output); err != nil {
			t.Fatal(err)
		}
		var result bytes.Buffer
		if err = opened.OpenStream(print, int64(len(data)), bytes.NewReader(output.Bytes()), &result); err != nil || !bytes.Equal(result.Bytes(), data) {
			t.Fatalf("round trip: %v", err)
		}
		encoded := output.Bytes()
		changed := bytes.Clone(encoded)
		changed[10] ^= 1
		reordered := bytes.Clone(encoded)
		overhead := 5
		if password != "" {
			overhead += 28
		}
		block := ChunkSize + overhead
		if len(reordered) > 2*block {
			copy(reordered[:block], encoded[block:2*block])
			copy(reordered[block:2*block], encoded[:block])
		}
		for name, input := range map[string][]byte{"truncated": encoded[:len(encoded)-1], "changed": changed, "tail": append(bytes.Clone(encoded), 1), "reordered": reordered} {
			if err = opened.OpenStream(print, int64(len(data)), bytes.NewReader(input), &bytes.Buffer{}); err == nil {
				t.Fatalf("%s accepted (protected %v)", name, password != "")
			}
		}
		if password != "" {
			_, other, _ := Seal(policy.Policy{}, password, false)
			if err = other.OpenStream(print, int64(len(data)), bytes.NewReader(encoded), &bytes.Buffer{}); err == nil {
				t.Fatal("stream from another archive accepted")
			}
		}
	}
}
func BenchmarkStream(b *testing.B) {
	data := bytes.Repeat([]byte("x"), 8<<20)
	sum := sha256.Sum256(data)
	print := hex.EncodeToString(sum[:])
	_, bundle, err := Seal(policy.Policy{}, "0123456789ABCDEFGHJKMNPQ", true)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		if err := bundle.SealStream(print, int64(len(data)), bytes.NewReader(data), io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}
