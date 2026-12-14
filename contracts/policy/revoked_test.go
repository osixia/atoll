package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The keys an organisation revokes are read strictly: Ed25519 public keys.
func TestRevokedKeys(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for policy, ok := range map[string]bool{
		`{"revokedKeys":["` + key + `"]}`:      true,
		`{"revokedKeys":["` + key[:62] + `"]}`: false,
		`{"revokedKeys":["not hex"]}`:          false,
	} {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := LoadOrganization(path)
		if (err == nil) != ok {
			t.Errorf("%s: %v", policy, err)
		}
		if ok && (len(p.RevokedKeys) != 1 || p.RevokedKeys[0] != key) {
			t.Errorf("%s: read %v", policy, p.RevokedKeys)
		}
	}
}
