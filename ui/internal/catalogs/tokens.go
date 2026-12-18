package catalogs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// The tokens of private catalogs, by address (ARCHITECTURE.md 12.9): the
// access of the person, kept by osixia-atoll-ui in their space (Catalogs.Tokens);
// the trust in a catalog, its key, stays with osixia-atoll-agent.
const tokensFile = "tokens.json"

func (c *Catalogs) tokensPath() string {
	dir := c.Tokens
	if dir == "" {
		dir = c.State
	}
	return filepath.Join(dir, "catalogs", tokensFile)
}

func (c *Catalogs) readTokens() map[string]string {
	tokens := map[string]string{}
	b, err := os.ReadFile(c.tokensPath())
	if err == nil {
		if json.Unmarshal(b, &tokens) != nil || tokens == nil {
			return map[string]string{}
		}
	}
	return tokens
}

// Token gives the token of the catalog at address, empty without one.
func (c *Catalogs) Token(address string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readTokens()[address]
}

// ForgetToken removes the credential when a catalog is removed.
func (c *Catalogs) ForgetToken(address string) error { return c.saveToken(address, "") }

// Keep the address as the export selector. An imported credential can
// only open the same server and publisher, even at a reused address.
func binding(address, pin string, key []byte) string {
	sum := sha256.Sum256([]byte(address + "\x00" + pin + "\x00" + string(key)))
	return hex.EncodeToString(sum[:]) + ":"
}
func (c *Catalogs) PinnedToken(address, pin string, key []byte) string {
	if pin == "" {
		return ""
	}
	token, ok := strings.CutPrefix(c.Token(address), binding(address, pin, key))
	if !ok || CheckToken(token) != nil {
		return ""
	}
	return token
}
func (c *Catalogs) SetPinnedToken(address, pin string, key []byte, token string) error {
	if err := CheckToken(token); err != nil {
		return err
	}
	if token != "" {
		if pin == "" {
			return ErrIdentity
		}
		token = binding(address, pin, key) + token
	}
	return c.saveToken(address, token)
}
func (c *Catalogs) saveToken(address, token string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	tokens := c.readTokens()
	if token == "" {
		if _, ok := tokens[address]; !ok {
			return nil
		}
		delete(tokens, address)
	} else {
		tokens[address] = token
	}
	b, err := json.Marshal(tokens)
	if err != nil {
		return err
	}
	dir := filepath.Dir(c.tokensPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tokens-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(b)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(errors.New("catalogs: tokens"), err)
	}
	return os.Rename(f.Name(), c.tokensPath())
}
