package netvm

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/strict"
)

// The store holds the configuration of the VM, the connections with their
// secrets: a file of root's alone, written whole, decoded strictly and
// validated as what the VM receives.
const maxStore = MaxFrame

// CheckStore tells whether the store at path reads, for a return to the
// version of Atoll before (ARCHITECTURE.md 13.3).
func CheckStore(path string) error {
	_, err := readStore(path)
	return err
}

func readStore(path string) (*netvmv1.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStore+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStore {
		return nil, os.ErrInvalid
	}
	var c netvmv1.Config
	if err := strict.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if err := ValidateConfig(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// writeStore writes the store atomically.
func writeStore(path string, c *netvmv1.Config) error {
	return agentipc.Explain("network: settings", agentipc.NotSaved, writeStoreFile(path, c))
}

func writeStoreFile(path string, c *netvmv1.Config) error {
	b, err := proto.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".network-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// newID is a new identifier of connection, 12 hexadecimal digits.
func newID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// hostConnections are where NetworkManager of the host keeps its
// connections: those it was given, and those netplan writes for it at each
// start, as Ubuntu does.
var hostConnections = []string{"/etc/NetworkManager/system-connections", "/run/NetworkManager/system-connections"}

// importHost takes over the Wi-Fi networks NetworkManager of the host
// knew, open or with a password, when the store does not exist yet: the
// cards going to the VM, the computer joins them again without asking. Its
// files are the host's own, root's; each connection is still validated as
// any other, and those of enterprise networks, or written otherwise, are
// left out.
func importHost(dirs ...string) []*netvmv1.Connection {
	var files []string
	for _, dir := range dirs {
		found, _ := filepath.Glob(filepath.Join(dir, "*.nmconnection"))
		files = append(files, found...)
	}
	var list []*netvmv1.Connection
	seen := map[string]bool{}
	for _, file := range files {
		n := readKeyfile(file)
		if n == nil || seen[string(n.Ssid)] || len(list) == MaxConnections {
			continue
		}
		id, err := newID()
		if err != nil {
			return list
		}
		n.Id = id
		if err := ValidateConfig(&netvmv1.Config{Connections: []*netvmv1.Connection{n}}); err != nil {
			log.Printf("netvm: %s not taken over: %v", filepath.Base(file), err)
			continue
		}
		seen[string(n.Ssid)] = true
		list = append(list, n)
	}
	return list
}

// readKeyfile reads a Wi-Fi connection of NetworkManager, nil for another
// one.
func readKeyfile(path string) *netvmv1.Connection {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	values := map[string]string{}
	section := ""
	scanner := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line[1 : len(line)-1]
		default:
			if k, v, ok := strings.Cut(line, "="); ok {
				values[section+"."+k] = v
			}
		}
	}
	if values["connection.type"] != "wifi" && values["connection.type"] != "802-11-wireless" || values["wifi.mode"] != "" && values["wifi.mode"] != "infrastructure" {
		return nil
	}
	ssid, ok := keyfileSSID(values["wifi.ssid"])
	if !ok {
		return nil
	}
	n := &netvmv1.Connection{Ssid: ssid, Hidden: values["wifi.hidden"] == "true"}
	switch values["wifi-security.key-mgmt"] {
	case "":
		n.Security = netvmv1.Security_SECURITY_OPEN
	case "wpa-psk", "sae":
		n.Security, n.Password = netvmv1.Security_SECURITY_PERSONAL, values["wifi-security.psk"]
		n.Wpa3 = values["wifi-security.key-mgmt"] == "sae"
	default:
		return nil
	}
	return n
}

// keyfileSSID reads an SSID as NetworkManager writes it: as text, or as
// bytes in decimal followed by semicolons when it is not.
func keyfileSSID(s string) ([]byte, bool) {
	if strings.Contains(s, ";") {
		var b []byte
		for part := range strings.SplitSeq(strings.TrimSuffix(s, ";"), ";") {
			v, err := strconv.Atoi(part)
			if err != nil || v < 0 || v > 255 {
				return nil, false
			}
			b = append(b, byte(v))
		}
		return b, len(b) > 0
	}
	// Escapes of the text, rare in names, are left out.
	if s == "" || strings.Contains(s, `\`) {
		return nil, false
	}
	return []byte(s), true
}
