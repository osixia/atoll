// Package fido2 asks a security key, through the commands of fido2-tools
// (libfido2 of Debian), for the value that opens a vault: the extension
// hmac-secret of a credential made for it, under the code of the key and a
// touch (ARCHITECTURE.md 6.0.1). The code goes to the commands by a pipe,
// never their arguments nor their environment; they run without a
// terminal, which they would read it from otherwise.
package fido2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

// RelyingParty names the credentials made for the vaults.
const RelyingParty = "osixia-atoll"

// SaltSize and SecretSize are those of hmac-secret.
const (
	SaltSize   = 32
	SecretSize = 32
)

var (
	// ErrWrongPIN: the key refused its code, a try counted by the key.
	ErrWrongPIN = errors.New("wrong PIN")
	// ErrReplug: three wrong codes in a row, the key wants to be plugged in
	// again before the next.
	ErrReplug = errors.New("plug the key in again")
	// ErrBlocked: too many wrong codes, the key opens nothing any more.
	ErrBlocked = errors.New("key blocked")
	// ErrTouch: the key was not touched in time.
	ErrTouch = errors.New("not touched")
	// ErrOtherKey: the key does not have the credential: not that one.
	ErrOtherKey = errors.New("another key")
	// ErrUnsupported: the key cannot serve, without hmac-secret.
	ErrUnsupported = errors.New("key without hmac-secret")
	// ErrPINForm: a code the key does not take, too short or too long.
	ErrPINForm = errors.New("PIN refused by the key")
	// ErrNoPIN: the key has no code yet.
	ErrNoPIN = errors.New("key without PIN")
)

// errors of libfido2 (fido_strerr), as the commands print them, and what
// they mean here.
var known = []struct {
	name string
	err  error
}{
	{"FIDO_ERR_PIN_INVALID", ErrWrongPIN},
	{"FIDO_ERR_PIN_AUTH_BLOCKED", ErrReplug},
	{"FIDO_ERR_PIN_BLOCKED", ErrBlocked},
	{"FIDO_ERR_ACTION_TIMEOUT", ErrTouch},
	{"FIDO_ERR_USER_ACTION_TIMEOUT", ErrTouch},
	{"FIDO_ERR_OPERATION_DENIED", ErrTouch},
	{"FIDO_ERR_NO_CREDENTIALS", ErrOtherKey},
	{"FIDO_ERR_INVALID_CREDENTIAL", ErrOtherKey},
	{"FIDO_ERR_UNSUPPORTED_EXTENSION", ErrUnsupported},
	{"FIDO_ERR_UNSUPPORTED_OPTION", ErrUnsupported},
	{"FIDO_ERR_PIN_POLICY_VIOLATION", ErrPINForm},
	{"invalid PIN length", ErrPINForm},
	{"FIDO_ERR_PIN_NOT_SET", ErrNoPIN},
	{"FIDO_ERR_PIN_REQUIRED", ErrNoPIN},
}

// Runner runs a command of fido2-tools with stdin, and input as its
// /dev/fd/3; it returns its output and its errors.
type Runner func(ctx context.Context, name string, args []string, stdin, input []byte) (stdout, stderr []byte, err error)

// Tool drives the commands.
type Tool struct{ Run Runner }

// New runs the commands of the system.
func New() Tool { return Tool{Run: run} }

// paths of the commands, absolute: none taken from a PATH.
var paths = map[string]string{
	"fido2-token":  "/usr/bin/fido2-token",
	"fido2-cred":   "/usr/bin/fido2-cred",
	"fido2-assert": "/usr/bin/fido2-assert",
}

// Available tells whether fido2-tools is installed.
func Available() bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

func run(ctx context.Context, name string, args []string, stdin, input []byte) ([]byte, []byte, error) {
	path, ok := paths[name]
	if !ok {
		return nil, nil, fmt.Errorf("fido2: %s", name)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	// A session of its own: no terminal to read the code from, stdin then.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if input != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, nil, err
		}
		defer r.Close()
		cmd.ExtraFiles = []*os.File{r}
		go func() {
			_, _ = w.Write(input)
			w.Close()
		}()
	}
	err := cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// fail turns what a command said into an error of the package.
func fail(name string, stderr []byte, err error) error {
	for _, k := range known {
		if bytes.Contains(stderr, []byte(k.name)) {
			return k.err
		}
	}
	return fmt.Errorf("%s: %v: %.300s", name, err, bytes.TrimSpace(stderr))
}

// CheckPIN bounds a code for a key: of 4 characters at least, 63 bytes at
// most (FIDO CTAP), on one line.
func CheckPIN(pin string) error {
	if !utf8.ValidString(pin) || utf8.RuneCountInString(pin) < 4 || len(pin) > 63 || strings.ContainsAny(pin, "\x00\r\n") {
		return ErrPINForm
	}
	return nil
}

// HasPIN tells whether the key at path has a code.
func (t Tool) HasPIN(ctx context.Context, path string) (bool, error) {
	out, stderr, err := t.Run(ctx, "fido2-token", []string{"-I", path}, nil, nil)
	if err != nil {
		return false, fail("fido2-token", stderr, err)
	}
	// "options: rk, up, noplat, clientPin, …", "no" before an option off.
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "options: ")
		if !ok {
			continue
		}
		for _, o := range strings.Split(line, ",") {
			switch strings.TrimSpace(o) {
			case "clientPin":
				return true, nil
			case "noclientPin":
				return false, nil
			}
		}
	}
	return false, ErrUnsupported
}

// Tries tells how many wrong codes the key at path still takes before it is
// blocked; false when it does not say.
func (t Tool) Tries(ctx context.Context, path string) (int, bool) {
	out, _, err := t.Run(ctx, "fido2-token", []string{"-I", path}, nil, nil)
	if err != nil {
		return 0, false
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "pin retries: "); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			return n, err == nil && n > 0 && n <= 8
		}
	}
	return 0, false
}

// SetPIN gives pin to the key at path, which has none.
func (t Tool) SetPIN(ctx context.Context, path, pin string) error {
	if err := CheckPIN(pin); err != nil {
		return err
	}
	_, stderr, err := t.Run(ctx, "fido2-token", []string{"-S", path}, []byte(pin+"\n"+pin+"\n"), nil)
	if err != nil {
		return fail("fido2-token", stderr, err)
	}
	return nil
}

// ChangePIN replaces the code of the key at path.
func (t Tool) ChangePIN(ctx context.Context, path, current, next string) error {
	if err := CheckPIN(next); err != nil {
		return err
	}
	_, stderr, err := t.Run(ctx, "fido2-token", []string{"-C", path}, []byte(current+"\n"+next+"\n"+next+"\n"), nil)
	if err != nil {
		return fail("fido2-token", stderr, err)
	}
	return nil
}

// challenge is a client data hash, which nothing checks here: drawn.
func challenge() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// Enroll makes on the key at path a credential with hmac-secret for user,
// a touch asked; the code goes with it, asked by the keys that want it
// already. It returns the identifier of the credential.
func (t Tool) Enroll(ctx context.Context, path, pin, user string) ([]byte, error) {
	cdh, err := challenge()
	if err != nil {
		return nil, err
	}
	userID := make([]byte, 32)
	if _, err := rand.Read(userID); err != nil {
		return nil, err
	}
	if strings.ContainsAny(user, "\x00\r\n") || user == "" {
		return nil, errors.New("fido2: user name")
	}
	input := strings.Join([]string{cdh, RelyingParty, user, base64.StdEncoding.EncodeToString(userID)}, "\n") + "\n"
	out, stderr, err := t.Run(ctx, "fido2-cred", []string{"-M", "-h", "-i", "/dev/fd/3", path, "es256"}, []byte(pin+"\n"), []byte(input))
	if err != nil {
		return nil, fail("fido2-cred", stderr, err)
	}
	// client data hash, relying party, format, authenticator data, then
	// the identifier of the credential.
	lines := strings.Split(string(out), "\n")
	if len(lines) < 5 || lines[1] != RelyingParty {
		return nil, errors.New("fido2-cred: output")
	}
	id, err := base64.StdEncoding.DecodeString(lines[4])
	if err != nil || len(id) == 0 || len(id) > 1024 {
		return nil, errors.New("fido2-cred: credential identifier")
	}
	return id, nil
}

// Secret asks the key at path for the hmac-secret of credential under
// salt, its code checked and a touch asked: the same key, code and salt
// always give the same value.
func (t Tool) Secret(ctx context.Context, path, pin string, credential, salt []byte) ([]byte, error) {
	if len(salt) != SaltSize || len(credential) == 0 {
		return nil, errors.New("fido2: salt or credential")
	}
	cdh, err := challenge()
	if err != nil {
		return nil, err
	}
	input := strings.Join([]string{cdh, RelyingParty, base64.StdEncoding.EncodeToString(credential), base64.StdEncoding.EncodeToString(salt)}, "\n") + "\n"
	out, stderr, err := t.Run(ctx, "fido2-assert", []string{"-G", "-h", "-p", "-v", "-i", "/dev/fd/3", path}, []byte(pin+"\n"), []byte(input))
	if err != nil {
		return nil, fail("fido2-assert", stderr, err)
	}
	// client data hash, relying party, authenticator data, signature, then
	// the hmac-secret, without a user identifier (not resident).
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 5 || lines[1] != RelyingParty {
		log.Printf("fido2-assert: %d lines", len(lines))
		return nil, errors.New("fido2-assert: output")
	}
	secret, err := base64.StdEncoding.DecodeString(lines[4])
	if err != nil || len(secret) != SecretSize {
		return nil, errors.New("fido2-assert: hmac-secret")
	}
	return secret, nil
}
