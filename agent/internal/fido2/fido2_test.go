package fido2

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

type call struct {
	name         string
	args         []string
	stdin, input string
}

// fake answers each command with out, or fails with stderr.
func fake(calls *[]call, out, stderr string) Runner {
	return func(_ context.Context, name string, args []string, stdin, input []byte) ([]byte, []byte, error) {
		*calls = append(*calls, call{name, args, string(stdin), string(input)})
		if stderr != "" {
			return nil, []byte(stderr), errors.New("exit status 1")
		}
		return []byte(out), nil, nil
	}
}

func TestSecret(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, SecretSize)
	out := "Y2Ro\nosixia-atoll\nYXV0aA==\nc2ln\n" + base64.StdEncoding.EncodeToString(secret) + "\n"
	var calls []call
	got, err := Tool{Run: fake(&calls, out, "")}.Secret(context.Background(), "/dev/hidraw3", "1234", []byte("cred"), make([]byte, SaltSize))
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Secret = %x, %v", got, err)
	}
	c := calls[0]
	if c.name != "fido2-assert" || !slices.Equal(c.args, []string{"-G", "-h", "-p", "-v", "-i", "/dev/fd/3", "/dev/hidraw3"}) || c.stdin != "1234\n" {
		t.Fatalf("call %+v", c)
	}
	// The code never goes with the parameters.
	lines := strings.Split(c.input, "\n")
	if strings.Contains(c.input, "1234") || lines[1] != RelyingParty || lines[2] != base64.StdEncoding.EncodeToString([]byte("cred")) {
		t.Fatalf("input %q", c.input)
	}
}

func TestSecretOutput(t *testing.T) {
	for _, out := range []string{"", "a\nosixia-atoll\nb\nc\n", "a\nother\nb\nc\n" + base64.StdEncoding.EncodeToString(make([]byte, 32)), "a\nosixia-atoll\nb\nc\nAAAA\n"} {
		var calls []call
		if _, err := (Tool{Run: fake(&calls, out, "")}).Secret(context.Background(), "/dev/hidraw3", "1234", []byte("c"), make([]byte, SaltSize)); err == nil {
			t.Errorf("output %q taken", out)
		}
	}
}

func TestErrors(t *testing.T) {
	for stderr, want := range map[string]error{
		"fido2-assert: fido_dev_get_assert: FIDO_ERR_PIN_INVALID":                  ErrWrongPIN,
		"fido2-assert: fido_dev_get_assert: FIDO_ERR_PIN_AUTH_BLOCKED":             ErrReplug,
		"fido2-assert: fido_dev_get_assert: FIDO_ERR_PIN_BLOCKED":                  ErrBlocked,
		"fido2-assert: fido_dev_get_assert: FIDO_ERR_ACTION_TIMEOUT":               ErrTouch,
		"fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS":               ErrOtherKey,
		"fido2-assert: fido_assert_set_extensions: FIDO_ERR_UNSUPPORTED_EXTENSION": ErrUnsupported,
	} {
		var calls []call
		_, err := Tool{Run: fake(&calls, "", stderr)}.Secret(context.Background(), "/dev/hidraw3", "1234", []byte("c"), make([]byte, SaltSize))
		if !errors.Is(err, want) {
			t.Errorf("%s: %v", stderr, err)
		}
	}
}

func TestEnroll(t *testing.T) {
	id := []byte("credential identifier")
	out := "Y2Ro\nosixia-atoll\npacked\nYXV0aA==\n" + base64.StdEncoding.EncodeToString(id) + "\nc2ln\n"
	var calls []call
	got, err := Tool{Run: fake(&calls, out, "")}.Enroll(context.Background(), "/dev/hidraw3", "1234", "p1")
	if err != nil || !bytes.Equal(got, id) {
		t.Fatalf("Enroll = %q, %v", got, err)
	}
	if lines := strings.Split(calls[0].input, "\n"); lines[1] != RelyingParty || lines[2] != "p1" || calls[0].stdin != "1234\n" {
		t.Fatalf("call %+v", calls[0])
	}
	if _, err := (Tool{Run: fake(&calls, out, "")}).Enroll(context.Background(), "/dev/hidraw3", "1234", "a\nb"); err == nil {
		t.Fatal("user name on two lines taken")
	}
}

func TestPIN(t *testing.T) {
	var calls []call
	tool := Tool{Run: fake(&calls, "proto: 0x02\noptions: rk, up, noplat, noclientPin, credentialMgmt\n", "")}
	if has, err := tool.HasPIN(context.Background(), "/dev/hidraw3"); err != nil || has {
		t.Fatalf("HasPIN = %v, %v", has, err)
	}
	if err := tool.SetPIN(context.Background(), "/dev/hidraw3", "4321"); err != nil || calls[1].stdin != "4321\n4321\n" {
		t.Fatalf("SetPIN: %v %+v", err, calls[1])
	}
	for _, pin := range []string{"123", "12\n34", strings.Repeat("1", 64)} {
		if CheckPIN(pin) == nil {
			t.Errorf("%q taken", pin)
		}
	}
	tool = Tool{Run: fake(&calls, "options: rk, up, clientPin\n", "")}
	if has, err := tool.HasPIN(context.Background(), "/dev/hidraw3"); err != nil || !has {
		t.Fatalf("HasPIN = %v, %v", has, err)
	}
}
