// Package ikealgo is the closed list of the algorithms a private network of
// IPsec/IKEv2 may be limited to (ARCHITECTURE.md 9, « Algorithmes »), in the
// words of strongSwan: osixia-atoll-agent checks them when they are given,
// the VPN VM again before writing them in the configuration of strongSwan.
// Each word was tried with the strongSwan, the OpenSSL and the kernel of
// that VM; null, broken or outdated ones (MD5, SHA-1, DES, groups under
// 2048 bits, shortened tags) are not in it.
package ikealgo

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Algorithms are those a connection keeps to, in the words of strongSwan,
// each list in the order proposed: of its negotiation (IKE), of its traffic
// (ESP), both or neither, and of the signatures of its server and of the
// certificates that prove it. Empty, a list leaves strongSwan its own.
type Algorithms struct {
	IKE        []string `json:"ike,omitempty"`
	ESP        []string `json:"esp,omitempty"`
	Signatures []string `json:"signatures,omitempty"`
}

const (
	// MaxItems bounds each list.
	MaxItems = 8
	// maxLength bounds an item, longer than any without a word twice that a
	// server asks for.
	maxLength = 160
)

var (
	// The ciphers that authenticate by themselves, and the others, which
	// need an integrity.
	aead    = []string{"aes256gcm16", "aes192gcm16", "aes128gcm16", "chacha20poly1305"}
	ciphers = []string{"aes256", "aes192", "aes128", "aes256ctr", "aes192ctr", "aes128ctr"}
	hashes  = []string{"sha256", "sha384", "sha512"}
	prfs    = []string{"prfsha256", "prfsha384", "prfsha512"}
	groups  = []string{"ecp256", "ecp384", "ecp521", "ecp256bp", "ecp384bp", "ecp512bp", "curve25519", "curve448",
		"modp2048", "modp3072", "modp4096", "modp6144", "modp8192"}
	// Added to a group, never alone: against a quantum computer.
	hybrids = []string{"ke1_mlkem512", "ke1_mlkem768", "ke1_mlkem1024"}
	// Long sequence numbers, or not, of the traffic.
	sequences = []string{"esn", "noesn"}

	keys = map[string][]string{"ecdsa": {"256", "384", "521"}, "rsa": {"2048", "3072", "4096"}, "rsa/pss": {"2048", "3072", "4096"}}
)

// Empty tells that a limits nothing.
func (a Algorithms) Empty() bool { return len(a.IKE) == 0 && len(a.ESP) == 0 && len(a.Signatures) == 0 }

// Check checks the three lists. One of the negotiation and the traffic
// without the other would leave that one to the choices of strongSwan
// unseen: refused.
func (a Algorithms) Check() error {
	if err := CheckIKE(a.IKE); err != nil {
		return err
	}
	if err := CheckESP(a.ESP); err != nil {
		return err
	}
	if (len(a.IKE) == 0) != (len(a.ESP) == 0) {
		return ErrOneSide
	}
	return CheckSignatures(a.Signatures)
}

// ErrOneSide refuses the algorithms of the connection without those of the
// traffic, or the reverse.
var ErrOneSide = errors.New("Indiquez les algorithmes de la connexion et ceux des données, ou aucun des deux.")

func check(list []string, one func(string) error) error {
	if len(list) > MaxItems {
		return fmt.Errorf("Trop d’algorithmes : %d propositions au plus.", MaxItems)
	}
	for i, item := range list {
		if len(item) > maxLength {
			return fmt.Errorf("Une proposition d’algorithmes est trop longue.")
		}
		if err := one(item); err != nil {
			return err
		}
		if slices.Contains(list[:i], item) {
			return fmt.Errorf("« %s » est donné deux fois.", item)
		}
	}
	return nil
}

// CheckIKE checks the proposals of the negotiation: a cipher, its integrity
// unless it has its own, what derives the keys, and an exchange of keys.
func CheckIKE(list []string) error {
	return check(list, func(p string) error { return proposal(p, true) })
}

// CheckESP checks the proposals of the traffic: a cipher and its integrity
// unless it has its own; an exchange of keys at each renewal, if given.
func CheckESP(list []string) error {
	return check(list, func(p string) error { return proposal(p, false) })
}

func proposal(p string, ike bool) error {
	n := map[string]int{}
	seen := map[string]bool{}
	for word := range strings.SplitSeq(p, "-") {
		kind := ""
		switch {
		case slices.Contains(aead, word):
			kind = "aead"
		case slices.Contains(ciphers, word):
			kind = "cipher"
		case slices.Contains(hashes, word):
			kind = "hash"
		case slices.Contains(prfs, word) && ike:
			kind = "prf"
		case slices.Contains(groups, word):
			kind = "group"
		case slices.Contains(hybrids, word):
			kind = "hybrid"
		case slices.Contains(sequences, word) && !ike:
			kind = "sequence"
		}
		if kind == "" || seen[word] {
			return fmt.Errorf("Dans %s, %s n’est pas accepté : inconnu, trop faible, ou pas à sa place.", quoted(p), quoted(word))
		}
		n[kind]++
		seen[word] = true
	}
	// An authenticated cipher takes no other integrity: together with the
	// others, strongSwan refuses the proposal.
	incomplete := (n["aead"] == 0) == (n["cipher"] == 0) || n["cipher"] > 0 && n["hash"] == 0 || n["hybrid"] > 0 && n["group"] == 0
	if ike {
		incomplete = incomplete || n["group"] == 0 || n["aead"] > 0 && n["prf"] == 0
	}
	// A hash beside an authenticated cipher would be dropped in silence.
	if incomplete || n["aead"] > 0 && n["hash"] > 0 {
		if ike {
			return fmt.Errorf("%s est incomplet : il faut un chiffrement, sa vérification et un échange de clés, comme aes256gcm16-prfsha256-ecp256 ou aes256-sha256-modp3072.", quoted(p))
		}
		return fmt.Errorf("%s est incomplet : il faut un chiffrement et sa vérification, comme aes256gcm16-ecp256 ou aes256-sha256.", quoted(p))
	}
	return nil
}

// CheckSignatures checks the signatures accepted: a kind of key, its least
// size, then one or several hashes, as ecdsa-256-sha256.
func CheckSignatures(list []string) error {
	return check(list, func(s string) error {
		refused := fmt.Errorf("%s n’est pas une signature acceptée : indiquez par exemple ecdsa-256-sha256 ou rsa-3072-sha256.", quoted(s))
		words := strings.Split(s, "-")
		if len(words) < 3 || !slices.Contains(keys[words[0]], words[1]) {
			return refused
		}
		for i, h := range words[2:] {
			if !slices.Contains(hashes, h) || slices.Contains(words[2:2+i], h) {
				return refused
			}
		}
		return nil
	})
}

// quoted shows what was typed, bounded and without control characters.
func quoted(s string) string {
	if s == "" {
		return "un mot vide"
	}
	r := []rune(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "")))
	if len(r) > 60 {
		r = append(r[:60], '…')
	}
	return "« " + string(r) + " »"
}
