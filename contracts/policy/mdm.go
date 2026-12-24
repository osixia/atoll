package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/strictjson"
)

// The locks of the MDM (ARCHITECTURE.md 8.2, « Qui verrouille »). For each
// setting of the computer, of the organisation and of each person, the MDM
// says one of three levels: locked for everyone (LockAll), nobody changing
// it on the computer, administrator mode included; locked for the person
// (LockPerson), the local administrator may lift it; free, its value a
// default the administrator may replace. The MDM gives them in signed
// documents (MDMDocument), kept by osixia-atoll-agent apart from the
// documents of the local administrator; the value in force is computed
// here alone (ResolvePolicy, ResolveComputer, ResolveOrganization), and
// every local write is checked here, field by field, for every field of
// the document (LocalizePolicy, LocalizeComputer).
//
// A setting is a field of the document, by its JSON name: a map (islets,
// Wi-Fi networks…) is one setting, locked whole, with Wi-Fi entries following the lock
// of the list.

// Lock is the level the MDM gives a setting, in its documents and in what
// osixia-atoll-agent shows (Locked).
type Lock string

const (
	LockAll    Lock = "all"
	LockPerson Lock = "person"
)

// Who set a setting the person cannot change, in the words of the
// interface and of the messages of osixia-atoll-agent: the administrator,
// or the organisation for a lock of its MDM, never its name.
const (
	SetByAdministrator = "par l’administrateur"
	SetByOrganization  = "par votre organisation"
)

// ErrLockedByOrganization refuses a change of what the MDM locks for
// everyone.
var ErrLockedByOrganization = errors.New("Réglé par votre organisation : ce réglage ne se change pas sur cet ordinateur.")

// The kinds of documents of the MDM.
const (
	MDMOrganization = "organization"
	MDMComputer     = "computer"
	MDMPerson       = "person"
)

// MaxMDMDocument bounds a signed document of the MDM: a document of
// MaxSize, its marks, the certificate of its key, and the base64 of the
// envelope.
const MaxMDMDocument = 320<<10 + 2*orgca.MaxCertificate

const mdmDomain = "osixia-atoll mdm document v1\x00"

// MDMAnchor is what a document of the MDM is checked by: the CAs of the
// organization file (contracts/orgca), which certify the key the MDM signs
// with, and the computer it is for, as the MDM names it. The MDM client
// gives it at the installation of the first documents; a computer does not
// change of MDM (ARCHITECTURE.md 2.1).
type MDMAnchor struct {
	Authorities [][]byte `json:"authorities"`
	Computer    string   `json:"computer"`
	// Retired are CAs a new organization file no longer names, kept while
	// a document kept was signed under one of them: it stays in force until
	// another takes its place (ARCHITECTURE.md 6.0, « Autorités »), read
	// again at each start by its chain alone (ReadKeptMDM), never a CA a
	// document received is checked against.
	Retired [][]byte `json:"retired,omitempty"`
}

var mdmComputer = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ValidMDMComputer tells a name the MDM may know a computer by
// (MDMAnchor.Computer).
func ValidMDMComputer(name string) bool { return mdmComputer.MatchString(name) }

// Validate checks the key and the name of the computer.
func (a MDMAnchor) Validate() error {
	if _, err := orgca.ParseAuthorities(a.Authorities); err != nil || !mdmComputer.MatchString(a.Computer) {
		return errors.New("ancrage du MDM invalide")
	}
	if len(a.Retired) != 0 {
		if _, err := orgca.ParseAuthorities(a.Retired); err != nil {
			return errors.New("ancrage du MDM invalide")
		}
		for _, r := range a.Retired {
			if slices.ContainsFunc(a.Authorities, func(c []byte) bool { return bytes.Equal(c, r) }) {
				return errors.New("ancrage du MDM invalide")
			}
		}
	}
	return nil
}

// Same tells whether a and b are the same anchor: the same CAs, in the
// same order, for the same computer.
func (a MDMAnchor) Same(b MDMAnchor) bool {
	return a.Computer == b.Computer && slices.EqualFunc(a.Authorities, b.Authorities, bytes.Equal)
}

// ReadKeptMDM reads raw, a document kept since its receipt, by its chain
// alone (orgca.Kept): under a CA anchor names, or under one it retired
// since, the document then kept until another takes its place.
func ReadKeptMDM(raw []byte, anchor MDMAnchor) (CheckedMDM, error) {
	return readKept(raw, anchor, ReadMDM)
}

// ReadKeptCopiedMDM is ReadKeptMDM for a copy of the document of a person
// (ReadCopiedMDM): of this computer or of another of the organization.
func ReadKeptCopiedMDM(raw []byte, anchor MDMAnchor) (CheckedMDM, error) {
	return readKept(raw, anchor, ReadCopiedMDM)
}

func readKept(raw []byte, anchor MDMAnchor, read func([]byte, MDMAnchor, orgca.At) (CheckedMDM, error)) (CheckedMDM, error) {
	c, err := read(raw, anchor, orgca.Kept)
	if err == nil || len(anchor.Retired) == 0 {
		return c, err
	}
	retired := MDMAnchor{Authorities: anchor.Retired, Computer: anchor.Computer}
	if c, again := read(raw, retired, orgca.Kept); again == nil {
		return c, nil
	}
	return CheckedMDM{}, err
}

// ParseMDMAnchor reads an anchor strictly.
func ParseMDMAnchor(data []byte) (MDMAnchor, error) {
	var a MDMAnchor
	if err := decodeStrict(data, &a, "ancrage du MDM"); err != nil {
		return MDMAnchor{}, err
	}
	return a, a.Validate()
}

// MDMDocument is what the MDM signs: one document, for one computer, of a
// kind (the organisation, the computer, a person), with its revision,
// higher at each change, and the locks of its settings; a setting it gives
// without lock is free.
type MDMDocument struct {
	Computer string          `json:"computer"`
	Kind     string          `json:"kind"`
	Person   string          `json:"person,omitempty"`
	Revision uint64          `json:"revision"`
	Locks    map[string]Lock `json:"locks,omitempty"`
	Document json.RawMessage `json:"document"`
}

// mdmEnvelope carries the signed bytes, as signed, and the certificate of
// the key that signed them (contracts/orgca), outside the signature: a CA
// of the organization certifies it.
type mdmEnvelope struct {
	Payload     []byte `json:"payload"`
	Signature   []byte `json:"signature"`
	Certificate []byte `json:"certificate"`
}

// CheckedMDM is a document of the MDM checked by ReadMDM: one of
// Organization, Computer and Policy given, by Kind.
type CheckedMDM struct {
	// Certificate is that of the key that signed it.
	Certificate []byte
	// For is the computer it was signed for: anchor's, but for a copy
	// (ReadCopiedMDM).
	For          string
	Kind         string
	Person       string
	Revision     uint64
	Locks        map[string]Lock
	Organization Organization
	Computer     Computer
	Policy       Policy
}

// MaxPersonID bounds the identifier of a person, for the MDM that gives it
// as for the computer: her account on our ISO is named osixia-atoll- and
// it, and an account of the Linux has a name of at most 31 characters
// (ARCHITECTURE.md 2.1).
const MaxPersonID = 18

// ValidMDMPerson tells an identifier a person may have, given by the MDM
// (MDMDocument.Person, the people of an enrollment) or drawn by the
// computer: lowercase letters and figures, 1 to MaxPersonID.
func ValidMDMPerson(id string) bool { return len(id) <= MaxPersonID && mdmPerson.MatchString(id) }

// mdmPerson is the form of the identifier of a person. Its length is that
// of a document kept since before MaxPersonID, read again alone
// (ReadKeptMDM): refusing it there would stop the computer from starting.
var mdmPerson = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// ReadMDM checks raw, a document from the MDM, untrusted until then:
// bounded, decoded strictly, signed by the key of the certificate it
// carries, which a CA of anchor certifies, checked at at (orgca.At: on
// receipt, the clock of the computer and its revocation lists; orgca.Kept
// for a document kept, read again), for its computer; then its document,
// strictly, as a local one, without the marks of the administrator nor an
// imposed mark, the locks saying it; the locks naming settings of its
// kind. The revision is the caller's to compare.
func ReadMDM(raw []byte, anchor MDMAnchor, at orgca.At) (CheckedMDM, error) {
	if err := anchor.Validate(); err != nil {
		return CheckedMDM{}, err
	}
	return readMDM(raw, &anchor.Computer, at == orgca.Kept, func(certificate []byte) (ed25519.PublicKey, error) {
		return orgca.Verify(certificate, anchor.Authorities, at)
	})
}

// ReadCopiedMDM is ReadMDM for the document of a person a person added
// here copies, an export from another computer carrying it
// (ARCHITECTURE.md 8.2, « Personne ajoutée sur place, avec un MDM »): of
// the kind of a person alone, its computer not compared, which
// CheckedMDM.For tells. Signed under a CA of anchor, not revoked
// (at), it binds this computer to nothing: the caller keeps it for that
// person alone, never compares its revision to those of this computer
// unless it is for this one, and lets the first document the MDM gives
// her take its place.
func ReadCopiedMDM(raw []byte, anchor MDMAnchor, at orgca.At) (CheckedMDM, error) {
	if err := anchor.Validate(); err != nil {
		return CheckedMDM{}, err
	}
	c, err := readMDM(raw, nil, at == orgca.Kept, func(certificate []byte) (ed25519.PublicKey, error) {
		return orgca.Verify(certificate, anchor.Authorities, at)
	})
	if err == nil && c.Kind != MDMPerson {
		return CheckedMDM{}, errors.New("document du MDM refusé : pas celui d’une personne")
	}
	return c, err
}

// readMDM checks raw for computer, any with nil; kept, a document read
// again, may name a person longer than MaxPersonID.
func readMDM(raw []byte, computer *string, kept bool, verify func(certificate []byte) (ed25519.PublicKey, error)) (CheckedMDM, error) {
	invalid := func(why string) (CheckedMDM, error) {
		return CheckedMDM{}, fmt.Errorf("document du MDM refusé : %s", why)
	}
	if len(raw) > MaxMDMDocument {
		return invalid("trop volumineux")
	}
	var envelope mdmEnvelope
	if err := strictjson.Unmarshal(raw, &envelope); err != nil {
		return invalid("illisible")
	}
	key, err := verify(envelope.Certificate)
	if err != nil {
		return CheckedMDM{}, fmt.Errorf("document du MDM refusé : %w", err)
	}
	if !ed25519.Verify(key, mdmMessage(envelope.Payload), envelope.Signature) {
		return invalid("signature invalide")
	}
	var d MDMDocument
	if err := strictjson.Unmarshal(envelope.Payload, &d); err != nil {
		return invalid("contenu illisible")
	}
	if computer != nil && d.Computer != *computer {
		return invalid("destiné à un autre ordinateur")
	}
	if d.Revision == 0 {
		return invalid("sans révision")
	}
	c := CheckedMDM{Certificate: envelope.Certificate, For: d.Computer, Kind: d.Kind, Person: d.Person, Revision: d.Revision, Locks: d.Locks}
	if (d.Kind == MDMPerson) != (d.Person != "") || d.Person != "" && !ValidMDMPerson(d.Person) && !(kept && mdmPerson.MatchString(d.Person)) {
		return invalid("personne invalide")
	}
	switch d.Kind {
	case MDMOrganization:
		// Its identity and its trust are the MDM's for everyone: no lock
		// to say.
		if len(d.Locks) != 0 {
			return invalid("verrous de l’organisation")
		}
		if c.Organization, err = ParseOrganization(d.Document); err == nil && c.Organization.Locked != nil {
			err = errors.New("marques locales")
		}
	case MDMComputer:
		if c.Computer, err = ParseComputer(d.Document); err == nil {
			err = givenByMDM(reflect.ValueOf(c.Computer), c.Computer.Imposed, d.Locks)
			if err == nil && c.Computer.LocalAdministration != nil && d.Locks[localAdministration] != LockAll {
				err = errors.New("localAdministration se verrouille pour tous")
			}
			if err == nil && c.Computer.UpdateSource != nil && d.Locks[updateSource] != LockAll {
				err = errors.New("updateSource se verrouille pour tous")
			}
			c.Computer = canonical(c.Computer)
		}
	case MDMPerson:
		if c.Policy, err = parseMDMPolicy(d.Document, d.Locks); err == nil {
			// Compare with the canonical form of local documents.
			c.Policy = canonical(c.Policy).Normalized()
		}
	default:
		return invalid("nature inconnue")
	}
	if err != nil {
		return invalid(err.Error())
	}
	return c, nil
}

// parseMDMPolicy is Parse for the policy of a person the MDM gives, checked
// as it applies: a setting it locks is imposed. The rules of devices, never
// proposed, are thus refused without their lock.
func parseMDMPolicy(data []byte, locks map[string]Lock) (Policy, error) {
	var p Policy
	if err := decodeStrict(data, &p, "politique"); err != nil {
		return Policy{}, err
	}
	if err := givenByMDM(reflect.ValueOf(p), p.Imposed, locks); err != nil {
		return Policy{}, err
	}
	applied := p
	v := reflect.ValueOf(&applied).Elem()
	for _, f := range documentFields(v.Type()) {
		if !f.mark && locks[f.key] != "" {
			v.Field(f.index).Set(withImposed(f, v.Field(f.index), true))
		}
	}
	return p, applied.Validate()
}

// SignMDM signs d with signer, the key of the MDM and its certificate:
// for the tests, and for the MDM. The result is checked as ReadMDM reads
// it, but for who certifies the key, which the computer checks.
func SignMDM(d MDMDocument, signer orgca.Signer) ([]byte, error) {
	if err := signer.Check(); err != nil {
		return nil, errors.New("clé du MDM invalide")
	}
	payload, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(mdmEnvelope{Payload: payload, Signature: ed25519.Sign(signer.Key, mdmMessage(payload)), Certificate: signer.Certificate})
	if err != nil {
		return nil, err
	}
	if _, err := readMDM(raw, &d.Computer, false, func([]byte) (ed25519.PublicKey, error) {
		return signer.Key.Public().(ed25519.PublicKey), nil
	}); err != nil {
		return nil, err
	}
	if !mdmComputer.MatchString(d.Computer) {
		return nil, errors.New("ancrage du MDM invalide")
	}
	return raw, nil
}

func mdmMessage(payload []byte) []byte {
	return append([]byte(mdmDomain), payload...)
}

// givenByMDM refuses in a document of the MDM what is the local
// administrator's or says a level otherwise than by its locks: the marks
// Lifted and Locked, the imposed mark of the document or of a setting.
func givenByMDM(doc reflect.Value, imposed bool, locks map[string]Lock) error {
	if imposed {
		return errors.New("marque « imposé » : les verrous le disent")
	}
	for _, f := range documentFields(doc.Type()) {
		v := doc.Field(f.index)
		switch {
		case f.key == "wifiNetworks":
			for _, w := range v.Interface().(map[string]Setting[OrgWiFi]) {
				if w.Imposed {
					return fmt.Errorf("%s : les verrous disent ce qui est imposé", f.key)
				}
			}
		case f.mark && !v.IsZero():
			return fmt.Errorf("marque locale %s", f.key)
		case f.setting && v.Interface().(settingValue).imposedMark():
			return fmt.Errorf("%s : les verrous disent ce qui est imposé", f.key)
		}
	}
	if lock := locks[CatalogTokensLock]; lock != "" && (locks["catalogs"] == "" || lock == LockAll && locks["catalogs"] != LockAll) {
		return errors.New("le verrou des jetons ne peut pas être plus strict que celui des catalogues")
	}
	return validateLocks(doc.Type(), locks)
}

// settingValue is a *Setting[T], whatever T.
type settingValue interface {
	imposedMark() bool
	withImposed(bool) any
}

func (s *Setting[T]) imposedMark() bool { return s != nil && s.Imposed }

func (s *Setting[T]) withImposed(imposed bool) any {
	if s == nil {
		return s
	}
	c := *s
	c.Imposed = imposed
	return &c
}

var settingType = reflect.TypeFor[settingValue]()

// documentField is a field of a document: a setting, or a mark
// (imposed, lifted, locked) that is none.
type documentField struct {
	index   int
	key     string
	setting bool
	mark    bool
}

var fieldsCache sync.Map

// documentFields are the fields of a document type, by their JSON name,
// read from the type itself: no list kept by hand.
func documentFields(t reflect.Type) []documentField {
	if cached, ok := fieldsCache.Load(t); ok {
		return cached.([]documentField)
	}
	var fields []documentField
	for i := range t.NumField() {
		f := t.Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || key == "" || key == "-" {
			continue
		}
		fields = append(fields, documentField{
			index:   i,
			key:     key,
			setting: f.Type.Implements(settingType),
			mark:    key == "imposed" || key == "lifted" || key == "locked",
		})
	}
	fieldsCache.Store(t, fields)
	return fields
}

// settingKey tells a setting of the document type t.
func settingKey(t reflect.Type, key string) bool {
	return slices.ContainsFunc(documentFields(t), func(f documentField) bool { return f.key == key && !f.mark })
}

// PolicySettingKey tells a setting of the policy of a person, as a lock of
// the MDM names it.
func PolicySettingKey(key string) bool { return settingKey(reflect.TypeFor[Policy](), key) }

// CatalogTokensLock refers to the separate, per-person token store.
// No token value belongs in a policy document or in its lifted fields.
const CatalogTokensLock = "catalogTokens"

func validateLocks(t reflect.Type, locks map[string]Lock) error {
	for key, lock := range locks {
		if !(t == reflect.TypeFor[Policy]() && key == CatalogTokensLock) && !settingKey(t, key) {
			return fmt.Errorf("verrou d’un réglage inconnu : %q", key)
		}
		if lock != LockAll && lock != LockPerson {
			return fmt.Errorf("niveau de verrou inconnu : %q", lock)
		}
	}
	return nil
}

// validateMarks checks the marks of a local document: Lifted, settings of
// t, sorted, each once; Locked, as validateLocks.
func validateMarks(t reflect.Type, lifted []string, locked map[string]Lock) error {
	for i, key := range lifted {
		if !settingKey(t, key) || i > 0 && lifted[i-1] >= key {
			return errors.New("réglages levés invalides")
		}
	}
	return validateLocks(t, locked)
}

// MDMLayer is what the MDM gives for one document: its settings, and the
// locks of its settings.
type MDMLayer[T any] struct {
	Document T
	Locks    map[string]Lock
}

// ResolvePolicy is the policy in force of a person, from local, that of
// the local administrator, and m, the MDM's (nil without); its Locked
// says which settings the MDM's locks hold.
func ResolvePolicy(local Policy, m *MDMLayer[Policy]) Policy {
	local.Locked = nil
	if m == nil {
		local.Lifted = nil
		return local
	}
	var out Policy
	out.Locked = resolve(reflect.ValueOf(&out).Elem(), reflect.ValueOf(local.Normalized()), reflect.ValueOf(m.Document), m.Locks, local.Lifted)
	if lock := m.Locks[CatalogTokensLock]; lock != "" {
		if out.Locked == nil {
			out.Locked = map[string]Lock{}
		}
		out.Locked[CatalogTokensLock] = lock
	}
	return out
}

// ResolveComputer is the configuration of the computer in force, as
// ResolvePolicy.
func ResolveComputer(local Computer, m *MDMLayer[Computer]) Computer {
	local.Locked = nil
	// Whatever the local file says, the MDM alone gives them.
	local.FixedAddresses = nil
	if m == nil {
		local.Lifted = nil
		return local
	}
	var out Computer
	out.Locked = resolve(reflect.ValueOf(&out).Elem(), reflect.ValueOf(local.Normalized()), reflect.ValueOf(m.Document), m.Locks, local.Lifted)
	return out
}

// ResolveOrganization is the configuration of the organisation in force:
// with an MDM (managed), its identity and its trust are the MDM's, every
// setting locked for everyone, m once it gave it; the keys revoked here
// stay revoked, never trusted again.
func ResolveOrganization(local Organization, m *Organization, managed bool) Organization {
	local.Locked = nil
	if !managed {
		return local
	}
	out := local
	if m != nil {
		out = *m
		for _, key := range local.RevokedKeys {
			if !slices.ContainsFunc(out.RevokedKeys, func(k string) bool { return strings.EqualFold(k, key) }) {
				out.RevokedKeys = append(slices.Clip(out.RevokedKeys), key)
			}
		}
	}
	out.Locked = map[string]Lock{}
	for _, f := range documentFields(reflect.TypeFor[Organization]()) {
		if !f.mark {
			out.Locked[f.key] = LockAll
		}
	}
	return out
}

// WithoutLockedForAll is doc, a document of the local administrator (the
// policy of a person, the configuration of the computer), without what it
// fixed or lifted of the settings locks holds for everyone
// (ARCHITECTURE.md 8.2, « Qui verrouille »): relaxed later, such a setting
// starts again from what the MDM gives. The value in force is the same
// with or without them (resolve). It returns the settings cleared, sorted,
// none when doc is unchanged.
func WithoutLockedForAll[T Policy | Computer](doc T, locks map[string]Lock) (T, []string) {
	v := reflect.ValueOf(&doc).Elem()
	var cleared []string
	for _, f := range documentFields(v.Type()) {
		if !f.mark && locks[f.key] == LockAll && !v.Field(f.index).IsZero() {
			v.Field(f.index).SetZero()
			cleared = append(cleared, f.key)
		}
	}
	lifted := v.FieldByName("Lifted")
	var kept []string
	for _, key := range lifted.Interface().([]string) {
		if locks[key] != LockAll {
			kept = append(kept, key)
		} else if !slices.Contains(cleared, key) {
			cleared = append(cleared, key)
		}
	}
	if len(cleared) == 0 {
		return doc, nil
	}
	lifted.Set(reflect.ValueOf(kept))
	slices.Sort(cleared)
	return doc, cleared
}

// resolve fills out, field by field, with the value in force
// (ARCHITECTURE.md 8.2): the one the MDM locks for everyone; else the one
// the administrator imposes (a setting imposed, or a rule given), or
// gives where it lifted the MDM's; else the one the MDM locks for the
// person; else the default of the administrator, then the MDM's. local is
// folded (Normalized). It returns the locks of the MDM that hold.
func resolve(out, local, mdm reflect.Value, locks map[string]Lock, lifted []string) map[string]Lock {
	held := map[string]Lock{}
	for _, f := range documentFields(out.Type()) {
		if f.mark {
			continue
		}
		l, m := local.Field(f.index), mdm.Field(f.index)
		lock := locks[f.key]
		var v reflect.Value
		switch {
		case lock == LockAll:
			v = withImposed(f, m, true)
			held[f.key] = LockAll
		case slices.Contains(lifted, f.key) || strong(f, l):
			v = l
		case lock == LockPerson:
			v = withImposed(f, m, true)
			held[f.key] = LockPerson
		case !l.IsZero():
			v = l
		default:
			v = withImposed(f, m, false)
		}
		out.Field(f.index).Set(v)
	}
	if len(held) == 0 {
		return nil
	}
	return held
}

// strong tells a value of the administrator over a lock of the MDM for the
// person: a setting imposed, or a rule given, which has no default.
func strong(f documentField, v reflect.Value) bool {
	// A lock covers the list as a whole. A mixed list needs an explicit lift.
	if networks, ok := v.Interface().(map[string]Setting[OrgWiFi]); ok {
		for _, w := range networks {
			if !w.Imposed {
				return false
			}
		}
		return len(networks) > 0
	}
	if f.setting {
		return v.Interface().(settingValue).imposedMark()
	}
	return !v.IsZero()
}

func withImposed(f documentField, v reflect.Value, imposed bool) reflect.Value {
	if networks, ok := v.Interface().(map[string]Setting[OrgWiFi]); ok && networks != nil {
		out := make(map[string]Setting[OrgWiFi], len(networks))
		for k, w := range networks {
			w.Imposed = imposed
			out[k] = w
		}
		return reflect.ValueOf(out)
	}
	if !f.setting || v.IsNil() {
		return v
	}
	return reflect.ValueOf(v.Interface().(settingValue).withImposed(imposed))
}

// WriteMode is how a local write meets the locks of the MDM: Administer,
// in the administrator mode or by the system, refused where it changes
// what the MDM locks for everyone, lifting what it locks for the person;
// Import, a folder, which never lifts a lock of the MDM: what the MDM locks
// stays, never refused (ARCHITECTURE.md 8.6).
type WriteMode int

const (
	Administer WriteMode = iota
	Import
)

// LocalizePolicy is the document of the local administrator to keep when
// asked is written, asked being the policy in force as read
// (ResolvePolicy) and changed: each setting asked as it was in force keeps
// what the administrator had; one changed is checked against the locks of
// the MDM, then kept as the administrator's, lifting the MDM's where it
// must. Without m, asked is kept as is, its marks aside.
func LocalizePolicy(former, asked Policy, m *MDMLayer[Policy], mode WriteMode) (Policy, error) {
	asked.Locked = nil
	if m == nil {
		asked.Lifted = nil
		return asked, nil
	}
	former, asked = canonical(former), canonical(asked)
	var next Policy
	lifted, err := localize(reflect.ValueOf(&next).Elem(), reflect.ValueOf(former.Normalized()), reflect.ValueOf(ResolvePolicy(former, m)), reflect.ValueOf(asked.Normalized()), reflect.ValueOf(m.Document), m.Locks, former.Lifted, mode)
	next.Lifted = lifted
	return next, err
}

// localAdministration and updateSource are the settings the MDM alone gives
// (Computer.LocalAdministration, Computer.UpdateSource), by their JSON name.
const (
	localAdministration = "localAdministration"
	updateSource        = "updateSource"
)

// ErrOnlyByMDM and ErrSourceOnlyByMDM refuse a local write of them.
var (
	ErrOnlyByMDM       = errors.New("Seul le MDM de votre organisation peut fermer l’administration de cet ordinateur.")
	ErrSourceOnlyByMDM = errors.New("Seul le MDM de votre organisation peut choisir d’où viennent les mises à jour de cet ordinateur.")
)

// LocalizeComputer is LocalizePolicy for the configuration of the
// computer. The settings the MDM alone gives never become the
// administrator's: refused, or left out of an import, which neither gives
// fixed addresses nor lifts those of the MDM.
func LocalizeComputer(former, asked Computer, m *MDMLayer[Computer], mode WriteMode) (Computer, error) {
	if mode == Import {
		asked.FixedAddresses = ResolveComputer(former, m).FixedAddresses
	}
	former.FixedAddresses = nil
	next, err := localizeComputer(former, asked, m, mode)
	if err == nil && next.FixedAddresses != nil {
		return Computer{}, ErrAddressesOnlyByMDM
	}
	if err == nil && next.LocalAdministration != nil {
		if mode == Administer {
			return Computer{}, ErrOnlyByMDM
		}
		next.LocalAdministration = nil
	}
	if err == nil && next.UpdateSource != nil {
		if mode == Administer {
			return Computer{}, ErrSourceOnlyByMDM
		}
		next.UpdateSource = nil
	}
	return next, err
}

func localizeComputer(former, asked Computer, m *MDMLayer[Computer], mode WriteMode) (Computer, error) {
	asked.Locked = nil
	if m == nil {
		asked.Lifted = nil
		return asked, nil
	}
	former, asked = canonical(former), canonical(asked)
	var next Computer
	lifted, err := localize(reflect.ValueOf(&next).Elem(), reflect.ValueOf(former.Normalized()), reflect.ValueOf(ResolveComputer(former, m)), reflect.ValueOf(asked.Normalized()), reflect.ValueOf(m.Document), m.Locks, former.Lifted, mode)
	next.Lifted = lifted
	return next, err
}

// localize fills next, the document of the administrator, from asked;
// former and was are the document of the administrator and the one in
// force before. It returns the settings lifted.
func localize(next, former, was, asked, mdm reflect.Value, locks map[string]Lock, formerLifted []string, mode WriteMode) ([]string, error) {
	var lifted []string
	for _, f := range documentFields(next.Type()) {
		if f.mark {
			continue
		}
		a, m := asked.Field(f.index), mdm.Field(f.index)
		lock := locks[f.key]
		keep := func() {
			next.Field(f.index).Set(former.Field(f.index))
			if slices.Contains(formerLifted, f.key) {
				lifted = append(lifted, f.key)
			}
		}
		switch {
		case reflect.DeepEqual(a.Interface(), was.Field(f.index).Interface()):
			keep()
		case lock == LockAll && mode == Administer:
			return nil, ErrLockedByOrganization
		case lock != "" && mode == Import:
			keep()
		case lock == LockPerson:
			switch {
			case reflect.DeepEqual(a.Interface(), withImposed(f, m, true).Interface()):
				// The MDM's again.
			case strong(f, a):
				next.Field(f.index).Set(a)
			default:
				next.Field(f.index).Set(a)
				lifted = append(lifted, f.key)
			}
		case !m.IsZero():
			switch {
			case reflect.DeepEqual(a.Interface(), withImposed(f, m, false).Interface()):
				// The MDM's default again.
			case a.IsZero():
				lifted = append(lifted, f.key)
			default:
				next.Field(f.index).Set(a)
			}
		default:
			next.Field(f.index).Set(a)
		}
	}
	slices.Sort(lifted)
	return lifted, nil
}

// canonical is doc as it comes back from its JSON: an empty map or list
// the JSON leaves out comes back nil, as from the interface, so that a
// document read and written back compares equal, setting by setting. On
// a failure, which a checked document cannot meet, doc as it is.
func canonical[T any](doc T) T {
	data, err := json.Marshal(doc)
	if err != nil {
		return doc
	}
	var out T
	if json.Unmarshal(data, &out) != nil {
		return doc
	}
	return out
}

// Normalized gives every setting of the configuration its own imposed
// mark, as Policy.Normalized: the configuration imposing them all at once
// (Imposed) or not.
func (p Computer) Normalized() Computer {
	if !p.Imposed {
		return p
	}
	n := p
	n.Imposed = false
	v := reflect.ValueOf(&n).Elem()
	for _, f := range documentFields(v.Type()) {
		if f.setting {
			v.Field(f.index).Set(withImposed(f, v.Field(f.index), true))
		}
	}
	return n
}

// SetBy is who set the setting key, which locked says the MDM holds or
// not.
func SetBy(locked map[string]Lock, key string) string {
	if locked[key] != "" {
		return SetByOrganization
	}
	return SetByAdministrator
}

// refusedBy is a refusal by a setting the MDM locks: it says so
// (ARCHITECTURE.md 8.2), errors.Is still finding the refusal of the
// administrator it stands for.
type refusedBy struct {
	refusal error
	text    string
}

func (e refusedBy) Error() string { return e.text }
func (e refusedBy) Unwrap() error { return e.refusal }

// Refused is refusal, a refusal « par l’administrateur », said text
// instead when by, who set the setting it refuses by (SetBy), is the
// organisation; errors.Is still finds refusal.
func Refused(refusal error, by, text string) error {
	if by == SetByOrganization {
		return refusedBy{refusal: refusal, text: text}
	}
	return refusal
}
