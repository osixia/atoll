package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	picture "github.com/osixia/atoll/ui/internal/background"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/desktop"
	"github.com/osixia/atoll/ui/internal/display"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/qrcode"
	"github.com/osixia/atoll/ui/internal/speech"
	"github.com/osixia/atoll/ui/internal/station"
	"github.com/osixia/atoll/ui/internal/uiscale"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

// The window of the start, before the interface (frontend vault-page.tsx):
// at the first start, the welcome, the code that lets the person in and
// their secret, in visible steps, their islets added afterwards in the
// interface (ARCHITECTURE.md 2.1); at the next ones, their secret
// alone. Then this program starts again in place of itself.

// startSounded, in the environment of the window or the interface started
// again, tells that the window of the start played its signature: once per
// start, not again after « Qui êtes-vous ? ».
const startSounded = "OSIXIA_ATOLL_START_SOUNDED"

// What the window shows.
const (
	startWelcome = "welcome" // the first start, its steps led by the page
	vaultOpen    = "open"    // the vault exists: its secret opens it
	vaultCreate  = "create"  // the person chooses a secret
	vaultRestore = "restore"
	vaultMissing = "missing"
	// « Qui êtes-vous ? », in the start window of our ISO: several people,
	// none chosen for this start
	startWho = "who"
	// the enrollment of a new computer by a key, its steps led by
	// osixia-atoll-agent (ARCHITECTURE.md 6.0)
	startEnroll = "enroll"
	// opened by the recovery code, the new one shown before going on
	vaultRecovered    = "recovered"
	vaultImportNotice = "importNotice"
	// osixia-atoll-agent installed but silent, or of another version: no
	// space opens, not even the one in clear without agent, until it answers.
	startUnavailable = "unavailable"
	// the start window of our ISO is done: osixia-atoll-agent opens the
	// session of the person, then stops the window (ARCHITECTURE.md 6.0.1).
	startOpening = "opening"
)

// openingWait is how long the start window shows startOpening before it
// asks again: the session on the screen stops it before; one that did not
// open has the window served again by osixia-atoll-agent.
const openingWait = time.Minute

// How often the window of an osixia-atoll-agent that does not answer tries
// again by itself.
const unavailableRetry = 3 * time.Second

// VaultView is what the page shows.
type VaultView struct {
	Existing        bool   `json:"existing"`
	ImportPending   bool   `json:"importPending"`
	CanCancelImport bool   `json:"canCancelImport"`
	Mode            string `json:"mode"`
	// First: the first start, its steps shown; Admission and Secret tell
	// which of their steps it has, besides the welcome.
	First   bool `json:"first"`
	Welcome bool `json:"welcome"`
	// Islets: the policy makes or gives the person islets, which her
	// welcome says are on the home, as osixia-atoll-agent says it
	// (Response.islets_provided), the start window included.
	Islets bool `json:"islets"`
	// Admission: the computer asks a code before this person starts, their
	// activation code or the code of the administrator, checked by
	// osixia-atoll-agent (ARCHITECTURE.md 6.0.1); Admitted once it took it.
	Admission bool `json:"admission"`
	Admitted  bool `json:"admitted"`
	Secret    bool `json:"secret"`
	// Organization manages this computer, from its configuration: it comes first,
	// Osixia Atoll after, as in the bar.
	Organization *StartOrganization `json:"organization"`
	// OrganizationFile: a new computer on our ISO, where the welcome offers
	// « Utiliser un fichier d’organisation » (ARCHITECTURE.md 6.0);
	// osixia-atoll-agent decides, refusing it once someone came.
	OrganizationFile bool `json:"organizationFile"`
	// OrganizationExport: while the export folder beside the organization
	// file taken is copied, how far, in percent (followExport); nil
	// otherwise.
	OrganizationExport *int `json:"organizationExport,omitempty"`
	// Enrollment: the enrollment of a new computer by a key under way, as
	// osixia-atoll-agent says it (Response.enrollment); the window shows it
	// in place of the first start.
	Enrollment *EnrollmentView `json:"enrollment,omitempty"`

	RetryAfter int64  `json:"retryAfter"`
	Error      string `json:"error"`
	// The layout of the keyboard the secret is typed with, and those offered.
	Keyboard string            `json:"keyboard"`
	Layouts  []keyboard.Layout `json:"layouts"`
	// The accessibility of the window, the computer's (ARCHITECTURE.md
	// 10.8): no person is chosen here yet.
	Accessibility StartAccessibility `json:"accessibility"`
	// Output and Places: the screen of this window and where each screen
	// is among the others, so that its lights span them all with those of
	// the veils of the other screens (PageLights); empty on one screen.
	Output string               `json:"output,omitempty"`
	Places map[string]bar.Place `json:"places,omitempty"`
	// RecoveryCode is the recovery code to note: of the vault to create, or
	// the new one after a recovery; drawn by osixia-atoll-agent, never kept here
	// beyond the window.
	RecoveryCode string `json:"recoveryCode"`
	// ForAdministrator: the computer has a code of the administrator, who
	// keeps the recovery codes of its people, not the person
	// (ARCHITECTURE.md 6.0.1, « Récupération des volumes »).
	ForAdministrator bool `json:"forAdministrator"`
	// AdministratorRecovers: the administrator code opens the vault again
	// (ARCHITECTURE.md 6.0.1); no recovery code to note.
	AdministratorRecovers bool `json:"administratorRecovers"`
	// MinSecret is the fewest characters of a new code of unlocking, 0 for
	// none, as osixia-atoll-agent says.
	MinSecret int32 `json:"minSecret"`
	// KeyOffered: a security key may protect the vault here, instead of a
	// code of its own; Key: the vault opens by the key of the person, whose
	// code is asked, then a touch.
	KeyOffered bool `json:"keyOffered"`
	Key        bool `json:"key"`
	// MinKeyCode is the fewest characters of the code given to a security
	// key that has none; KeyRequired: the policy leaves the key alone to
	// choose, no vault made where it is not offered.
	MinKeyCode    int32  `json:"minKeyCode"`
	KeyRequired   bool   `json:"keyRequired"`
	KeyRequiredBy string `json:"keyRequiredBy,omitempty"`
	// TPMWaiting: the TPM waits after too many wrong codes; the
	// administrator code ends it (ResetTPM).
	TPMWaiting bool `json:"tpmWaiting"`
	// AdminKey is where the wait for a security key of the administrator is,
	// after their right code (ARCHITECTURE.md 12.10), empty without one:
	// starting, ready, failed, or person, hers to plug in in its place.
	AdminKey string `json:"adminKey"`
	// ProvisionalLock: on our ISO, the TPM lock of the computer still
	// provisional, said before the code (ARCHITECTURE.md 6.0.1).
	ProvisionalLock bool `json:"provisionalLock"`
	// FirstStartFailed: that lock stays because the first start failed,
	// said in place of Secure Boot (ARCHITECTURE.md 6.0.1, « Premier
	// démarrage »).
	FirstStartFailed bool `json:"firstStartFailed,omitempty"`
	// Battery is the battery as osixia-atoll-agent watches it: during an emergency
	// shutdown, the start shows « Batterie trop faible » in place of its
	// screen (ARCHITECTURE.md 10.3). Nil until read.
	Battery *agentclient.BatteryGuard `json:"battery,omitempty"`
	// StartOffAt is when the computer turns off for its start screen left
	// alone, during the last minute (ARCHITECTURE.md 6.0.1), Unix
	// milliseconds, 0 otherwise: osixia-atoll-agent keeps the time, a key or a
	// click cancels it (Activity).
	StartOffAt int64 `json:"startOffAt"`
	// Persons are the people to choose from on « Qui êtes-vous ? ».
	Persons []StartPerson `json:"persons"`
	// Person is the one chosen on « Qui êtes-vous ? » for this start, empty
	// when the computer has one person only: « Bonjour » takes their colour.
	Person string `json:"person"`
	// PersonName names the person, shown instead of « Bonjour », as on the
	// locked screen (ARCHITECTURE.md 11.1.3): in a session added to a Linux,
	// the name of its account (ARCHITECTURE.md 2.1); on our ISO, the name
	// given to the person, empty without one.
	PersonName string `json:"personName"`
	// Background is the version of the picture of the organisation behind
	// the window, 0 for none: never that of the person, kept in their space.
	Background int64 `json:"background"`
	// Restoration of an imported space.
	Moving bool  `json:"moving"`
	Done   int64 `json:"done"`
	Total  int64 `json:"total"`
	// Keyboards are the keyboards that wait for an answer, their question
	// shown over the screen (ARCHITECTURE.md 11.6.1).
	Keyboards []WaitingKeyboard `json:"keyboards"`
}

// EnrollmentView is where the enrollment by a key is: its step (write,
// response, applying, ready), the code of its request to compare, and its
// last error, in everyday words.
type EnrollmentView struct {
	Step  string `json:"step"`
	Code  string `json:"code"`
	Error string `json:"error"`
	// Reading: a response found on a key is being read, checked and
	// applied, the key just plugged in or the reading asked again.
	Reading bool `json:"reading"`
}

// enrollmentSteps are the steps of the enrollment, as the page names them.
var enrollmentSteps = map[agentv1.EnrollmentStep]string{
	agentv1.EnrollmentStep_ENROLLMENT_STEP_WRITE:    "write",
	agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE: "response",
	agentv1.EnrollmentStep_ENROLLMENT_STEP_APPLYING: "applying",
	agentv1.EnrollmentStep_ENROLLMENT_STEP_READY:    "ready",
}

// sameEnrollment tells two views of the enrollment alike.
func sameEnrollment(a, b *EnrollmentView) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// enrollmentView is e for the page; nil without an enrollment, or a step
// this window does not know.
func enrollmentView(e *agentv1.Enrollment) *EnrollmentView {
	step, ok := enrollmentSteps[e.GetStep()]
	if !ok {
		return nil
	}
	return &EnrollmentView{Step: step, Code: e.GetCode(), Error: e.GetError(), Reading: e.GetReading()}
}

// WriteEnrollmentRequest has osixia-atoll-agent write the request of this
// computer on the key of the organization, and ReadEnrollmentResponse read
// its response on the keys, then check and apply it: the window designates
// neither key nor file (ARCHITECTURE.md 6.0).
func (v *VaultAPI) WriteEnrollmentRequest() VaultView {
	return v.enrollment(agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST)
}

func (v *VaultAPI) ReadEnrollmentResponse() VaultView {
	return v.enrollment(agentv1.Action_ACTION_ENROLLMENT_READ_RESPONSE)
}

// enrollment asks action of osixia-atoll-agent, without holding the view:
// reading the keys takes a while. The enrollment gone (another
// organization file, abandoned), the window starts again.
func (v *VaultAPI) enrollment(action agentv1.Action) VaultView {
	v.mu.Lock()
	enrolling := v.view.Mode == startEnroll
	v.mu.Unlock()
	if !enrolling {
		return v.State()
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	response, failure := agentCall(ctx, &agentv1.Request{Action: action})
	v.mu.Lock()
	defer v.mu.Unlock()
	if response == nil {
		if v.view.Enrollment != nil {
			e := *v.view.Enrollment
			e.Error = failure
			v.view.Enrollment = &e
		}
		return v.view
	}
	if e := enrollmentView(response.GetEnrollment()); e != nil {
		v.view.Enrollment = e
	} else {
		go v.finish()
	}
	return v.view
}

// WaitingKeyboard is a keyboard that waits: its identifier, its code
// (empty after too many wrong ones), the digits typed on it and the wrong
// codes, as osixia-atoll-agent gives them to the start.
type WaitingKeyboard struct {
	ID       string `json:"id"`
	Code     string `json:"code"`
	Typed    string `json:"typed"`
	Failures int    `json:"failures"`
}

// choosesPerson tells whether the start window asks « Qui êtes-vous ? »:
// several people, none chosen for this start, and no enrollment under way.
// Once a response is applied, its people take the place of the unnamed
// person, none chosen; the computer stays « prêt » until it is turned off
// (ARCHITECTURE.md 6.0), the window started again or not.
func choosesPerson(response *agentv1.Response) bool {
	return response != nil && response.Person == "" && len(response.Persons) > 1 && response.GetEnrollment() == nil
}

// waitingKeyboards are the keyboards of vm that wait.
func waitingKeyboards(vm *agentv1.UsbVm) []WaitingKeyboard {
	var out []WaitingKeyboard
	for _, d := range vm.GetDevices() {
		if d.Input == agentv1.InputState_INPUT_STATE_WAITING && (d.KeyboardCode != "" || d.KeyboardFailures > 0) {
			out = append(out, WaitingKeyboard{ID: d.BusId, Code: d.KeyboardCode, Typed: d.KeyboardTyped, Failures: int(d.KeyboardFailures)})
		}
	}
	return out
}

// AcceptKeyboard and RefuseKeyboard answer a keyboard that waits, from a
// device already accepted: accepted here, it serves only to open
// (ARCHITECTURE.md 11.6.1). The keyboards follow by followBattery.
func (v *VaultAPI) AcceptKeyboard(id string) error {
	return answerKeyboard(agentv1.Action_ACTION_USB_ACCEPT, id)
}
func (v *VaultAPI) RefuseKeyboard(id string) error {
	return answerKeyboard(agentv1.Action_ACTION_USB_REFUSE, id)
}

func answerKeyboard(action agentv1.Action, id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, failure := agentCall(ctx, &agentv1.Request{Action: action, Id: id}); failure != "" {
		return errors.New(failure)
	}
	return nil
}

// StartAccessibility is the screen reader, its speed and the high contrast
// of the window, as osixia-atoll-agent applies them for the computer, with those
// its configuration imposes; and whether the window plays the signature.
type StartAccessibility struct {
	ScreenReader bool                   `json:"screenReader"`
	VoiceSpeed   int                    `json:"voiceSpeed"`
	HighContrast bool                   `json:"highContrast"`
	Imposed      StartAccessibilityLock `json:"imposed"`
	By           map[string]string      `json:"by"`
	Sound        bool                   `json:"sound"`
}

// StartAccessibilityLock tells which the configuration of the computer
// imposes: greyed on the window, refused by osixia-atoll-agent.
type StartAccessibilityLock struct {
	ScreenReader bool `json:"screenReader"`
	VoiceSpeed   bool `json:"voiceSpeed"`
	HighContrast bool `json:"highContrast"`
}

// startAccessibility reads what osixia-atoll-agent applies; without its answer,
// all off, the speed of Atoll and the signature played.
func startAccessibility(response *agentv1.Response) StartAccessibility {
	a := response.GetInput().GetAccessibility()
	speed := int(a.GetVoiceSpeed())
	if !policy.ValidVoiceSpeed(speed) {
		speed = policy.DefaultVoiceSpeed
	}
	imposed := a.GetImposed()
	by := make(map[string]string)
	for _, key := range []string{"screenReader", "voiceSpeed", "highContrast"} {
		if slices.Contains(imposed, key) {
			by[key] = policy.SetByAdministrator
			if slices.Contains(a.GetOrganizationImposed(), key) {
				by[key] = policy.SetByOrganization
			}
		}
	}
	return StartAccessibility{ScreenReader: a.GetScreenReader(), VoiceSpeed: speed, HighContrast: a.GetHighContrast(), Sound: !a.GetStartSoundOff(),
		By: by, Imposed: StartAccessibilityLock{ScreenReader: slices.Contains(imposed, "screenReader"), VoiceSpeed: slices.Contains(imposed, "voiceSpeed"), HighContrast: slices.Contains(imposed, "highContrast")}}
}

// StartPerson is a person on « Qui êtes-vous ? »: osixia-atoll-agent's identifier
// and the name given, a label only.
type StartPerson struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// StartOrganization is what the window shows of the organisation: its
// name, its logo (an image data URL, shown in an image element only) and
// its help desk, each part only when the policy gives it (bounded by
// policy.Support.Validate).
type StartOrganization struct {
	Name    string `json:"name"`
	Logo    string `json:"logo"`
	Support string `json:"support"`
	Hours   string `json:"hours"`
	Phone   string `json:"phone"`
	Email   string `json:"email"`
}

// VaultAPI passes the secret of the person to osixia-atoll-agent, which alone
// checks it and opens their vault (ARCHITECTURE.md 6.0.1); the secret is
// kept nowhere here. In the session added to a Linux, this window is the
// only place to type it (a known limit, ARCHITECTURE.md 6.0.1).
type VaultAPI struct {
	// screens: the labwc configuration and the socket of the windows of
	// the other screens (startScreens), empty without labwc.
	screens      startScreensOf
	mu           sync.Mutex
	view         VaultView
	choice       personal.Choice
	keyboard     *keyboard.Service
	emit         func(VaultView)
	finish       func()
	cancelImport context.CancelFunc
	// keyGivenUp counts the waits for a key of the administrator given up
	// (CancelAdminKey): a call under way then has nothing left to say.
	keyGivenUp int
	// background is the file of the picture of the organisation, once
	// drawn again here.
	background string
	// voice is that of the screen reader, made at its first words.
	voice *speech.Voice
	// activity wakes tellActivity, at once when true.
	activity chan bool
	// start: the start window of our ISO, under its own account, without
	// access to the space of the person: it ends once the space is open,
	// and her session takes back her data (ARCHITECTURE.md 6.0.1).
	start bool
	// power is the question of the power key (power_key.go).
	power *powerQuestion
}

// agentChoices keeps the choice of the first start with osixia-atoll-agent, for the
// person open (personal.Choices).
type agentChoices struct{}

func (agentChoices) Load() personal.Choice {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	response, _ := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	c := response.GetStartChoice()
	return personal.Choice{Welcomed: c.GetWelcomed()}
}

func (agentChoices) Save(c personal.Choice) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_START_CHOICE, StartChoice: &agentv1.StartChoice{Welcomed: c.Welcomed}})
	if failure != "" {
		return errors.New(failure)
	}
	return nil
}

// adminKeyWaits names, for the page, the waits for a key of the administrator.
var adminKeyWaits = map[agentv1.AdminKeyWait]string{
	agentv1.AdminKeyWait_ADMIN_KEY_WAIT_STARTING: "starting",
	agentv1.AdminKeyWait_ADMIN_KEY_WAIT_READY:    "ready",
	agentv1.AdminKeyWait_ADMIN_KEY_WAIT_FAILED:   "failed",
	agentv1.AdminKeyWait_ADMIN_KEY_WAIT_PERSON:   "person",
}

// administratorCall asks r, by the administrator code, and by the code of
// their security key when it carries one, with v.mu held, released during
// the call: a touch may be waited for, and the view tells meanwhile which
// key to plug in. Without the code of the key yet, that it is missing is a
// step to come, not an error.
func (v *VaultAPI) administratorCall(r *agentv1.Request) (*agentv1.Response, string) {
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	given := v.keyGivenUp
	v.mu.Unlock()
	response, failure := agentCall(ctx, r)
	v.mu.Lock()
	if given != v.keyGivenUp {
		v.view.AdminKey, v.view.Error = "", ""
		return response, failure
	}
	if response != nil {
		v.view.AdminKey = adminKeyWaits[response.GetAdmin().GetKeyWait()]
	}
	if v.view.AdminKey != "" && r.AdminKeyCode == "" {
		failure = ""
	}
	v.view.Error = failure
	return response, failure
}

// CancelAdminKey gives up the wait for a key of the administrator.
func (v *VaultAPI) CancelAdminKey() VaultView {
	v.mu.Lock()
	v.keyGivenUp++
	v.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_ADMIN_KEY})
	v.mu.Lock()
	defer v.mu.Unlock()
	v.view.AdminKey, v.view.Error = "", failure
	return v.view
}

func agentCall(ctx context.Context, r *agentv1.Request) (*agentv1.Response, string) {
	response, err := (agentipc.Client{}).Call(ctx, r)
	if err != nil {
		return nil, err.Error()
	}
	return response, response.Error
}

func (v *VaultAPI) State() VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.view
}

// SetKeyboard changes the layout of the keyboard, before the secret is typed.
func (v *VaultAPI) SetKeyboard(layout string) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keyboard != nil {
		settings := v.keyboard.Current().Settings
		settings.Layout = layout
		if err := v.keyboard.Set(settings); err != nil {
			v.view.Error = err.Error()
		}
		v.view.Keyboard = v.keyboard.Current().Layout
	}
	return v.view
}

// keptKeyboard is the keyboard osixia-atoll-agent keeps for the computer,
// nil before a first choice.
func keptKeyboard(k *agentv1.KeyboardSettings) *keyboard.Settings {
	if k == nil {
		return nil
	}
	return &keyboard.Settings{Layout: k.Layout, Repeat: k.Repeat, Delay: int(k.Delay), Rate: int(k.Rate)}
}

// keepKeyboard gives a new choice to osixia-atoll-agent, which checks it and
// keeps it for the computer.
func keepKeyboard(s keyboard.Settings) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{
		Keyboard: &agentv1.KeyboardSettings{Layout: s.Layout, Repeat: s.Repeat, Delay: uint32(s.Delay), Rate: uint32(s.Rate)}}})
	if failure != "" {
		log.Printf("start: keyboard not kept: %s", failure)
		return errors.New("Clavier changé, mais il n’a pas pu être gardé pour le prochain démarrage.")
	}
	return nil
}

// SetScreenReader turns the screen reader of the window on or off, kept for
// the computer; its words said before the voice goes.
func (v *VaultAPI) SetScreenReader(on bool) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	next := v.view.Accessibility
	next.ScreenReader = on
	v.keepAccessibility(next)
	if on = v.view.Accessibility.ScreenReader; on {
		v.sayLocked("Lecteur d’écran activé.", true)
	} else {
		v.sayLocked("Lecteur d’écran désactivé.", true)
		if voice := v.voice; voice != nil {
			v.voice = nil
			time.AfterFunc(2*time.Second, voice.Close)
		}
	}
	return v.view
}

// SetVoiceSpeed changes how fast the screen reader of the window speaks.
func (v *VaultAPI) SetVoiceSpeed(speed int) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !policy.ValidVoiceSpeed(speed) {
		return v.view
	}
	next := v.view.Accessibility
	next.VoiceSpeed = speed
	v.keepAccessibility(next)
	if v.voice != nil {
		v.voice.Set(speech.Settings{Speed: v.view.Accessibility.VoiceSpeed})
	}
	return v.view
}

// SetHighContrast turns the high contrast of the window on or off.
func (v *VaultAPI) SetHighContrast(on bool) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	next := v.view.Accessibility
	next.HighContrast = on
	v.keepAccessibility(next)
	return v.view
}

// keepAccessibility gives next to osixia-atoll-agent, which checks it, refuses
// what the configuration of the computer imposes and keeps the rest for the
// computer; the window applies what it answers, or next without an answer.
func (v *VaultAPI) keepAccessibility(next StartAccessibility) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	response, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{
		ScreenReader: next.ScreenReader, VoiceSpeed: uint32(next.VoiceSpeed), HighContrast: next.HighContrast}}})
	if failure != "" {
		log.Printf("start: accessibility not kept: %s", failure)
	}
	if response.GetInput().GetAccessibility() != nil {
		next = startAccessibility(response)
	}
	v.view.Accessibility = next
}

// Speak says text with the voice of the screen reader, when it is on: the
// page tells what has the focus (lib/screen-reader.ts), never what a field
// of a code holds.
func (v *VaultAPI) Speak(text string, interrupt bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Accessibility.ScreenReader {
		v.sayLocked(text, interrupt)
	}
}

func (v *VaultAPI) sayLocked(text string, interrupt bool) {
	if v.voice == nil {
		v.voice = speech.New(speech.Dir, speech.Settings{Speed: v.view.Accessibility.VoiceSpeed})
	}
	if err := v.voice.Say(text, interrupt); err != nil {
		log.Printf("start: screen reader: %v", err)
	}
}

// soundOn tells whether the configuration of the computer lets the window
// play the signature.
func (v *VaultAPI) soundOn() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.view.Accessibility.Sound
}

// closeVoice frees the voice as the window closes.
func (v *VaultAPI) closeVoice() {
	v.mu.Lock()
	voice := v.voice
	v.voice = nil
	v.mu.Unlock()
	if voice != nil {
		voice.Close()
	}
}

// Shutdown turns the computer off, or restarts it, from the window, before
// anything of the person is open, never while restoring an import.
func (v *VaultAPI) Shutdown(restart bool) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Moving {
		return v.view
	}
	if err := (station.Host{}).Shutdown(restart); err != nil {
		v.view.Error = err.Error()
	}
	return v.view
}

// RecoveryQR draws the recovery code shown, on demand, as a QR code of the
// code alone, which a telephone copies as is and which fits the compact
// alphanumeric mode: never drawn otherwise, a QR code reading
// from afar.
func (v *VaultAPI) RecoveryQR() qrcode.Code {
	v.mu.Lock()
	defer v.mu.Unlock()
	code := v.view.RecoveryCode
	if code == "" {
		return qrcode.Code{}
	}
	var groups []string
	for i := 0; i < len(code); i += 4 {
		groups = append(groups, code[i:min(i+4, len(code))])
	}
	drawn, err := qrcode.Draw(strings.Join(groups, "-"))
	if err != nil {
		log.Print("start: recovery code not drawn: ", err)
	}
	return drawn
}

// Choose tells osixia-atoll-agent the person of this start; then the window starts
// again, for them (prepareSpace).
func (v *VaultAPI) Choose(id string) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Mode != startWho {
		return v.view
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHOOSE_PERSON, PersonId: id}); failure != "" {
		v.view.Error = failure
		return v.view
	}
	go v.finish()
	return v.view
}

// Retry starts the window again once osixia-atoll-agent answers, at once if
// asked, every unavailableRetry meanwhile.
func (v *VaultAPI) Retry() VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Mode != startUnavailable {
		return v.view
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if response, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); err != nil || response == nil {
		return v.view
	}
	go v.finish()
	return v.view
}

// retryAgent tries again until osixia-atoll-agent answers or ctx ends.
func (v *VaultAPI) retryAgent(ctx context.Context) {
	ticker := time.NewTicker(unavailableRetry)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v.Retry()
		}
	}
}

// Admit passes the code typed to osixia-atoll-agent, which lets the person start or
// not; it is not kept here. keyCode is that of the security key of the
// administrator, asked after their code when the computer requires one.
func (v *VaultAPI) Admit(code, keyCode string) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.view.Admission || v.view.Admitted {
		return v.view
	}
	response, _ := v.administratorCall(&agentv1.Request{Action: agentv1.Action_ACTION_ADMIT, AdmissionCode: code, AdminKeyCode: keyCode})
	if a := response.GetAdmission(); a != nil {
		v.view.Admitted, v.view.RetryAfter = a.Admitted, a.RetryAfter
	}
	return v.view
}

// OrganizationFiles lists the organization files on the keys, read by
// osixia-atoll-agent through the USB VM, never by the webview.
func (v *VaultAPI) OrganizationFiles() (desktop.USBFiles, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	response, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_FILES, FileKind: agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP})
	if failure != "" {
		return desktop.USBFiles{}, errors.New(failure)
	}
	result := desktop.USBFiles{Files: []desktop.USBFile{}, Unreadable: []string{}}
	for _, f := range response.UsbFiles {
		result.Files = append(result.Files, desktop.USBFile{BusID: f.BusId, Path: f.Path, Size: f.Size, Name: path.Base(f.Path), Device: "Clé USB"})
	}
	for range response.UsbUnreadable {
		result.Unreadable = append(result.Unreadable, "Clé USB")
	}
	return result, nil
}

// UseOrganizationFile gives f to osixia-atoll-agent, which takes it in
// place of the organization file of this computer or refuses it; taken,
// its people with it, the window starts again with what it sets.
// The lock is not held during the call, for the view to tell how far the
// copy of its export is meanwhile (followExport); osixia-atoll-agent takes
// one file at a time.
func (v *VaultAPI) UseOrganizationFile(f desktop.USBFile) (VaultView, error) {
	v.mu.Lock()
	allowed, view := v.view.OrganizationFile, v.view
	v.mu.Unlock()
	if !allowed {
		return view, errors.New("Cet ordinateur n’accepte plus de fichier d’organisation.")
	}
	// Its export copied from the key and its people made, as an import.
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	defer cancel()
	stop := v.followExport(ctx)
	_, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USE_ORGANIZATION_FILE, UsbFile: &agentv1.UsbFile{BusId: f.BusID, Path: f.Path, Size: f.Size}})
	view = stop()
	if failure != "" {
		return view, errors.New(failure)
	}
	go v.finish()
	return view, nil
}

// admit lets in the person of a computer that asks no code, once their
// first start is past: on one that asks it later, they were here before.
func admit() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if response, _ := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); response.GetAdmission() != nil && !response.GetAdmission().Admitted && !response.GetAdmission().Required {
		if _, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIT}); failure != "" {
			log.Print("start: not let in: ", failure)
		}
	}
}

func (v *VaultAPI) Open(secret string) VaultView {
	return v.unlock(agentv1.Action_ACTION_OPEN_VAULT, secret, false)
}

// Create makes the vault, protected by secret, the code of the security
// key of the person with useKey.
// CheckKey tells, once it differs from seen or after a few seconds,
// whether a security key is plugged in and has a code: the page asks to
// plug it in, then its code or one to choose for it.
func (v *VaultAPI) CheckKey(seen agentclient.KeyCheck) agentclient.KeyCheck {
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	check, err := (&agentclient.Client{}).CheckSecurityKey(ctx, seen)
	if err != nil {
		return agentclient.KeyCheck{Error: err.Error()}
	}
	return check
}

func (v *VaultAPI) Create(secret string, useKey bool) VaultView {
	return v.unlock(agentv1.Action_ACTION_CREATE_VAULT, secret, useKey)
}

func (v *VaultAPI) unlock(action agentv1.Action, secret string, useKey bool) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.unlockLocked(action, secret, useKey)
	return v.view
}

// unlockLocked opens or creates the vault with v.mu held.
func (v *VaultAPI) unlockLocked(action agentv1.Action, secret string, useKey bool) bool {
	// Argon2id, several times, and for a new vault its file system: 21 s
	// measured for a creation (agentipc.SlowRequestTime).
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	response, failure := agentCall(ctx, &agentv1.Request{Action: action, VaultSecret: secret, VaultUseKey: useKey})
	v.view.Error = failure
	if response != nil && response.Vault != nil {
		v.view.ImportPending = response.Vault.ImportPending || portableWaiting()
		v.view.RetryAfter = response.Vault.RetryAfter
		v.view.TPMWaiting = response.Vault.TpmWaiting
	}
	if failure != "" || vaultMode(response.GetVault()) != "" {
		if v.view.Error == "" {
			v.view.Error = "Votre espace n’a pas pu s’ouvrir. Réessayez."
		}
		// Asked again when shown: osixia-atoll-agent may have drawn another.
		v.view.RecoveryCode = ""
		return false
	}
	v.view.Error, v.view.RecoveryCode = "", ""
	v.opened()
	return true
}

// opened restores a pending import in the personal session only.
func (v *VaultAPI) opened() {
	if !v.start && v.view.ImportPending {
		v.startRestore()
		return
	}
	v.done()
}

// RecoveryCode asks osixia-atoll-agent the recovery code of the vault to create,
// shown before it is: the same until then.
func (v *VaultAPI) RecoveryCode() VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	response, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_VAULT_RECOVERY_CODE})
	v.view.Error = failure
	if response != nil {
		v.view.RecoveryCode = response.VaultRecoveryCode
	}
	return v.view
}

// Recover opens the vault with the recovery code the person typed and
// protects it by the secret they chose; the new code osixia-atoll-agent gives is
// shown, until Continue.
func (v *VaultAPI) Recover(code, secret string, useKey bool) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Mode != vaultOpen {
		return v.view
	}
	// Argon2id for each key cryptsetup writes or checks: five, some 35 s
	// at the pace of a creation (agentipc.SlowRequestTime).
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	response, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RECOVER_VAULT, VaultRecovery: code, VaultSecret: secret, VaultUseKey: useKey})
	v.view.Error = failure
	if response != nil && response.Vault != nil {
		v.view.RetryAfter = response.Vault.RetryAfter
	}
	if failure != "" || vaultMode(response.GetVault()) != "" || response.VaultRecoveryCode == "" {
		if v.view.Error == "" {
			v.view.Error = "Votre espace n’a pas pu s’ouvrir. Réessayez."
		}
		return v.view
	}
	v.view.Mode, v.view.RecoveryCode = vaultRecovered, response.VaultRecoveryCode
	return v.view
}

// RecoverByAdministrator opens the vault by the administrator code, typed
// by them, and protects it by the secret the person chose; nothing to note.
func (v *VaultAPI) RecoverByAdministrator(code, secret string, useKey bool, keyCode string) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Mode != vaultOpen {
		return v.view
	}
	given := v.keyGivenUp
	response, failure := v.administratorCall(&agentv1.Request{Action: agentv1.Action_ACTION_RECOVER_VAULT, AdminCurrentCode: code, VaultSecret: secret, VaultUseKey: useKey, AdminKeyCode: keyCode})
	if response != nil && response.Vault != nil {
		v.view.RetryAfter = response.Vault.RetryAfter
	}
	if v.view.AdminKey != "" && failure == "" || failure != "" && given != v.keyGivenUp {
		return v.view
	}
	if failure != "" || vaultMode(response.GetVault()) != "" {
		if v.view.Error == "" {
			v.view.Error = "Votre espace n’a pas pu s’ouvrir. Réessayez."
		}
		return v.view
	}
	v.opened()
	return v.view
}

// ResetTPM ends the wait of the TPM after too many wrong codes by the
// administrator code, for the person to try hers again; osixia-atoll-agent checks
// it, never this window.
func (v *VaultAPI) ResetTPM(code, keyCode string) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	response, _ := v.administratorCall(&agentv1.Request{Action: agentv1.Action_ACTION_RESET_TPM_LOCKOUT, AdminCode: code, AdminKeyCode: keyCode})
	if response != nil && response.Vault != nil {
		v.view.TPMWaiting = response.Vault.TpmWaiting
	}
	return v.view
}

// Continue goes on after the new recovery code was shown.
func (v *VaultAPI) Continue() VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch v.view.Mode {
	case vaultRecovered:
		v.view.RecoveryCode = ""
		v.opened()
	case vaultImportNotice:
		v.opened()
	}
	return v.view
}

// Finish completes the first start after any required admission.
func (v *VaultAPI) Finish(secret string, useKey bool) VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.view.First || v.view.Mode != startWelcome {
		return v.view
	}
	if v.view.Admission && !v.view.Admitted {
		v.view.Error = "Tapez d’abord votre code."
		return v.view
	}
	if !v.view.Secret {
		if v.view.ImportPending && !v.start {
			v.startRestore()
			return v.view
		}
		v.done()
		return v.view
	}
	if secret == "" {
		v.view.Error = "Choisissez votre code de déverrouillage."
		return v.view
	}
	action := agentv1.Action_ACTION_CREATE_VAULT
	if v.view.Existing {
		action = agentv1.Action_ACTION_OPEN_VAULT
	}
	v.unlockLocked(action, secret, useKey && action == agentv1.Action_ACTION_CREATE_VAULT)
	return v.view
}

// done ends the window, the first start past; with v.mu held.
func (v *VaultAPI) done() {
	if v.view.First {
		v.choice.Welcomed = true
		v.save()
		admit()
	}
	go v.finish()
}

func (v *VaultAPI) save() {
	if err := personal.SaveChoice(v.choice); err != nil {
		log.Print("start: ", err)
	}
}

func (v *VaultAPI) RetryRestore() VaultView {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.view.Mode == vaultRestore && v.view.ImportPending && !v.view.Moving {
		v.startRestore()
	}
	return v.view
}

// vaultMode only permits the desktop when the service confirms an open vault.
func vaultMode(state *agentv1.VaultState) string {
	switch {
	case !state.GetAvailable() || state.Open && !state.Exists:
		return vaultMissing
	case state.Open:
		return ""
	case state.Exists:
		return vaultOpen
	default:
		return vaultCreate
	}
}

// prepareSpace only runs without an agent in standalone development.
func prepareSpace(pages fs.FS, labwcConfig, barSocket string, start bool) {
	// The power key, before anything shows: a press asks the window
	// (power_key.go), never turns the computer off at once.
	holdPowerKey(labwcConfig)
	screens := startScreensOf{rc: labwcConfig, socket: barSocket}
	view := VaultView{}
	if start {
		// The screens as the computer keeps them, from osixia-atoll-agent.
		display.SetComputerCopy(startDisplays{})
		display.ApplyKept(context.Background(), labwcConfig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	response, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	// The session of the person opens: the start window waits for it to
	// stop it.
	if start && response == nil && failure == agentipc.StartOver {
		cancel()
		showStart(pages, &VaultAPI{view: VaultView{Mode: startOpening}, screens: screens, start: true})
		self, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		log.Fatal(syscall.Exec(self, os.Args, os.Environ()))
	}
	// The session of an account is that of its person, whom
	// osixia-atoll-agent names before serving it (ARCHITECTURE.md 2.1, 6.2):
	// one that names none opens no space, not even the one in clear without
	// agent, which is not hers.
	if !start && response != nil && response.Person == "" {
		response, failure = nil, "no person open for this account"
	}
	// Installed but silent, or of another version: the space in clear
	// without agent is not that of the person, nor anything to show; the
	// window waits for osixia-atoll-agent, then starts again.
	if response == nil && (start || agentipc.Installed()) {
		cancel()
		log.Print("start: osixia-atoll-agent unavailable: ", failure)
		showStart(pages, &VaultAPI{view: VaultView{Mode: startUnavailable}, screens: screens, start: start})
		self, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		log.Fatal(syscall.Exec(self, os.Args, os.Environ()))
	}
	// « Qui êtes-vous ? », in the start window of our ISO alone: several
	// people, none chosen yet for this start; the window starts again once
	// one is.
	if start && choosesPerson(response) {
		cancel()
		who := VaultView{Mode: startWho, Accessibility: startAccessibility(response)}
		for _, p := range response.Persons {
			who.Persons = append(who.Persons, StartPerson{ID: p.Id, Name: p.Name})
		}
		showStart(pages, &VaultAPI{view: who, screens: screens, start: start})
		self, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		log.Fatal(syscall.Exec(self, os.Args, os.Environ()))
	}
	// The person open, and their choice, as osixia-atoll-agent keeps them: before
	// anything of theirs is read.
	if response != nil {
		personal.Open(response.Person, agentChoices{})
		if len(response.Persons) > 1 {
			view.Person = response.Person
		}
		if response.GetInstallation() != agentv1.Installation_INSTALLATION_ISO {
			view.PersonName = desktop.AccountName()
		} else {
			for _, p := range response.Persons {
				if p.Id == response.Person {
					view.PersonName = p.Name
				}
			}
		}
	}
	choice := personal.LoadChoice()
	var applies policy.Policy
	var organization policy.Organization
	if response != nil {
		if shown, _ := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); shown != nil && len(shown.Policy) > 0 {
			applies, _ = policy.ParseShown(shown.Policy)
			organization, _ = policy.ParseOrganization(shown.Organization)
			view.Islets = shown.IsletsProvided
		}
	} else if failure != "" {
		log.Print("start: ", failure)
	}
	cancel()
	state := response.GetVault()
	if response != nil {
		view.Mode = vaultMode(state)
		if !start && view.Mode == "" && (state.ImportPending || portableWaiting()) && response.GetAdmission().GetAdmitted() {
			view.Mode = vaultRestore
		}
		view.RetryAfter = state.GetRetryAfter()
	}
	// The first start, without a vault yet: one there already opens alone.
	view.First = !choice.Welcomed && view.Mode != vaultMissing
	// A person not let in yet on a computer that asks it starts by their
	// code, whatever they did before (ARCHITECTURE.md 6.0.1).
	if a := response.GetAdmission(); a != nil && a.Required && !a.Admitted && view.Mode != vaultMissing {
		view.First, view.Admission = true, true
	}
	admin := response.GetAdmin()
	view.ForAdministrator = admin != nil && admin.Protected
	view.AdministratorRecovers = state != nil && state.AdministratorRecovers
	view.MinSecret = state.GetMinSecret()
	view.KeyOffered, view.Key = state.GetKeyOffered(), state.GetKey()
	view.MinKeyCode, view.KeyRequired = state.GetMinKeyCode(), state.GetKeyRequired()
	view.KeyRequiredBy = state.GetKeyRequiredBy()
	view.Existing = state.GetExists()
	view.Secret = view.Mode == vaultCreate || view.Mode == vaultOpen
	view.ImportPending = state.GetImportPending() || portableWaiting()
	view.ProvisionalLock = response.GetProvisionalLock()
	view.FirstStartFailed = response.GetFirstStartFailed()
	if o := organization; o.Name != "" {
		view.Organization = &StartOrganization{Name: o.Name, Logo: o.Logo}
		if o.Support != nil {
			view.Organization.Support, view.Organization.Hours = o.Support.Name, o.Support.Hours
			view.Organization.Phone, view.Organization.Email = o.Support.Phone, o.Support.Email
		}
	}
	// The welcome, unless the policy turns it off; then the first start has
	// only what it asks, or nothing.
	view.Welcome = view.First && applies.WelcomeShown()
	view.OrganizationFile = view.Welcome && !view.Admission && response != nil && len(response.Persons) == 1 &&
		response.GetInstallation() == agentv1.Installation_INSTALLATION_ISO
	if view.First && !view.Welcome && !view.Secret && !view.Admission {
		view.First = false
		choice.Welcomed = true
		_ = personal.SaveChoice(choice)
	}
	if view.First {
		view.Mode = startWelcome
	}
	// The enrollment of a new computer by a key under way: its steps in
	// place of the first start, nobody starting before it ends
	// (ARCHITECTURE.md 6.0); another organization file still offered while
	// its response is awaited.
	if e := enrollmentView(response.GetEnrollment()); e != nil {
		view.Mode, view.Enrollment = startEnroll, e
		view.OrganizationFile = (e.Step == "write" || e.Step == "response") && !view.Admission && len(response.Persons) == 1 &&
			response.GetInstallation() == agentv1.Installation_INSTALLATION_ISO
	}
	if view.Mode == "" && !start {
		personal.Settle()
		admit()
		return
	}
	if view.Mode == "" {
		admit()
		view.Mode = startOpening
	}
	view.Accessibility = startAccessibility(response)
	api := &VaultAPI{view: view, choice: choice, screens: screens, start: start}
	if labwcConfig != "" {
		api.keyboard = keyboard.New(labwcConfig)
		// On our ISO, the layout the code is typed with is the computer's,
		// kept by osixia-atoll-agent for the next starts (ARCHITECTURE.md
		// 10.6): the account of the window keeps nothing.
		if response.GetInstallation() == agentv1.Installation_INSTALLATION_ISO {
			api.keyboard.KeepWith(keptKeyboard(response.GetInput().GetKeyboard()), keepKeyboard)
		}
		api.view.Keyboard, api.view.Layouts = api.keyboard.Current().Layout, api.keyboard.Current().Layouts
	}
	// Of the files of the policy, the start window of our ISO reads this
	// one alone (ARCHITECTURE.md 6.2).
	if print, ok := policy.FilePrint(organization.Background); ok {
		go api.loadBackground(print)
	}
	showStart(pages, api)
	api.dropBackground()
	self, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(syscall.Exec(self, os.Args, os.Environ()))
}

// startDisplays reads the copy of the screens at the computer from
// osixia-atoll-agent for the start window of our ISO (display.ComputerCopy);
// the window never keeps one: only the session of a person does.
type startDisplays struct{}

func (startDisplays) Kept() bool { return true }

func (startDisplays) ReadDisplays() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return (&agentclient.Client{}).ReadDisplays(ctx)
}

func (startDisplays) SaveDisplays([]byte) error {
	return errors.New("la fenêtre de démarrage ne garde pas la disposition des écrans")
}

// startBackground is where the picture of the organisation is kept while
// the window of the start shows: in the memory of the session, of the
// account alone; none without it.
func startBackground() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "osixia-atoll-start-background.jpg")
	}
	return ""
}

// loadBackground reads the picture the policy of the organisation gives
// from osixia-atoll-agent, checked by its print, draws it again within bounds
// (internal/background), so that WebKit never reads the file of the
// policy, then shows it behind the window. It is not of the person: it may
// show before their space opens.
func (v *VaultAPI) loadBackground(print string) {
	path := startBackground()
	if path == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	data, err := (&agentclient.Client{}).PolicyFile(ctx, print)
	if err == nil {
		data, err = picture.Prepare(data)
	}
	if err == nil {
		err = picture.Save(path, data)
	}
	if err != nil {
		log.Print("start: background of the policy: ", err)
		return
	}
	version, _ := strconv.ParseInt(print[:15], 16, 64)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.background, v.view.Background = path, version
	if v.emit != nil {
		v.emit(v.view)
	}
}

// backgroundFile is the picture served behind the window, empty for none.
func (v *VaultAPI) backgroundFile() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.background
}

// dropBackground removes the picture once the window has gone; the
// interface serves its own.
func (v *VaultAPI) dropBackground() {
	if path := startBackground(); path != "" {
		os.Remove(path)
	}
}

// showStart shows the window of the start over the whole screen until it
// ends.
func showStart(pages fs.FS, api *VaultAPI) {
	uiscale.Initialize()
	wapp := application.New(application.Options{
		Name:           "Osixia Atoll",
		Services:       []application.Service{application.NewService(api)},
		Assets:         application.AssetOptions{Handler: picture.Handler(api.backgroundFile, application.AssetFileServerFS(pages)), DisableLogging: true},
		Linux:          application.LinuxOptions{ProgramName: bar.InterfaceID, ApplicationID: bar.VaultID},
		SingleInstance: &application.SingleInstanceOptions{UniqueID: "net.osixia.atoll.ui.vault", OnSecondInstanceLaunch: func(application.SecondInstanceData) {}},
	})
	var once sync.Once
	api.emit = func(v VaultView) { wapp.Event.Emit("vault", v) }
	following, stopFollowing := context.WithCancel(context.Background())
	defer stopFollowing()
	api.activity = make(chan bool, 1)
	go api.followBattery(following)
	go api.tellActivity(following)
	api.power = newPowerQuestion(api.turnOffByKey, func(s PowerKeyState) { wapp.Event.Emit("power-key", s) })
	api.power.allowed = api.notMoving
	// The windows of the other screens end before the interface starts
	// again in this process, which draws its own.
	others, output, places := api.screens.start(following, api.view.Accessibility.HighContrast, api.power.Ask)
	defer others()
	api.mu.Lock()
	api.view.Output, api.view.Places = output, places
	api.mu.Unlock()
	api.finish = func() { once.Do(func() { wapp.Quit() }) }
	if api.view.Mode == startUnavailable {
		go api.retryAgent(following)
	}
	if api.view.Mode == startOpening {
		opening := time.AfterFunc(openingWait, func() { api.finish() })
		defer opening.Stop()
	}
	if api.view.Mode == vaultRestore {
		api.mu.Lock()
		api.startRestore()
		api.mu.Unlock()
	}
	// Resizable for the compositor, which could not make it fill the screen
	// otherwise; the page takes off the resize edges of Wails (vault-main.tsx).
	// The page at the size chosen for the screen, as the interface.
	zoom := 1.0
	if labwc.Running() {
		zoom = display.PrimarySize()
	}
	window := wapp.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "vault",
		Zoom:             zoom,
		Title:            "Osixia Atoll",
		URL:              "/vault.html",
		Frameless:        true,
		StartState:       application.WindowStateFullscreen,
		BackgroundColour: application.NewRGBA(10, 10, 10, 255),
		Linux:            application.LinuxWindow{WebviewGpuPolicy: gpu},
	})
	// Asked before the window maps, labwc may not take the full screen:
	// asked again once it shows.
	// Ready, the window plays the signature of Osixia Atoll (ARCHITECTURE.md
	// 10.8): whoever does not see the screen knows it waits, and that Alt
	// and S turn its screen reader on.
	window.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) {
		window.Fullscreen()
		if os.Getenv(startSounded) == "" && api.soundOn() {
			_ = os.Setenv(startSounded, "1")
			speech.PlaySignature()
		}
	})
	if err := wapp.Run(); err != nil {
		log.Fatal(err)
	}
	api.closeVoice()
}

// followBattery keeps in the view the battery as osixia-atoll-agent watches it,
// the keyboards that wait, the wait for a key of the administrator and the
// enrollment by a key, from its changes
// (ACTION_WATCH), not polled;
// the agent away, tried again after a pause, both kept as last said.
func (v *VaultAPI) followBattery(ctx context.Context) {
	client := &agentclient.Client{}
	var last *agentclient.BatteryGuard
	var lastOff int64
	var lastKeyboards []WaitingKeyboard
	var lastEnrollment *EnrollmentView
	var lastAdminKey string
	// fresh: the agent just reached, at the start or back: the start
	// screen tells it is there, for osixia-atoll-agent to wait again.
	fresh := true
	for ctx.Err() == nil {
		if err := client.Wait(ctx); err != nil {
			fresh = true
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}
		if fresh {
			fresh = false
			v.wakeActivity(true)
		}
		battery, off, keyboards := client.Battery(), client.StartOffAt(), waitingKeyboards(client.USBVM())
		enrollment := enrollmentView(client.Enrollment())
		adminKey := adminKeyWaits[client.AdminKeyWait()]
		if last != nil && *last == battery && lastOff == off && slices.Equal(lastKeyboards, keyboards) && sameEnrollment(lastEnrollment, enrollment) && lastAdminKey == adminKey {
			continue
		}
		last, lastOff, lastKeyboards, lastEnrollment, lastAdminKey = &battery, off, keyboards, enrollment, adminKey
		v.mu.Lock()
		v.view.Battery, v.view.StartOffAt, v.view.Keyboards, v.view.AdminKey = &battery, off, keyboards, adminKey
		// The enrollment, its response read from a key just plugged in;
		// once it ends or goes, the actions of the window start it again.
		if enrollment != nil && v.view.Mode == startEnroll {
			v.view.Enrollment = enrollment
		}
		view := v.view
		v.mu.Unlock()
		if v.emit != nil {
			v.emit(view)
		}
	}
}

func (v *VaultAPI) startRestore() {
	v.view.Mode, v.view.Moving, v.view.Error, v.view.Done, v.view.Total = vaultRestore, true, "", 0, 0
	v.busyChanged()
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	v.cancelImport = cancel
	v.view.CanCancelImport = true
	go func() {
		defer cancel()
		_, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RESTORE_PERSON_DATA})
		omitted := false
		if failure == "" {
			if err := restorePortableSpace(ctx, &omitted, func() error {
				v.mu.Lock()
				defer v.mu.Unlock()
				if err := ctx.Err(); err != nil {
					return err
				}
				v.cancelImport = nil
				v.view.CanCancelImport = false
				if v.emit != nil {
					v.emit(v.view)
				}
				return nil
			}); err != nil {
				failure = "Les données n’ont pas pu être reprises : " + err.Error()
			}
		}
		v.mu.Lock()
		v.view.Moving = false
		v.busyChanged()
		v.cancelImport = nil
		v.view.CanCancelImport = false
		if errors.Is(ctx.Err(), context.Canceled) {
			failure = "Reprise interrompue. Vos données sont conservées. Réessayez pour continuer."
		}
		if failure != "" {
			v.view.Error = failure
		} else {
			v.view.ImportPending = false
			if omitted {
				v.view.Mode = vaultImportNotice
			} else {
				v.opened()
			}
		}
		view := v.view
		v.mu.Unlock()
		if v.emit != nil {
			v.emit(view)
		}
	}()
}

func (v *VaultAPI) CancelRestore() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cancelImport != nil {
		v.cancelImport()
		v.cancelImport = nil
		v.view.CanCancelImport = false
		if v.emit != nil {
			v.emit(v.view)
		}
	}
}

// activityEvery is how often a key or a click is told to osixia-atoll-agent, at
// most, but during the last minute and when the start screen becomes busy
// or free: the wait is a quarter of a minute shorter at worst, against a
// call at each key.
const activityEvery = 30 * time.Second

// Activity is a key or a click on the start screen (ARCHITECTURE.md 6.0.1,
// « Écran laissé seul »): osixia-atoll-agent waits its time again; during the last
// minute, it cancels the turning off at once.
func (v *VaultAPI) Activity() {
	v.mu.Lock()
	warned := v.view.StartOffAt != 0
	v.mu.Unlock()
	v.wakeActivity(warned)
}

// busyChanged tells osixia-atoll-agent at once the start screen busy or free;
// with v.mu held.
func (v *VaultAPI) busyChanged() { v.wakeActivity(true) }

func (v *VaultAPI) wakeActivity(now bool) {
	if v.activity == nil {
		return
	}
	select {
	case v.activity <- now:
	default:
		// One waiting already: made at once if asked so.
		if now {
			select {
			case <-v.activity:
			default:
			}
			select {
			case v.activity <- true:
			default:
			}
		}
	}
}

// tellActivity passes the activity of the start screen to osixia-atoll-agent, with
// whether it is busy (restoring an import), at
// most every activityEvery but when asked at once.
func (v *VaultAPI) tellActivity(ctx context.Context) {
	var told time.Time
	for {
		var now bool
		select {
		case <-ctx.Done():
			return
		case now = <-v.activity:
		}
		if !now && time.Since(told) < activityEvery {
			continue
		}
		v.mu.Lock()
		busy := v.view.Moving
		v.mu.Unlock()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		if _, failure := agentCall(call, &agentv1.Request{Action: agentv1.Action_ACTION_START_ACTIVITY, StartBusy: busy}); failure == "" {
			told = time.Now()
		}
		cancel()
	}
}

// startScreensOf draws, at the start, the veils of the screens other than
// that of its window, with the windows of the screens of the interface
// (bar.Launcher), told by a server of its own on the socket of the bars:
// only that the start shows, and where. Nothing of the person, whose space
// is not open; their clicks lead nowhere. The screens are read once: one
// plugged in meanwhile has its veil once the interface starts (limit,
// ARCHITECTURE.md 10.7). The server serves, with one screen too, the
// power key that labwc tells (osixia-atoll-ui --power-key).
type startScreensOf struct{ rc, socket string }

// start draws them until ctx ends; the returned function ends them and
// waits for their processes. It gives the screen of the window of the start
// and the places of the screens, for their lights. power is told the power
// key; it must not block.
func (s startScreensOf) start(ctx context.Context, contrast bool, power func()) (func(), string, map[string]bar.Place) {
	if s.rc == "" || s.socket == "" || !labwc.Running() {
		return func() {}, "", nil
	}
	ctx, cancel := context.WithCancel(ctx)
	server := &bar.Server{Path: s.socket, OnOpen: startTarget(power)}
	served := make(chan struct{})
	go func() {
		defer close(served)
		if err := server.Run(ctx); err != nil {
			log.Printf("start: windows of the screens: %v", err)
		}
	}()
	screens, err := bar.Screens(display.KeptPrimary())
	if err != nil || len(screens) < 2 {
		return func() {
			cancel()
			<-served
		}, "", nil
	}
	primary := screens[0].Name
	for _, sc := range screens {
		if sc.Primary {
			primary = sc.Name
		}
	}
	places := bar.Places(screens)
	server.Publish(bar.State{Start: true, OsixiaAtoll: primary, HighContrast: contrast, Shown: map[string]bar.Environment{}, Places: places})
	launcher := &bar.Launcher{RC: s.rc, Socket: s.socket, Grouped: true}
	if err := launcher.Start(ctx, screens, bar.Layout{}); err != nil {
		log.Printf("start: windows of the screens: %v", err)
	}
	return func() {
		cancel()
		launcher.Wait()
		<-served
	}, primary, places
}

// startTarget is what the start does of a request on the socket of its
// bars: the power key tells power, without waiting; the clicks of the
// veils lead nowhere.
func startTarget(power func()) func(target, output, source string) {
	return func(target, _, _ string) {
		if target == "power" && power != nil {
			go power()
		}
	}
}
