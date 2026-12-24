package display

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/strictjson"
	"io"
	"io/fs"
	"log"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osixia/atoll/ui/internal/kernelevent"
	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/oscommand"
	"github.com/osixia/atoll/ui/internal/personal"
)

// labwcScreens drives the screens of the target compositor through the
// wlroots output management protocol, with wlr-randr. A kept layout is
// saved for its set of screens; kanshi applies it again when these screens
// are plugged, and at the start of the session. swayidle turns the screens
// off after the chosen delay, through wlopm. Both run as children of the
// interface. Their files live next to the labwc configuration.
type labwcScreens struct {
	state  string // the saved layouts and delay
	kanshi string // the kanshi configuration written from them

	mu       sync.Mutex
	ctx      context.Context
	children map[string]context.CancelFunc
	choices  map[string]scaleChoice

	// memo is the copy of state in memory once read or written, which the
	// reading of each refresh serves; version counts its changes, which
	// file writes through the door on the space of the person, after them
	// while the computer is locked. With memoMu, never held by a write.
	memoMu  sync.Mutex
	memo    *saved
	version uint64
	file    *personal.Kept

	// lock is the inactivity that locks the computer, under mu (setLock);
	// idleSince when the inactivity seen by the swayidle of now began, zero
	// while in use or not known yet.
	lock      idleLock
	idleSince time.Time

	// builtins are the built-in screens last read, under mu: those a closed
	// lid covers. power runs wlopm, one at a time, under powerMu.
	builtins []string
	powerMu  sync.Mutex
	power    func(ctx context.Context, args ...string)
	// child stands for the children in the tests, which start none.
	child func(name string, args []string)
}

// idleLock is how long without a key nor a click before the computer
// locks, 0 for not at all, and whether it stays awake (ARCHITECTURE.md
// 11.1.3, « Inactivité »); event takes the lines of swayidle: dim, undim,
// lock. lidClosed keeps the built-in screen off, whatever turns the others
// on.
type idleLock struct {
	minutes   int
	awake     bool
	lidClosed bool
	event     func(string)
}

// dimBefore is how long before the lock the screens darken; idleSeen how
// long without a key nor a click before swayidle says the inactivity
// began, for a delay that shortens (setLock).
const (
	dimBefore = 30
	idleSeen  = 60
)

const (
	wlrRandr = "/usr/bin/wlr-randr"
	kanshi   = "/usr/bin/kanshi"
	swayidle = "/usr/bin/swayidle"
	wlsunset = "/usr/bin/wlsunset"
	wlopm    = "/usr/bin/wlopm"
)

func labwcRunning() bool { return labwc.Running() }

func newLabwc(rc string) *labwcScreens {
	dir := filepath.Dir(rc)
	l := &labwcScreens{state: displaysPath(), kanshi: filepath.Join(dir, "kanshi"), children: map[string]context.CancelFunc{}, choices: map[string]scaleChoice{}}
	s := l.load()
	for key, choice := range s.ScaleChoices {
		l.choices[key] = choice
	}
	return l
}

var (
	errRandr             = errors.New("Les écrans ne répondent pas pour le moment. Réessayez dans un instant.")
	errLayoutUnavailable = errors.New("Cette disposition des écrans n’est pas disponible.")
	errReconnectDisplay  = errors.New("L’affichage ne répond pas aux changements. Débranchez puis rebranchez le câble de l’écran externe, puis réessayez.")
	errRetryDisplay      = errors.New("L’affichage n’a pas pu être modifié. Réessayez dans un instant.")
)

// The scales offered under labwc, which accepts any.
var labwcScales = []float64{1, 1.25, 1.5, 1.75, 2}

type randrOutput struct {
	Name    string `json:"name"`
	Make    string `json:"make"`
	Model   string `json:"model"`
	Serial  string `json:"serial"`
	Enabled bool   `json:"enabled"`
	Modes   []struct {
		Width   int     `json:"width"`
		Height  int     `json:"height"`
		Refresh float64 `json:"refresh"`
		Current bool    `json:"current"`
	} `json:"modes"`
	Position     struct{ X, Y int }          `json:"position"`
	Transform    string                      `json:"transform"`
	Scale        float64                     `json:"scale"`
	PhysicalSize struct{ Width, Height int } `json:"physical_size"`
}

var labwcTransforms = map[string]int{"normal": 0, "90": 90, "180": 180, "270": 270}

// connector is the form of the names the kernel gives the screens, the only
// ones given to wlopm.
var connector = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}$`)

// Builtin tells whether the screen on this connector is that of the computer,
// under its lid when it has one.
func Builtin(name string) bool { return builtin(name) }

func builtin(name string) bool {
	for _, prefix := range []string{"eDP", "LVDS", "DSI"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (l *labwcScreens) read() ([]Output, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := oscommand.Run(ctx, wlrRandr, "--json")
	if err != nil {
		return nil, errRandr
	}
	return l.parseOutputs([]byte(out))
}

func (l *labwcScreens) parseOutputs(data []byte) ([]Output, error) {
	var list []randrOutput
	if json.Unmarshal(data, &list) != nil || len(list) > 32 {
		return nil, errRandr
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var outputs []Output
	l.builtins = nil
	for _, r := range list {
		if builtin(r.Name) && connector.MatchString(r.Name) {
			l.builtins = append(l.builtins, r.Name)
		}
		o := Output{Name: r.Name, Builtin: builtin(r.Name), Enabled: r.Enabled, X: r.Position.X, Y: r.Position.Y,
			Rotation: labwcTransforms[r.Transform], Scales: labwcScales, Modes: []Mode{}, widthMM: r.PhysicalSize.Width, heightMM: r.PhysicalSize.Height,
			compositor: r.Scale}
		o.Label = strings.TrimSpace(r.Make + " " + r.Model)
		if o.Builtin {
			o.Label = "Écran intégré"
		} else if o.Label == "" {
			o.Label = r.Name
		}
		if r.Make != "" && r.Model != "" && r.Serial != "" {
			o.identity = strings.ReplaceAll(r.Make+" "+r.Model+" "+r.Serial, `"`, "")
		}
		for _, m := range r.Modes {
			mode := Mode{Width: m.Width, Height: m.Height, Refresh: m.Refresh}
			o.Modes = append(o.Modes, mode)
			if m.Current {
				o.Mode = mode
			}
		}
		o.AutoScale = true
		if choice, ok := l.choices[criteria(o)]; ok {
			o.AutoScale, o.scaleTarget = choice.Automatic, choice.Scale
		}
		o.RecommendedScale = automaticScale(o)
		// The size of the screen is the choice of the person, or the
		// automatic one; the compositor stays at 1. A size an earlier
		// version gave the compositor, without choice saved since, is kept
		// as the choice (syncScales sets the compositor back to 1).
		o.Scale = o.scaleTarget
		if o.AutoScale {
			o.Scale = o.RecommendedScale
		} else if o.Scale <= 0 && slices.ContainsFunc(o.Scales, func(sc float64) bool { return math.Abs(sc-r.Scale) < 0.001 }) {
			o.Scale = r.Scale
		}
		if o.Scale <= 0 {
			o.Scale = 1
		}
		outputs = append(outputs, o)
	}
	return outputs, nil
}

func transform(rotation int) string {
	if rotation == 0 {
		return "normal"
	}
	return strconv.Itoa(rotation)
}

// modeString names a mode for wlr-randr. The screens of a nested or headless
// compositor have a custom mode without refresh rate, which wlr-randr refuses
// as 0 Hz: their mode goes without one.
func modeString(m Mode) string {
	if m.Refresh <= 0 {
		return fmt.Sprintf("%dx%d", m.Width, m.Height)
	}
	return fmt.Sprintf("%dx%d@%.3fHz", m.Width, m.Height, m.Refresh)
}

// apply sets every screen in one wlr-randr call, so that the compositor
// receives the whole layout at once.
func layoutArguments(outputs []Output) []string {
	// The leftmost screen on at 0,0 for the compositor (fromOrigin).
	origin := -1
	for i, o := range outputs {
		if o.Enabled && (origin < 0 || o.X < outputs[origin].X || o.X == outputs[origin].X && o.Y < outputs[origin].Y) {
			origin = i
		}
	}
	dx, dy := 0, 0
	if origin >= 0 {
		dx, dy = outputs[origin].X, outputs[origin].Y
	}
	var args []string
	for _, o := range outputs {
		o.X, o.Y = o.X-dx, o.Y-dy
		args = append(args, "--output", o.Name)
		if !o.Enabled {
			args = append(args, "--off")
			continue
		}
		args = append(args, "--on")
		// A screen that lists no mode turns on in its own.
		if o.Mode.Width > 0 {
			args = append(args, "--mode", modeString(o.Mode))
		}
		// The compositor stays at scale 1: the size is the interface's.
		args = append(args, "--pos", fmt.Sprintf("%d,%d", o.X, o.Y),
			"--transform", transform(o.Rotation), "--scale", "1")
	}
	return args
}

func (l *labwcScreens) test(ctx context.Context, outputs []Output) error {
	if _, err := oscommand.Run(ctx, wlrRandr, append([]string{"--dryrun"}, layoutArguments(outputs)...)...); err != nil {
		return errLayoutUnavailable
	}
	return nil
}

func (l *labwcScreens) apply(outputs []Output) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if _, err := oscommand.Run(ctx, wlrRandr, layoutArguments(outputs)...); err != nil {
		return layoutApplyFailure(ctx, outputs, l.test)
	}
	// A layout applied turns every screen of it on.
	l.shutLid()
	l.mu.Lock()
	if l.choices == nil {
		l.choices = map[string]scaleChoice{}
	}
	for _, o := range outputs {
		l.choices[criteria(o)] = choiceFor(o)
	}
	l.mu.Unlock()
	return nil
}

// A compositor can accept the layout's test and still fail to commit it.
// Classify that failure without retrying a physical change or resetting a
// dock. The one read-only test shares the original command's time budget.
func layoutApplyFailure(ctx context.Context, outputs []Output, test func(context.Context, []Output) error) error {
	if ctx.Err() != nil || test(ctx, outputs) != nil {
		return errLayoutUnavailable
	}
	if slices.ContainsFunc(outputs, func(o Output) bool { return !o.Builtin }) {
		return errReconnectDisplay
	}
	return errRetryDisplay
}

func (l *labwcScreens) logical() bool { return false }

// saved is what the interface keeps under labwc.
type saved struct {
	// ScreenOff is nil until the user chooses a delay.
	ScreenOff *int `json:"screenOff,omitempty"`
	// NightLight is nil until the user changes it.
	NightLight *NightLight `json:"nightLight,omitempty"`
	// Profiles are the kept layouts, by set of screens.
	Profiles     map[string][]savedOutput `json:"profiles,omitempty"`
	ScaleChoices map[string]scaleChoice   `json:"scaleChoices,omitempty"`
	// Primary is the key of the screen the person chose as the primary one
	// (Output.Key), kept with the copy at the computer for the start window.
	Primary string `json:"primary,omitempty"`
}

type scaleChoice struct {
	Automatic bool    `json:"automatic"`
	Scale     float64 `json:"scale"`
}

func choiceFor(o Output) scaleChoice {
	scale := o.Scale
	if scale <= 0 {
		scale = o.scaleTarget
	}
	return scaleChoice{Automatic: o.AutoScale, Scale: scale}
}

// savedOutput is a screen of a kept layout. Criteria is what kanshi matches:
// the screen's make, model and serial, or its connector when it tells none.
type savedOutput struct {
	Criteria string  `json:"criteria"`
	Enabled  bool    `json:"enabled"`
	Mode     Mode    `json:"mode"`
	Scale    float64 `json:"scale"`
	Rotation int     `json:"rotation"`
	X        int     `json:"x"`
	Y        int     `json:"y"`
}

// defaultScreenOff applies until the user chooses: GNOME's default.
const defaultScreenOff = 5

// load reads the choices of the screens, from memory once read; a person
// who has none yet starts from the copy at the computer. The space of the
// person set aside while the computer is locked, and nothing read before,
// the copy at the computer alone.
func (l *labwcScreens) load() saved {
	l.memoMu.Lock()
	if l.memo != nil {
		s := l.memo.clone()
		l.memoMu.Unlock()
		return s
	}
	l.memoMu.Unlock()
	var s saved
	var data []byte
	err := fs.ErrNotExist
	computer := false
	leave, closed := personal.Use()
	if closed == nil {
		if l.state == computerDisplaysPath() {
			data, err = readComputerDisplays()
			computer = true
		} else {
			data, err = os.ReadFile(l.state)
		}
		leave()
	}
	if errors.Is(err, fs.ErrNotExist) && l.state != computerDisplaysPath() {
		data, err = readComputerDisplays()
		computer = true
	}
	if err == nil {
		// The copy at the computer, which another person may have written,
		// is read strictly: anything unknown, and nothing of it is taken.
		if computer {
			if strictjson.Unmarshal(data, &s) != nil {
				s = saved{}
			}
		} else {
			_ = json.Unmarshal(data, &s)
		}
	}
	if closed == nil {
		l.memoMu.Lock()
		if l.memo == nil {
			kept := s.clone()
			l.memo = &kept
		}
		l.memoMu.Unlock()
	}
	return s
}

// clone copies s, its maps and lists apart.
func (s saved) clone() saved {
	c := s
	if s.ScreenOff != nil {
		v := *s.ScreenOff
		c.ScreenOff = &v
	}
	if s.NightLight != nil {
		v := *s.NightLight
		c.NightLight = &v
	}
	if s.Profiles != nil {
		c.Profiles = make(map[string][]savedOutput, len(s.Profiles))
		for k, v := range s.Profiles {
			c.Profiles[k] = slices.Clone(v)
		}
	}
	c.ScaleChoices = maps.Clone(s.ScaleChoices)
	return c
}

// save keeps the choices of the screens in memory, then in the space of the
// person with their copy at the computer for the next start window; the
// space set aside, both written at the unlock, the last choices winning.
func (l *labwcScreens) save(s saved) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	l.memoMu.Lock()
	kept := s.clone()
	l.memo = &kept
	l.version++
	version := l.version
	if l.file == nil {
		state := l.state
		l.file = &personal.Kept{Name: "display", Write: func(data []byte) error { return writeDisplays(state, data) }}
	}
	file := l.file
	l.memoMu.Unlock()
	return file.Save(version, data)
}

// writeDisplays writes the choices of the screens at state, and their copy
// at the computer.
func writeDisplays(state string, data []byte) error {
	if state == computerDisplaysPath() {
		return saveComputerDisplays(data)
	}
	if err := keepFile(state, data); err != nil {
		return err
	}
	if err := saveComputerDisplays(data); err != nil {
		log.Printf("display: copy at the computer: %v", err)
	}
	return nil
}

// ComputerCopy keeps the copy of the screens at the computer: on our ISO,
// osixia-atoll-agent, outside the vaults and the accounts (ARCHITECTURE.md
// 2.1), once Kept says so; otherwise a file of the account
// (computerDisplaysPath).
type ComputerCopy interface {
	Kept() bool
	ReadDisplays() ([]byte, error)
	SaveDisplays([]byte) error
}

var computerCopy atomic.Pointer[ComputerCopy]

// SetComputerCopy gives the keeper of the copy at the computer.
func SetComputerCopy(c ComputerCopy) { computerCopy.Store(&c) }

func keeper() ComputerCopy {
	if c := computerCopy.Load(); c != nil && *c != nil && (*c).Kept() {
		return *c
	}
	return nil
}

// readComputerDisplays reads the copy at the computer; none, fs.ErrNotExist.
func readComputerDisplays() ([]byte, error) {
	if c := keeper(); c != nil {
		data, err := c.ReadDisplays()
		if err == nil && len(data) == 0 {
			err = fs.ErrNotExist
		}
		return data, err
	}
	return os.ReadFile(computerDisplaysPath())
}

func saveComputerDisplays(data []byte) error {
	if c := keeper(); c != nil {
		return c.SaveDisplays(data)
	}
	return keepFile(computerDisplaysPath(), data)
}

func keepFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return labwc.Replace(path, data)
}

// Key names the screen itself, whatever its connector, when it tells its
// make, model and serial number; else its connector.
func (o Output) Key() string { return criteria(o) }

func criteria(o Output) string {
	if o.identity != "" {
		return o.identity
	}
	return o.Name
}

// profileKey names a set of screens, whatever their order.
func profileKey(outputs []savedOutput) string {
	var keys []string
	for _, o := range outputs {
		keys = append(keys, o.Criteria)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// keep saves the layout for its set of screens and restarts kanshi with it.
func (l *labwcScreens) keep(outputs []Output) error {
	s := l.load()
	var profile []savedOutput
	for _, o := range outputs {
		profile = append(profile, savedOutput{Criteria: criteria(o), Enabled: o.Enabled, Mode: o.Mode, Scale: o.Scale, Rotation: o.Rotation, X: o.X, Y: o.Y})
	}
	if s.Profiles == nil {
		s.Profiles = map[string][]savedOutput{}
	}
	s.Profiles[profileKey(profile)] = fromOrigin(profile)
	if s.ScaleChoices == nil {
		s.ScaleChoices = map[string]scaleChoice{}
	}
	for _, o := range outputs {
		s.ScaleChoices[criteria(o)] = choiceFor(o)
	}
	if l.save(s) != nil || labwc.Replace(l.kanshi, []byte(renderKanshi(s.Profiles))) != nil {
		return errors.New("Disposition appliquée, mais elle n’a pas pu être enregistrée.")
	}
	l.mu.Lock()
	for _, o := range outputs {
		l.choices[criteria(o)] = choiceFor(o)
	}
	l.mu.Unlock()
	l.restartKanshi()
	return nil
}

// fromOrigin moves a layout so that its leftmost screen on starts at 0,0,
// the others beside it, above it when higher. The compositor can leave a
// screen where another was, and keep reads the screens back as they are.
// With no screen at 0,0, labwc placed the windows of the interface but
// they never drew, the bars, the backdrops, the full and compact views
// (17 novembre 2026: a layout from x=1920, then a built-in screen at 0,3);
// with one, all came back. The layouts kept before are moved too as
// kanshi gets them.
func fromOrigin(profile []savedOutput) []savedOutput {
	origin := -1
	for i, o := range profile {
		if o.Enabled && (origin < 0 || o.X < profile[origin].X || o.X == profile[origin].X && o.Y < profile[origin].Y) {
			origin = i
		}
	}
	moved := slices.Clone(profile)
	if origin < 0 {
		return moved
	}
	x, y := profile[origin].X, profile[origin].Y
	for i := range moved {
		moved[i].X -= x
		moved[i].Y -= y
	}
	return moved
}

// renderKanshi writes one kanshi profile per kept layout.
func renderKanshi(profiles map[string][]savedOutput) string {
	keys := make([]string, 0, len(profiles))
	for k := range profiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Written by the Osixia Atoll interface: the layouts kept for each set of screens.\n")
	for i, k := range keys {
		fmt.Fprintf(&b, "\nprofile osixia-atoll-%d {\n", i+1)
		for _, o := range fromOrigin(profiles[k]) {
			if !o.Enabled {
				fmt.Fprintf(&b, "\toutput %q disable\n", o.Criteria)
				continue
			}
			// Scale 1, as every layout applied: the size is the interface's.
			fmt.Fprintf(&b, "\toutput %q enable mode %s position %d,%d scale 1 transform %s\n",
				o.Criteria, modeString(o.Mode), o.X, o.Y, transform(o.Rotation))
		}
		b.WriteString("}\n")
	}
	return b.String()
}

// run starts kanshi and swayidle for the session, and stops them with it.
func (l *labwcScreens) run(ctx context.Context) {
	l.mu.Lock()
	l.ctx = ctx
	l.mu.Unlock()
	l.restartKanshi()
	l.restartIdle()
	l.restartNight()
	<-ctx.Done()
}

// ApplyKept lays the screens out as the copy at the computer keeps them
// (SetComputerCopy), by kanshi until ctx ends: the start window of our ISO,
// before any person, under its own account (ARCHITECTURE.md 2.1). Nothing
// without labwc or without a layout kept.
func ApplyKept(ctx context.Context, labwcConfig string) {
	if labwcConfig == "" || !labwcRunning() {
		return
	}
	l := newLabwc(labwcConfig)
	l.mu.Lock()
	l.ctx = ctx
	l.mu.Unlock()
	l.restartKanshi()
}

// start runs a child under name, replacing the previous one. It does
// nothing before run, or for an empty command.
func (l *labwcScreens) start(name string, args []string) { l.startWith(name, args, nil) }

// startWith is start, with lines taking what the child writes, line by
// line, while it is the one of name.
func (l *labwcScreens) startWith(name string, args []string, lines func(string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if stop := l.children[name]; stop != nil {
		stop()
		delete(l.children, name)
	}
	if l.ctx == nil || len(args) == 0 {
		return
	}
	if l.child != nil {
		l.child(name, args)
		return
	}
	ctx, stop := context.WithCancel(l.ctx)
	cmd := oscommand.Command(ctx, args[0], args[1:]...)
	// The child ends with the interface, even when the interface dies.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	// The lines it writes, one word each, go to lines: no shell of ours,
	// only the echo of swayidle's commands.
	var out io.ReadCloser
	if lines != nil {
		var err error
		if out, err = cmd.StdoutPipe(); err != nil {
			stop()
			return
		}
	}
	if err := cmd.Start(); err != nil {
		stop()
		return
	}
	l.children[name] = stop
	if out != nil {
		go func() {
			scan := bufio.NewScanner(io.LimitReader(out, 1<<20))
			scan.Buffer(make([]byte, 64), 64)
			for scan.Scan() {
				if ctx.Err() == nil {
					lines(scan.Text())
				}
			}
		}()
	}
	go func(cmd *exec.Cmd) { _ = cmd.Wait() }(cmd)
}

// restartKanshi starts kanshi once a layout is kept.
func (l *labwcScreens) restartKanshi() {
	var args []string
	profiles := l.load().Profiles
	if len(profiles) > 0 && labwc.Replace(l.kanshi, []byte(renderKanshi(profiles))) == nil {
		args = []string{kanshi, "-c", l.kanshi}
	}
	l.start("kanshi", args)
}

func (l *labwcScreens) screenOff() int {
	if m := l.load().ScreenOff; m != nil {
		return *m
	}
	return defaultScreenOff
}

// restartIdle runs swayidle with the delay; none keeps the screens on.
func (l *labwcScreens) restartIdle() {
	// A swayidle stopped while the screens are off, by a restart of the
	// interface or a new delay, never runs its resume, and the next one,
	// not idle, has nothing to resume: the screens would stay off for
	// good. Turn them on before it starts.
	l.mu.Lock()
	session := l.ctx
	l.mu.Unlock()
	if session != nil {
		l.setPower(true)
	}
	l.mu.Lock()
	lock := l.lock
	// The new swayidle counts the inactivity afresh.
	l.idleSince = time.Time{}
	l.mu.Unlock()
	// Dimmed when it stopped, swayidle never says undim.
	if lock.event != nil {
		lock.event("undim")
	}
	var lines func(string)
	if lock.event != nil {
		lines = func(line string) { l.idleLine(line, lock.event) }
	}
	l.startWith("swayidle", idleArgs(l.screenOff(), lock), lines)
}

// setPower turns every screen on, but the built-in one under a closed lid;
// others false, it only turns that one off. The lid is read once the wlopm
// before has ended: the last state wins, however fast it moves.
func (l *labwcScreens) setPower(others bool) {
	l.powerMu.Lock()
	defer l.powerMu.Unlock()
	l.mu.Lock()
	session := l.ctx
	args := powerArgs(l.lock.lidClosed, others, l.builtins)
	power := l.power
	l.mu.Unlock()
	if session == nil || len(args) == 0 {
		return
	}
	if power == nil {
		power = func(ctx context.Context, args ...string) { _, _ = oscommand.Run(ctx, wlopm, args...) }
	}
	ctx, cancel := context.WithTimeout(session, 5*time.Second)
	defer cancel()
	power(ctx, args...)
}

// shutLid turns the built-in screen off again when the lid is closed, after
// what turned it on.
func (l *labwcScreens) shutLid() { l.setPower(false) }

// powerArgs is the command of wlopm for setPower. wlopm keeps the first
// order that names a screen: those under the lid come before « * », and
// never light in between.
func powerArgs(lidClosed, others bool, builtins []string) []string {
	var args []string
	if lidClosed {
		for _, name := range builtins {
			args = append(args, "--off", name)
		}
	}
	if others {
		args = append(args, "--on", "*")
	}
	return args
}

// settled follows the screens laid out again, by kanshi after a plug, which
// turns them all on.
func (l *labwcScreens) settled() { l.shutLid() }

// idleLine takes a line of swayidle: when the inactivity began, kept here;
// the screens on again; the others for event.
func (l *labwcScreens) idleLine(line string, event func(string)) {
	switch line {
	case "idle":
		l.mu.Lock()
		if l.idleSince.IsZero() {
			l.idleSince = time.Now().Add(-idleSeen * time.Second)
		}
		l.mu.Unlock()
	case "active":
		l.mu.Lock()
		l.idleSince = time.Time{}
		l.mu.Unlock()
	case "on":
		l.shutLid()
	default:
		event(line)
	}
}

// idleArgs is the command of swayidle: the screens off after screenOff
// minutes, 0 never; and lock.minutes without a key nor a click, the screens
// darkened dimBefore seconds before, then the lock, both said on its
// output; staying awake, neither.
func idleArgs(screenOff int, lock idleLock) []string {
	if lock.awake {
		return nil
	}
	args := []string{swayidle, "-w"}
	if screenOff > 0 {
		on := wlopm + " --on '*'"
		if lock.event != nil {
			// Not dependent on the interface, which only turns the screen
			// under a closed lid off again (shutLid).
			on += "; echo on"
		}
		args = append(args, "timeout", strconv.Itoa(screenOff*60), wlopm+" --off '*'", "resume", on)
	}
	if lock.minutes > 0 && lock.event != nil {
		args = append(args, "timeout", strconv.Itoa(idleSeen), "echo idle", "resume", "echo active",
			"timeout", strconv.Itoa(lock.minutes*60-dimBefore), "echo dim", "resume", "echo undim",
			"timeout", strconv.Itoa(lock.minutes*60), "echo lock")
	}
	if len(args) == 2 {
		return nil
	}
	return args
}

// setLock changes the inactivity that locks; swayidle starts again only
// when it changes. A lid that opens or closes alone starts it again too,
// for the screens to turn off later, but never while it counts the
// inactivity before the lock, which goes on.
//
// A delay that shortens, in a public place, applies at once
// (ARCHITECTURE.md 11.1.3, « Lieu public »): inactive for longer already,
// the computer locks now; otherwise the new swayidle counts afresh.
func (l *labwcScreens) setLock(lock idleLock) {
	l.mu.Lock()
	same := l.lock.minutes == lock.minutes && l.lock.awake == lock.awake && (l.lock.event == nil) == (lock.event == nil)
	shorter := lock.minutes > 0 && lock.minutes < l.lock.minutes && !lock.awake && lock.event != nil
	lidMoved := l.lock.lidClosed != lock.lidClosed
	counting := lock.minutes > 0 && !lock.awake
	idle := l.idleSince
	l.lock = lock
	l.mu.Unlock()
	switch {
	case same && !lidMoved:
		return
	case same && counting:
		l.setPower(!lock.lidClosed)
		return
	}
	l.restartIdle()
	if shorter && !idle.IsZero() && time.Since(idle) >= time.Duration(lock.minutes)*time.Minute {
		go lock.event("lock")
	}
}

// labwcIdle is the delay before the screens turn off under labwc.
type labwcIdle struct{ *labwcScreens }

func (l labwcIdle) read() (int, error) { return l.screenOff(), nil }

func (l labwcIdle) write(minutes int) error {
	s := l.load()
	s.ScreenOff = &minutes
	if l.save(s) != nil {
		return errors.New("Le délai d’extinction n’a pas pu être enregistré.")
	}
	l.restartIdle()
	return nil
}

func (l *labwcScreens) nightLight() NightLight {
	if n := l.load().NightLight; n != nil {
		return *n
	}
	return DefaultNightLight
}

func clock(minutes int) string { return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60) }

// restartNight runs wlsunset, which tints the screens through the wlroots
// gamma control protocol: warm from the start of the schedule to its end,
// the day colour otherwise; not at all when the night light leaves the
// colours. Always on, both colours are the night one, but
// for the one kelvin wlsunset needs between them.
func (l *labwcScreens) restartNight() {
	n := l.nightLight()
	var args []string
	switch {
	case !n.Colors:
	case n.Mode == NightSchedule:
		args = []string{wlsunset, "-t", strconv.Itoa(n.Temperature), "-T", strconv.Itoa(dayTemperature), "-s", clock(n.From), "-S", clock(n.To)}
	case n.Mode == NightAlways:
		args = []string{wlsunset, "-t", strconv.Itoa(n.Temperature), "-T", strconv.Itoa(n.Temperature + 1), "-s", "00:00", "-S", "12:00"}
	}
	l.start("wlsunset", args)
}

// labwcNight is the night light under labwc.
type labwcNight struct{ *labwcScreens }

func (l labwcNight) read() (NightLight, error) { return l.nightLight(), nil }

func (l labwcNight) write(n NightLight) error {
	s := l.load()
	s.NightLight = &n
	if l.save(s) != nil {
		return errors.New("Le mode nuit n’a pas pu être enregistré.")
	}
	l.restartNight()
	return nil
}

// LabwcOutputs lists the screens of the labwc compositor the interface runs
// in, where the Osixia Atoll bars are drawn.
func LabwcOutputs() ([]Output, error) { return (&labwcScreens{}).read() }

// Uncovered leaves the built-in screen, under a closed lid, out of the
// screens on, unless it is the only one: nothing shows there, as on a screen
// off.
func Uncovered(on []Output) []Output {
	if !slices.ContainsFunc(on, func(o Output) bool { return !o.Builtin }) {
		return on
	}
	return slices.DeleteFunc(slices.Clone(on), func(o Output) bool { return o.Builtin })
}

// PrimarySize gives the size of the display chosen for the primary screen
// of labwc, the one kept (KeptPrimary), else the built-in one or else the
// leftmost, saved choice included: a
// window of another program of the interface takes it (internal/zoom). 1
// when unknown.
//
// lidClosed leaves the built-in screen out when another is on.
func PrimarySize(lidClosed bool) float64 {
	l := &labwcScreens{state: displaysPath(), choices: map[string]scaleChoice{}}
	s := l.load()
	maps.Copy(l.choices, s.ScaleChoices)
	kept := s.Primary
	outputs, err := l.read()
	if err != nil {
		return 1
	}
	outputs = slices.DeleteFunc(sorted(sized(outputs)), func(o Output) bool { return !o.Enabled })
	if lidClosed {
		outputs = Uncovered(outputs)
	}
	if len(outputs) == 0 {
		return 1
	}
	primary := slices.IndexFunc(outputs, func(o Output) bool { return kept != "" && o.Key() == kept })
	if primary < 0 {
		primary = max(slices.IndexFunc(outputs, func(o Output) bool { return o.Builtin }), 0)
	}
	return outputs[primary].Scale
}

// KeptPrimary is the key of the screen chosen as the primary one, as the
// choices of the screens keep it: before the space of the person opens, in
// the copy at the computer, as the last person left it; empty when none.
func KeptPrimary() string {
	return (&labwcScreens{state: displaysPath()}).load().Primary
}

// setPrimary keeps the key of the primary screen with the choices of the
// screens, and so in their copy at the computer.
func (l *labwcScreens) setPrimary(key string) error {
	s := l.load()
	if s.Primary == key {
		return nil
	}
	s.Primary = key
	return l.save(s)
}

// SavedNightLight is the night mode saved for the session, for a window
// that starts before the display service: its hours give the automatic
// theme.
func SavedNightLight() NightLight {
	l := &labwcScreens{state: displaysPath()}
	return l.nightLight()
}

// displaysPath is where the choices of the screens are kept (layouts, size
// of each screen, night mode, screen off): in the space of the person once it
// is open, theirs alone (ARCHITECTURE.md 2.1); before, the copy at the
// computer (computerDisplaysPath), for the start window.
func displaysPath() string {
	if personal.Settled() {
		return filepath.Join(personal.Space(), "displays.json")
	}
	return computerDisplaysPath()
}

// computerDisplaysPath keeps the screens as the person left them last, in
// the directory of their account, outside their space: the start window
// shows them so before it opens, and their space without choices of its own
// starts from them.
func computerDisplaysPath() string { return filepath.Join(personal.Dir(), "displays.json") }

// watch reports the screens plugged in or unplugged, as the kernel
// announces them (kernelevent.Watch). Under a nested labwc, as in development,
// its screens are windows the kernel does not see: the slow reading of Run
// follows them.
func (l *labwcScreens) watch(ctx context.Context, changed func()) {
	kernelevent.Watch(ctx, isScreen, changed)
}

// isScreen tells whether a uevent concerns the screens: a screen plugged in
// or unplugged changes its graphics card.
func isScreen(event []byte) bool { return kernelevent.Has(event, "SUBSYSTEM=drm") }
