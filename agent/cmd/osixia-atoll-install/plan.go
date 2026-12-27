package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/input"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
)

// The plan of the organization file (ARCHITECTURE.md 6.0, « Plan
// d’installation »): what it asks is met, or the installation stops before
// writing anything, with no way past it. It says nothing of the disks.

// What the checks read, moved by the tests.
var (
	dmiDir   = enrollment.DMIDir
	xkbRules = "/usr/share/X11/xkb/rules/evdev.lst"
)

// checkPlan checks this computer and this system against the plan, nil
// asking nothing: the computer first, since another one is not to be set
// up; strong and weaker are those of chainPaths.strong.
func checkPlan(p *enrollmentv1.InstallationPlan, strong bool, weaker string) error {
	if p == nil {
		return nil
	}
	if err := checkExpected(p.Hardware); err != nil {
		return err
	}
	if c := planRegional(p); c != nil {
		if err := checkRegional(c); err != nil {
			return stopped(installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Ce fichier d’organisation ne convient pas",
				"Il demande une langue, une heure ou un clavier que cette clé d’installation ne connaît pas. Contactez votre organisation.", err)
		}
	}
	if p.StrengthenedChain && !strong {
		return chainStop(weaker)
	}
	return nil
}

// checkExpected compares the computer with the one expected, by the texts
// of its firmware: they avoid a mistake, and prove nothing.
func checkExpected(want *enrollmentv1.ExpectedHardware) error {
	if want == nil {
		return nil
	}
	manufacturer, model, serial := enrollment.DMI(dmiDir)
	sameModel := manufacturer == want.Manufacturer && model == want.Model
	if sameModel && (want.SerialNumber == "" || serial == want.SerialNumber) {
		return nil
	}
	expected := want.Manufacturer + " " + want.Model
	if want.SerialNumber != "" {
		expected += ", numéro de série " + want.SerialNumber
	}
	return stopped(installv1.StopKind_STOP_KIND_HARDWARE, "Ce n’est pas l’ordinateur prévu",
		"Votre organisation a préparé cette installation pour un autre ordinateur : "+expected+". Utilisez celui-là, ou contactez votre organisation.",
		fmt.Errorf("expected %q %q %q, this computer says %q %q %q",
			want.Manufacturer, want.Model, want.SerialNumber, manufacturer, model, serial))
}

// chainStop says what the computer lacks for the strengthened chain, which
// the organization requires.
func chainStop(weaker string) error {
	const asked = "Votre organisation demande la protection la plus forte. "
	text := asked + "La puce de sécurité, souvent appelée TPM 2.0, manque ou est coupée. Activez-la dans les réglages de démarrage de l’ordinateur, puis recommencez l’installation. S’il n’en a pas, utilisez un autre ordinateur."
	switch weaker {
	case weakerSetup:
		text = asked + "Dans les réglages de démarrage de l’ordinateur, à la page « Secure Boot », effacez les clés ou choisissez « Setup Mode », puis recommencez l’installation. Si ce réglage n’existe pas, utilisez un autre ordinateur."
	case weakerKeys:
		text = asked + "Cette clé d’installation ne permet pas de la mettre en place. Demandez-en une autre à votre organisation."
	}
	return stopped(installv1.StopKind_STOP_KIND_PROTECTION, "Cet ordinateur n’est pas assez protégé", text,
		fmt.Errorf("the organization file requires the strengthened chain: %s", weaker))
}

// chainLateStop is for a firmware that refuses the keys at the end, which
// nothing tells before: the installation is not said to be done.
func chainLateStop(err error) error {
	return stopped(installv1.StopKind_STOP_KIND_PROTECTION, "Cet ordinateur n’est pas assez protégé",
		"Votre organisation demande la protection la plus forte, et l’ordinateur l’a refusée à la fin de l’installation. Ne l’utilisez pas et contactez votre organisation.", err)
}

// planRegional gives the language, the time zone and the keyboard of the
// plan, nil when it has none: never a disk nor the right to erase one.
func planRegional(p *enrollmentv1.InstallationPlan) *installv1.Choices {
	r := p.GetRegional()
	if r == nil {
		return nil
	}
	return &installv1.Choices{Language: r.Language, TimeZone: r.TimeZone, Keyboard: r.Keyboard}
}

// checkRegional checks them against this system, which is the one
// installed. The keyboard too: nobody chose it here, and an unknown one
// would leave the person unable to type a code.
func checkRegional(c *installv1.Choices) error {
	if _, ok := installmedia.Locales()[c.Language]; !ok {
		return fmt.Errorf("unknown language %q", c.Language)
	}
	if !validZone(c.TimeZone) {
		return fmt.Errorf("unknown time zone %q", c.TimeZone)
	}
	layout, variant, ok := input.SplitLayout(c.Keyboard)
	if !ok {
		return fmt.Errorf("unknown keyboard %q", c.Keyboard)
	}
	f, err := os.Open(xkbRules)
	if err != nil {
		return err
	}
	defer f.Close()
	return keyboardIn(f, layout, variant)
}

// keyboardIn looks for a layout, and its variant if any, in the list of
// XKB: sections « ! layout » (« fr  French ») and « ! variant »
// (« bepo  fr: French (BEPO) »).
func keyboardIn(rules io.Reader, layout, variant string) error {
	section, hasLayout, hasVariant := "", false, variant == ""
	s := bufio.NewScanner(rules)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 2 {
			continue
		}
		switch {
		case fields[0] == "!":
			section = fields[1]
		case section == "layout" && fields[0] == layout:
			hasLayout = true
		case section == "variant" && fields[0] == variant && fields[1] == layout+":":
			hasVariant = true
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	if !hasLayout || !hasVariant {
		return errors.New("unknown keyboard " + layout + "+" + variant)
	}
	return nil
}

// keepUpdateSource leaves in data, for osixia-atoll-agent, where the plan
// says the updates of the system come from; nothing without. It is of no
// use to the installation, which takes the system from its own key.
func keepUpdateSource(data string, p *enrollmentv1.InstallationPlan) error {
	s := p.GetSource()
	if s == nil {
		return nil
	}
	source, err := policy.PlannedUpdateSource(s.Url, s.AuthorityDer)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return err
	}
	path := filepath.Join(data, installmedia.UpdateSourceFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}
