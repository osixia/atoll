package main

import (
	"errors"
	"flag"
	"fmt"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
)

// planFlags are the options of the installation plan (ARCHITECTURE.md 6.0,
// « Plan d’installation »).
type planFlags struct {
	chain                         bool
	language, zone, keyboard      string
	manufacturer, model, serialNo string
	updateURL, updateAuthority    string
}

func (p *planFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&p.chain, "require-strengthened-chain", false, "arrête l’installation sur un ordinateur qui ne permet pas la chaîne renforcée")
	fs.StringVar(&p.language, "language", "", "langue de l’ordinateur installé (fr, en)")
	fs.StringVar(&p.zone, "time-zone", "", "fuseau horaire de l’ordinateur installé (Europe/Paris)")
	fs.StringVar(&p.keyboard, "keyboard", "", "disposition du clavier de l’ordinateur installé (fr, ch+fr)")
	fs.StringVar(&p.manufacturer, "manufacturer", "", "fabricant attendu, texte exact de /sys/class/dmi/id/sys_vendor")
	fs.StringVar(&p.model, "model", "", "modèle attendu, texte exact de /sys/class/dmi/id/product_name")
	fs.StringVar(&p.serialNo, "serial-number", "", "numéro de série du seul ordinateur attendu, texte exact de /sys/class/dmi/id/product_serial")
	fs.StringVar(&p.updateURL, "update-url", "", "adresse HTTPS du serveur de l’organisation d’où viennent les mises à jour du système (https://miroir.example.org/atoll)")
	fs.StringVar(&p.updateAuthority, "update-authority", "", "certificat racine, PEM ou DER, qui certifie ce serveur")
}

// plan is the plan asked, nil when no option asks for one. orgfile.Sign
// checks its form.
func (p *planFlags) plan() (*enrollmentv1.InstallationPlan, error) {
	plan := &enrollmentv1.InstallationPlan{StrengthenedChain: p.chain}
	switch {
	case p.language != "" && p.zone != "" && p.keyboard != "":
		if _, ok := installmedia.Locales()[p.language]; !ok {
			return nil, fmt.Errorf("Langue inconnue : %q.", p.language)
		}
		if _, err := time.LoadLocation(p.zone); err != nil {
			return nil, fmt.Errorf("Fuseau horaire inconnu : %q.", p.zone)
		}
		plan.Regional = &enrollmentv1.RegionalSettings{Language: p.language, TimeZone: p.zone, Keyboard: p.keyboard}
	case p.language != "" || p.zone != "" || p.keyboard != "":
		return nil, errors.New("Donnez ensemble -language, -time-zone et -keyboard.")
	}
	switch {
	case p.manufacturer != "" && p.model != "":
		plan.Hardware = &enrollmentv1.ExpectedHardware{Manufacturer: p.manufacturer, Model: p.model, SerialNumber: p.serialNo}
	case p.manufacturer != "" || p.model != "" || p.serialNo != "":
		return nil, errors.New("Un ordinateur attendu demande -manufacturer et -model.")
	}
	switch {
	case p.updateURL != "" && p.updateAuthority != "":
		der, err := readCertificate(p.updateAuthority)
		if err != nil {
			return nil, err
		}
		if _, err := policy.PlannedUpdateSource(p.updateURL, der); err != nil {
			return nil, err
		}
		plan.Source = &enrollmentv1.SystemSource{Url: p.updateURL, AuthorityDer: der}
	case p.updateURL != "" || p.updateAuthority != "":
		return nil, errors.New("Un serveur de mises à jour demande -update-url et -update-authority.")
	}
	if !plan.StrengthenedChain && plan.Regional == nil && plan.Hardware == nil && plan.Source == nil {
		return nil, nil
	}
	return plan, nil
}
