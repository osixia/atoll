package main

import (
	"fmt"
	"strings"
	"time"
)

// The words of the last screen, in the font of the console (code page 437):
// no typographic apostrophe, no œ, no capital with an accent but É.
const (
	textStart = "  Effacement de cet ordinateur...\n\n" +
		"  Ne l'éteignez pas et ne le débranchez pas.\n"

	// What the next owner needs: the installation asks for the same.
	textFirmware = "  Avant de donner ou de vendre cet ordinateur, ouvrez ses réglages\n" +
		"  de démarrage (souvent F2 ou Suppr en l'allumant) et remettez à zéro :\n" +
		"    - sa puce de sécurité (TPM) ;\n" +
		"    - ses clés de Secure Boot (clés d'usine).\n\n"

	textEnter = "  Appuyez sur Entrée pour l'éteindre.\n"

	textDone = "  Cet ordinateur est effacé.\n\n" +
		"  Pour s'en servir de nouveau, il faudra y réinstaller un système.\n\n" +
		textFirmware + textEnter

	textChip = "  Le disque de cet ordinateur est effacé, mais pas sa puce de sécurité.\n\n" +
		textFirmware + textEnter

	// The firmware holds the request, but has not cleared the chip: whoever
	// is there may refuse, and it does not always say what it did.
	textAsked = "  Le disque de cet ordinateur est effacé.\n\n" +
		"  Il reste sa puce de sécurité (TPM) à vider. Atoll a demandé à l'ordinateur\n" +
		"  de le faire à son prochain démarrage. Il vous demandera peut-être de\n" +
		"  confirmer, souvent en anglais (\"clear the TPM\") : acceptez, par la touche\n" +
		"  écrite à l'écran. Si vous refusez ou ne répondez pas, elle ne sera pas vidée.\n\n" +
		"  Avant de donner ou de vendre cet ordinateur, ouvrez ensuite ses réglages\n" +
		"  de démarrage (souvent F2 ou Suppr en l'allumant) et remettez à zéro ses\n" +
		"  clés de Secure Boot (clés d'usine). En cas de doute sur la puce de\n" +
		"  sécurité, remettez-la aussi à zéro dans ces réglages.\n\n" +
		"  Pour s'en servir de nouveau, il faudra y réinstaller un système.\n\n"

	textAskedRestart = "  Appuyez sur Entrée pour le redémarrer.\n"

	textAskedOff = "  Appuyez sur Entrée pour l'éteindre, puis rallumez-le.\n"

	textFailed = "  Cet ordinateur n'est PAS entièrement effacé.\n\n" +
		"  Une partie de ce qu'il contenait peut encore s'y trouver.\n" +
		"  Ne le donnez pas et ne le vendez pas ainsi : montrez-le d'abord\n" +
		"  à la personne qui vous dépanne.\n\n" +
		textEnter
)

// pace draws the progress of a long erasing, at most every two seconds.
type pace struct {
	long        bool
	now         func() time.Time
	begun, last time.Time
}

func newPace(long bool, now func() time.Time) *pace {
	return &pace{long: long, now: now, begun: now()}
}

func (p *pace) step(done, total int64) (string, bool) {
	now := p.now()
	if !p.long || total <= 0 || now.Sub(p.last) < 2*time.Second {
		return "", false
	}
	p.last = now
	// Never 100 % before the end is checked.
	percent := min(99, int(float64(done)/float64(total)*100))
	text := textStart + "\n" +
		"  Tout le disque est effacé : cela peut prendre plusieurs heures.\n\n" +
		fmt.Sprintf("  [%-50s] %d %%\n", strings.Repeat("#", percent/2), percent)
	if spent := now.Sub(p.begun); spent > 30*time.Second && done > 0 {
		text += "\n  " + left(time.Duration(float64(spent)*float64(total-done)/float64(done))) + "\n"
	}
	return text, true
}

// left says the time left, rounded up.
func left(d time.Duration) string {
	minutes := int((d + time.Minute - 1) / time.Minute)
	switch {
	case minutes <= 1:
		return "Encore une minute environ."
	case minutes < 60:
		return fmt.Sprintf("Encore %d minutes environ.", minutes)
	case minutes < 120:
		return fmt.Sprintf("Encore 1 h %02d environ.", minutes-60)
	}
	return fmt.Sprintf("Encore %d heures environ.", (minutes+59)/60)
}
