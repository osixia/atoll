package desktop

import (
	"log"
	"time"

	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/speech"
)

// The screen reader of the interface (ARCHITECTURE.md 10.8): the page tells
// what has the focus and what it announces (lib/screen-reader.ts), Pocket TTS
// says it. Only the texts of Osixia Atoll: an islet
// keeps its own reader. Off, nothing listens and nothing speaks.

// voiceRest is how long the voice stays open after the screen reader is
// turned off, for its last words.
const voiceRest = 5 * time.Second

// SetScreenReader turns the screen reader on or off, and says so; not when
// the policy imposes it.
func (a *App) SetScreenReader(on bool) error {
	if a.accessibilityImposed().ScreenReader {
		return errImposed
	}
	return a.setScreenReader(on)
}

func (a *App) setScreenReader(on bool) error {
	err := a.Preferences.SetScreenReader(on)
	if on {
		a.say("Lecteur d’écran activé.", true)
	} else {
		// The last words are said before the voice closes: closed at once,
		// they could be cut.
		a.say("Lecteur d’écran désactivé.", true)
		time.AfterFunc(voiceRest, func() {
			if !a.screenReader() {
				a.closeVoice()
			}
		})
	}
	a.appearanceChanged()
	return err
}

// SetVoiceSpeed changes how fast the screen reader speaks, in percent of the
// natural pace of its voice; the page says the new value, at the new speed.
func (a *App) SetVoiceSpeed(speed int) error {
	if a.accessibilityImposed().VoiceSpeed {
		return errImposed
	}
	err := a.Preferences.SetVoiceSpeed(speed)
	if !preferences.ValidVoiceSpeed(speed) {
		return err
	}
	a.voiceChanged()
	return err
}

func (a *App) voiceChanged() {
	a.voiceNow().Set(a.voiceSettings())
	a.appearanceChanged()
}

// Speak says text for the screen reader of the page, after stopping what is
// being said when interrupt is set (a new focus), otherwise after it (an
// announcement). Ignored while the screen reader is off.
func (a *App) Speak(text string, interrupt bool) error {
	if !a.screenReader() {
		return nil
	}
	return a.voiceNow().Say(text, interrupt)
}

// say speaks text even while the screen reader is being turned off: the
// word that tells it.
func (a *App) say(text string, interrupt bool) {
	if err := a.voiceNow().Say(text, interrupt); err != nil {
		log.Printf("screen reader: %v", err)
	}
}

func (a *App) voiceNow() *speech.Voice {
	set := a.voiceSettings()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.voice == nil {
		a.voice = speech.New(speech.Dir, set)
	}
	return a.voice
}

// closeVoice stops the voice and frees what it holds: Pocket TTS, its loaded
// voice and the sounds kept.
func (a *App) closeVoice() {
	a.mu.Lock()
	v := a.voice
	a.mu.Unlock()
	if v != nil {
		v.Close()
	}
}
