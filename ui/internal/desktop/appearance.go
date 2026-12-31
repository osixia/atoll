package desktop

import (
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// The appearance as the policy bounds it (ARCHITECTURE.md
// 8.5, « Confort »): imposed, its value; else the person's when she chose
// it; else what it proposes; else the person's default. No decision of
// security: the interface applies it.

// given resolves one setting so, all when the policy imposes all it gives.
func given[T any](s *policy.Setting[T], all, chosen bool, mine T) T {
	if s != nil && (s.Imposed || all || !chosen) {
		return s.Value
	}
	return mine
}

func (a *App) batteryPercentage() bool {
	return given(a.policy().BatteryPercentage, a.policy().Imposed, a.Preferences.Chosen(preferences.ChosenBatteryPercentage), a.Preferences.BatteryPercentage())
}

// askDevices tells whether a device that appears waits for the person's
// choice: the policy's, imposed or proposed until she chose.
func (a *App) askDevices() bool {
	return given(a.policy().AskDevices, a.policy().Imposed, a.Preferences.Chosen(preferences.ChosenAskDevices), a.Preferences.AskDevices())
}

// Waves is how the waves behind the interface show.
func (a *App) Waves() preferences.Waves {
	mine, p := a.Preferences.Waves(), a.policy()
	return preferences.Waves{Still: given(p.WavesStill, p.Imposed, a.Preferences.Chosen(preferences.ChosenWavesStill), mine.Still),
		Hidden:       given(p.WavesHidden, p.Imposed, a.Preferences.Chosen(preferences.ChosenWavesHidden), mine.Hidden),
		LightsHidden: given(p.LightsHidden, p.Imposed, a.Preferences.Chosen(preferences.ChosenLightsHidden), mine.LightsHidden)}
}

func (a *App) homeCards() preferences.HomeCards {
	return preferences.HomeCards(given(a.policy().HomeCards, a.policy().Imposed, a.Preferences.Chosen(preferences.ChosenHomeCards), string(a.Preferences.HomeCards())))
}

// AppearanceImposed tells, for the interface, what of the appearance the
// policy imposes; Colors and Icons, the islets whose colour or icon it
// imposes.
type AppearanceImposed struct {
	BatteryPercentage bool     `json:"batteryPercentage"`
	WavesHidden       bool     `json:"wavesHidden"`
	WavesStill        bool     `json:"wavesStill"`
	LightsHidden      bool     `json:"lightsHidden"`
	HomeCards         bool     `json:"homeCards"`
	Background        bool     `json:"background"`
	Colors            []string `json:"colors"`
	Icons             []string `json:"icons"`
}

func (a *App) appearanceImposed() AppearanceImposed {
	p := a.policy()
	r := AppearanceImposed{BatteryPercentage: policy.Imposed(p.BatteryPercentage, p.Imposed),
		WavesHidden: policy.Imposed(p.WavesHidden, p.Imposed), WavesStill: policy.Imposed(p.WavesStill, p.Imposed), LightsHidden: policy.Imposed(p.LightsHidden, p.Imposed), HomeCards: policy.Imposed(p.HomeCards, p.Imposed), Background: a.backgroundImposed(), Colors: []string{}, Icons: []string{}}
	for _, e := range environments.List() {
		i := p.IsletOf(a.isletKey(e.ID))
		if policy.Imposed(i.Color, false) {
			r.Colors = append(r.Colors, e.ID)
		}
		if policy.Imposed(i.Icon, false) {
			r.Icons = append(r.Icons, e.ID)
		}
	}
	return r
}

// applyIsletAppearance gives each environment its colour and its icon: the
// policy's when it imposes them, else those the person chose, else those it
// proposes, else those of the catalog. An icon this interface does not know
// is that of the catalog.
func (a *App) applyIsletAppearance() {
	p := a.policy()
	colors, icons := a.Preferences.EnvironmentColors(), a.Preferences.EnvironmentIcons()
	for _, e := range environments.List() {
		i := p.IsletOf(a.isletKey(e.ID))
		color, chosen := colors[e.ID]
		_ = environments.SetColor(e.ID, given(i.Color, false, chosen, color))
		icon, chosen := icons[e.ID]
		if icon = given(i.Icon, false, chosen, icon); !environments.ValidIcon(icon) {
			icon = ""
		}
		_ = environments.SetIcon(e.ID, icon)
	}
}
