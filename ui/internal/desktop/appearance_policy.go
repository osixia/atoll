package desktop

import (
	"github.com/osixia/atoll/contracts/policy"
)

// The appearance the administrator sets in the page Personnalisation, a
// lock beside each (ARCHITECTURE.md 8.2): the waves
// and the look of the cards of the home page as the other ordinary
// settings (fixed.go), imposed or still the default; the name and the logo
// of the organisation, the picture behind the waves and the name of the
// computer, imposed as they are now, or given back to the person. No decision of security: osixia-atoll-agent
// accepts the change in the administrator mode only.

// fixAppearance imposes, or proposes only, the setting name with its value
// now; false when name is not one of the appearance.
func (p *API) fixAppearance(name string, imposed bool) (bool, error) {
	a := p.app
	switch name {
	case "wavesHidden", "wavesStill", "lightsHidden":
		w := a.Waves()
		return true, a.editPolicy(func(c *policy.Policy) error {
			switch name {
			case "wavesHidden":
				c.WavesHidden = &policy.Setting[bool]{Value: w.Hidden, Imposed: imposed}
			case "wavesStill":
				c.WavesStill = &policy.Setting[bool]{Value: w.Still, Imposed: imposed}
			case "lightsHidden":
				c.LightsHidden = &policy.Setting[bool]{Value: w.LightsHidden, Imposed: imposed}
			}
			return nil
		})
	case "homeCards":
		cards := string(a.homeCards())
		return true, a.editPolicy(func(c *policy.Policy) error {
			c.HomeCards = &policy.Setting[string]{Value: cards, Imposed: imposed}
			return nil
		})
	case "homeOrder":
		// The order of the archipelagos only: that of the islets of an
		// archipelago is fixed with it, never here; one left by a former
		// lock goes.
		order := a.homeOrder()
		return true, a.editPolicy(func(c *policy.Policy) error {
			c.HomeGroupOrder = &policy.Setting[policy.HomeGroupOrder]{Value: policy.HomeGroupOrder(order.Groups), Imposed: imposed}
			c.HomeEnvironmentOrder = nil
			return nil
		})
	}
	return false, nil
}
