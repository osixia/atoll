// Package personprefs is what osixia-atoll-ui and osixia-atoll-agent agree
// on of the file of the preferences of a person, which the interface
// writes in her space and where osixia-atoll-agent clears her choices of
// the settings the MDM locked for everyone (ARCHITECTURE.md 8.2, « Qui
// verrouille »). The tests of ui/internal/preferences check it against the
// file the interface writes, each way.
package personprefs

// File is the name of the preferences at the top of the space.
const File = "preferences.json"

// Chosen lists the settings the person chose herself, over what the policy
// proposes, by the key of the policy.
const Chosen = "chosen"

// HomeOrder keeps both settings of the home order in one field
// (HomeOrderParts).
const HomeOrder = "homeOrder"

// Fields gives, for a setting of the policy, the fields that keep the
// person's value of it. A setting chosen whose value is kept elsewhere (the
// keyboard, the mouse, the sound, the screen) has its mark alone, which
// cleared lets the policy set it again.
var Fields = map[string][]string{
	"batteryPercentage": {"batteryPercentage"},
	"wavesHidden":       {"wavesHidden"},
	"wavesStill":        {"wavesStill"},
	"homeCards":         {"homeCards"},
	"askDevices":        {"askDevices"},
	"screenReader":      {"screenReader"},
	"screenReaderSpeed": {"voiceSpeed"},
	"highContrast":      {"highContrast"},
	"startupSound":      {"startupSoundOff"},
	"defaultIslet":      {"defaultIslet"},
	// Both parts are in one choice for each islet, which goes whole when
	// either is locked: the MDM locks for the whole computer, so the
	// choices of every islet go.
	"automaticBackups":     {"environmentBackups"},
	"automaticBackupsKept": {"environmentBackups"},
}

// HomeOrderParts gives the part of the home order each of its settings
// keeps.
var HomeOrderParts = map[string]string{
	"homeGroupOrder":       "archipelagos",
	"homeEnvironmentOrder": "environments",
}
