package preferences

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/personprefs"
	"github.com/osixia/atoll/contracts/policy"
)

// notCleared are the fields of the preferences osixia-atoll-agent does not
// clear when the MDM locks a setting for everyone: what no setting of the
// policy of the person gives, the picture kept apart (background), and the
// choices for one islet, or one archipelago, alone. A field added to values
// goes here or in contracts/personprefs.
var notCleared = []string{
	personprefs.Chosen, personprefs.HomeOrder,
	"airplane", "background", "deviceLast", "primaryScreen", "shown",
	"environmentScreens", "environmentAudio", "environmentResources", "environmentColors", "environmentIcons",
	"environmentNetwork", "environmentMultiScreen", "environmentBackground", "environmentVirtualization",
	"environmentGraphics3d", "environmentSecureBoot",
	"environmentArchipelagos", "archipelagoReleases", "archipelagoNames",
}

func jsonFields(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// The fields osixia-atoll-agent clears are those the interface writes, and
// each field the interface writes is known as cleared or not.
func TestPersonPrefsContract(t *testing.T) {
	cleared := slices.Concat(slices.Collect(maps.Values(personprefs.Fields))...)
	known := slices.Concat(cleared, notCleared)
	slices.Sort(known)
	if got := jsonFields(reflect.TypeFor[values]()); !slices.Equal(got, slices.Compact(known)) {
		t.Fatalf("fields of the preferences %v, known %v", got, known)
	}
	for _, field := range cleared {
		if slices.Contains(notCleared, field) {
			t.Fatalf("%s both cleared and not", field)
		}
	}
	if got, want := jsonFields(reflect.TypeFor[HomeOrder]()), slices.Sorted(maps.Values(personprefs.HomeOrderParts)); !slices.Equal(got, want) {
		t.Fatalf("parts of the home order %v, contract %v", got, want)
	}
	for _, keys := range [][]string{slices.Collect(maps.Keys(personprefs.Fields)), slices.Collect(maps.Keys(personprefs.HomeOrderParts))} {
		for _, key := range keys {
			if !policy.PolicySettingKey(key) {
				t.Fatalf("%s not a setting of the policy", key)
			}
		}
	}
}

// elsewhere are the settings chosen whose value is outside the preferences:
// their mark alone is cleared.
var elsewhere = append([]string{ChosenBackground, ChosenVoiceEnhancement, ChosenReducedUSBAudio, ChosenScreenOff}, InputKeys...)

// Each setting that takes a mark has its value named by the contract, or is
// known as kept elsewhere.
func TestPersonPrefsMarks(t *testing.T) {
	for _, key := range appearanceKeys {
		if _, ok := personprefs.Fields[key]; ok == slices.Contains(elsewhere, key) {
			t.Errorf("%s: in the contract %v", key, ok)
		}
	}
}
