package mdmexchange

import (
	"strings"
	"testing"

	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
)

func TestAssistance(t *testing.T) {
	id := make([]byte, AssistanceID)
	for typed, want := range map[string]string{
		"": "", " \t\r\n ": "", "L’écran\r\nreste noir\rdepuis\tce matin\n": "L’écran\nreste noir\ndepuis ce matin",
		"a\x00b\x1b[31mc\u0085\x7f": "ab[31mc", "a\xffb": "ab", "<b>&amp;</b>": "<b>&amp;</b>", "שלום\u200f!": "שלום\u200f!",
		strings.Repeat("é", MaxAssistanceText): strings.Repeat("é", MaxAssistanceText),
	} {
		got := CleanAssistance(typed)
		if got != want {
			t.Errorf("%q: %q, want %q", typed, got, want)
		}
		if err := CheckAssistance(&mdmexchangev1.AssistanceRequest{Id: id, Text: got, ComputerName: "Poste d’accueil"}); err != nil {
			t.Errorf("%q refused once clean", typed)
		}
	}
	for name, r := range map[string]*mdmexchangev1.AssistanceRequest{
		"none":             nil,
		"no identifier":    {},
		"short identifier": {Id: id[1:]},
		"long identifier":  {Id: append(id[:AssistanceID:AssistanceID], 0)},
		"long text":        {Id: id, Text: strings.Repeat("a", MaxAssistanceText+1)},
		"control":          {Id: id, Text: "a\x00b"},
		"escape":           {Id: id, Text: "\x1b[2J"},
		"not trimmed":      {Id: id, Text: "a\n"},
		"not text":         {Id: id, Text: "\xff"},
		"name of lines":    {Id: id, ComputerName: "a\nb"},
		"name turned":      {Id: id, ComputerName: "a\u202eb"},
		"long name":        {Id: id, ComputerName: strings.Repeat("a", 65)},
	} {
		if CheckAssistance(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
