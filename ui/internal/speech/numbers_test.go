package speech

import "testing"

func TestNumberWords(t *testing.T) {
	for input, want := range map[string]string{
		"Batterie 98 %":       "Batterie quatre-vingt-dix-huit pour cent",
		"71 sur 100":          "soixante et onze sur cent",
		"80,5 %":              "quatre-vingts virgule cinq pour cent",
		"200000":              "deux cent mille",
		"08 h 05":             "zéro huit h zéro cinq",
		"0 1 2 3 4 5 6 7 8 9": "zéro un deux trois quatre cinq six sept huit neuf",
	} {
		if got := numberWords(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}
