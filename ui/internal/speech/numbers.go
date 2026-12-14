package speech

import (
	"regexp"
	"strconv"
	"strings"
)

var spokenNumber = regexp.MustCompile(`[0-9]+(?:,[0-9]+)?(?: *%)?|%`)

var smallNumbers = [...]string{"zéro", "un", "deux", "trois", "quatre", "cinq", "six", "sept", "huit", "neuf",
	"dix", "onze", "douze", "treize", "quatorze", "quinze", "seize", "dix-sept", "dix-huit", "dix-neuf"}
var decades = [...]string{"", "", "vingt", "trente", "quarante", "cinquante", "soixante"}

func underHundred(n int) string {
	switch {
	case n < 20:
		return smallNumbers[n]
	case n == 80:
		return "quatre-vingts"
	case n > 80:
		return "quatre-vingt-" + underHundred(n-80)
	}
	decade := min(n/10, 6)
	rest := n - decade*10
	if rest == 0 {
		return decades[decade]
	}
	if rest == 1 || rest == 11 {
		return decades[decade] + " et " + underHundred(rest)
	}
	return decades[decade] + "-" + underHundred(rest)
}

func wholeNumber(n int64, beforeThousand bool) string {
	for _, scale := range []struct {
		value int64
		name  string
	}{
		{1_000_000_000, "milliard"}, {1_000_000, "million"}, {1000, "mille"},
	} {
		if n < scale.value {
			continue
		}
		count, rest := n/scale.value, n%scale.value
		name := scale.name
		if scale.value != 1000 && count > 1 {
			name += "s"
		}
		if scale.value != 1000 || count != 1 {
			name = wholeNumber(count, scale.value == 1000) + " " + name
		}
		if rest != 0 {
			name += " " + wholeNumber(rest, beforeThousand)
		}
		return name
	}
	if n < 100 {
		if n == 80 && beforeThousand {
			return "quatre-vingt"
		}
		return underHundred(int(n))
	}
	count, rest := n/100, n%100
	word := "cent"
	if count > 1 {
		word = smallNumbers[count] + " " + word
		if rest == 0 && !beforeThousand {
			word += "s"
		}
	}
	if rest != 0 {
		word += " " + wholeNumber(rest, beforeThousand)
	}
	return word
}

func digitWords(digits string) string {
	words := make([]string, 0, len(digits))
	for _, digit := range digits {
		words = append(words, smallNumbers[digit-'0'])
	}
	return strings.Join(words, " ")
}

func numberWords(text string) string {
	return spokenNumber.ReplaceAllStringFunc(text, func(token string) string {
		if token == "%" {
			return "pour cent"
		}
		percent := strings.HasSuffix(token, "%")
		integer, fraction, decimal := strings.Cut(strings.TrimSpace(strings.TrimSuffix(token, "%")), ",")
		n, err := strconv.ParseInt(integer, 10, 64)
		var words string
		if err != nil || len(integer) > 12 || len(integer) > 1 && integer[0] == '0' {
			words = digitWords(integer)
		} else {
			words = wholeNumber(n, false)
		}
		if decimal {
			words += " virgule " + digitWords(fraction)
		}
		if percent {
			words += " pour cent"
		}
		return words
	})
}
