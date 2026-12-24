package agentipc

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A technical error goes to the log, bounded and on one line, never to the
// person, and still decides.
func TestExplain(t *testing.T) {
	var journal bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&journal)

	raw := &fs.PathError{Op: "open", Path: "/var/lib/example\n" + strings.Repeat("x", 4096), Err: fs.ErrPermission}
	err := Explain("example", "Réessayez.", raw)
	if err.Error() != "Réessayez." || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("explained: %v", err)
	}
	if got := journal.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "example: \"open /var/lib/example") || len(got) > 1000 {
		t.Fatalf("log: %q", got)
	}
	journal.Reset()
	if again := Explain("example", "Autre.", err); again != err || journal.Len() != 0 {
		t.Fatalf("explained twice: %v, %q", again, &journal)
	}
	saved := Explain("example", NotSaved, raw)
	journal.Reset()
	if err := Explain("example", "Plus précis.", saved); err.Error() != "Plus précis." || !errors.Is(err, fs.ErrPermission) || journal.Len() != 0 {
		t.Fatalf("not more precise: %v, %q", err, &journal)
	}
	if err := Explain("example", "Réessayez.", nil); err != nil {
		t.Fatalf("no error: %v", err)
	}
	coded := fmt.Errorf("example: %w", CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Occupé."))
	if err := Explain("example", "Réessayez.", coded); ErrorCodeOf(err) != agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatalf("code lost: %v", ErrorCodeOf(err))
	}
}

func TestTell(t *testing.T) {
	defer log.SetOutput(log.Writer())
	log.SetOutput(&bytes.Buffer{})
	for text, kept := range map[string]bool{
		"Fermez d’abord cet îlot.":                      true,
		"perso n’a pas pu s’afficher. Réessayez.":       true,
		"Il manque de la place.\nRedémarrez.":           true,
		"exit status 1":                                 false,
		"error: Domain not found.":                      false,
		"JSON nesting too deep":                         false,
		"open /var/lib/example: permission denied":      false,
		"Le disque manque : open /x: no such file":      false,
		"no space left on device\nRedémarrez cet îlot.": false,
		"Redémarrez.\n":                                 false,
		"":                                              false,
	} {
		err := Tell("example", "Réessayez.", errors.New(text))
		if (err.Error() == text) != kept || !kept && err.Error() != "Réessayez." {
			t.Errorf("%q told as %q", text, err)
		}
	}
	if Tell("example", "Réessayez.", nil) != nil {
		t.Error("no error told")
	}
}
