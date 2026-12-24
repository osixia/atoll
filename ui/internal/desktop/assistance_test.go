package desktop

import (
	"errors"
	"testing"
	"time"
)

func TestAssistanceSpaced(t *testing.T) {
	var r assistanceRequests
	now, sent, fails := time.Now(), 0, errors.New("refused")
	ask := func(after time.Duration, answer error) error {
		return r.ask(now.Add(after), func() error { sent++; return answer })
	}
	// One refused spaces nothing.
	if err := ask(0, fails); err != fails {
		t.Fatal(err)
	}
	if err := ask(0, nil); err != nil {
		t.Fatal(err)
	}
	if err := ask(assistanceSpacing-time.Second, nil); err != errAssistanceSoon || sent != 2 {
		t.Fatalf("too soon: %v, %d sent", err, sent)
	}
	if err := ask(assistanceSpacing, nil); err != nil || sent != 3 {
		t.Fatalf("later: %v, %d sent", err, sent)
	}
}
