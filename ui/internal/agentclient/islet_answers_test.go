package agentclient

import (
	"context"
	"fmt"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestIsletAnswers(t *testing.T) {
	const a, b = "islet-00000001", "islet-00000002"
	c, ipc := clientFixture()
	ipc.response.AnsweringIslets = []string{a, "../x", a, b}
	ipc.response.SilentIslets = []string{b, b, "islet-00000003"}
	before := c.observe()
	if err := c.ForgetGuestService(context.Background(), a); err != nil || ipc.request.Action != agentv1.Action_ACTION_FORGET_GUEST_SERVICE || ipc.request.Environment != a {
		t.Fatal(ipc.request, err)
	}
	answering, silent := c.IsletAnswers()
	if !slices.Equal(answering, []string{a, b}) || !slices.Equal(silent, []string{b}) {
		t.Fatal(answering, silent)
	}
	// The bars and the page follow a silence and its end.
	told := c.observe()
	if notify, _ := before.changes(&told, false); !notify {
		t.Fatal("change not told")
	}
	quiet := told
	quiet.silent = nil
	if notify, devices := told.changes(&quiet, false); !notify || devices {
		t.Fatal("end of a silence not told alone")
	}
	if notify, _ := told.changes(&told, false); notify {
		t.Fatal("told without a change")
	}
	silent[0] = "changed"
	if _, again := c.IsletAnswers(); again[0] != b {
		t.Fatal("a caller changed the client")
	}
	c.state.Available = false
	if answering, silent = c.IsletAnswers(); answering != nil || silent != nil {
		t.Fatal("kept without the agent")
	}
	var many []string
	for i := range 100 {
		many = append(many, fmt.Sprintf("islet-%08d", i))
	}
	if known, _ := isletAnswers(many, nil); len(known) != maxIsletAnswers {
		t.Fatal("unbounded")
	}
}
