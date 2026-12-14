package desktop

import (
	"errors"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The frontend learns the value refused from the field of the error, never
// from its words.
func TestMarshalErrorGivesTheFieldAlone(t *testing.T) {
	err := &agentipc.Error{Message: "Ce masque n’est pas valable.", Field: agentv1.ErrorField_ERROR_FIELD_MASK}
	if got := string(MarshalError(err)); got != `{"field":"mask"}` {
		t.Fatalf("field: %s", got)
	}
	if MarshalError(errors.New("Ce masque n’est pas valable.")) != nil || MarshalError(&agentipc.Error{Message: "Occupé.", Code: agentv1.ErrorCode_ERROR_CODE_BUSY}) != nil {
		t.Fatal("a field without one given")
	}
	for f := range agentv1.ErrorField_name {
		if f != 0 && errorFields[agentv1.ErrorField(f)] == "" {
			t.Fatalf("field %v has no name", agentv1.ErrorField(f))
		}
	}
}
