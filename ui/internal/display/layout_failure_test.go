package display

import (
	"context"
	"errors"
	"testing"
)

func TestLayoutApplyFailure(t *testing.T) {
	for _, tt := range []struct {
		name     string
		outputs  []Output
		testErr  error
		canceled bool
		want     error
	}{
		{name: "invalid layout", testErr: errors.New("unsupported"), want: errLayoutUnavailable},
		{name: "commit refused with external screen", outputs: []Output{{Builtin: true}, {Enabled: true}}, want: errReconnectDisplay},
		{name: "external screen could not be disabled", outputs: []Output{{Builtin: true, Enabled: true}, {}}, want: errReconnectDisplay},
		{name: "built-in screen only", outputs: []Output{{Builtin: true, Enabled: true}}, want: errRetryDisplay},
		{name: "time budget exhausted", canceled: true, want: errLayoutUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.canceled {
				cancel()
			}
			calls := 0
			got := layoutApplyFailure(ctx, tt.outputs, func(context.Context, []Output) error {
				calls++
				return tt.testErr
			})
			wantCalls := 1
			if tt.canceled {
				wantCalls = 0
			}
			if !errors.Is(got, tt.want) || calls != wantCalls {
				t.Fatalf("got %v with %d probes; want %v with %d", got, calls, tt.want, wantCalls)
			}
		})
	}
}
