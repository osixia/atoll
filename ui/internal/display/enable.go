package display

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
)

// A disabled output may lose its current mode. Its preferred mode need not
// fit beside the other outputs (for example on a shared dock). Probe only,
// then apply one accepted layout. Never lower a mode the person chose explicitly.
func fitEnabledOutput(ctx context.Context, current []Output, layout Layout, placed []Output, logical bool, test func(context.Context, []Output) error) ([]Output, error) {
	if layout.Mirror {
		return placed, nil
	}
	index := -1
	var output Output
	for i, setting := range layout.Outputs {
		j := slices.IndexFunc(current, func(o Output) bool { return o.Name == setting.Name })
		if j < 0 || current[j].Enabled || !setting.Enabled {
			continue
		}
		if index >= 0 || setting.Mode != (Mode{}) {
			return placed, nil
		}
		index, output = i, current[j]
	}
	if index < 0 {
		return placed, nil
	}
	if err := test(ctx, placed); err == nil {
		return placed, nil
	}
	preferred := placed[index].Mode
	area := func(m Mode) int64 { return int64(m.Width) * int64(m.Height) }
	modes := slices.Clone(output.Modes)
	slices.SortStableFunc(modes, func(a, b Mode) int {
		if order := cmp.Compare(area(b), area(a)); order != 0 {
			return order
		}
		return cmp.Compare(b.Refresh, a.Refresh)
	})
	tried := []Mode{preferred}
	for _, mode := range modes {
		if ctx.Err() != nil || len(tried) >= 8 {
			break
		}
		if mode.Width <= 0 || mode.Width > 32768 || mode.Height <= 0 || mode.Height > 32768 || math.IsNaN(mode.Refresh) || mode.Refresh < 0 || mode.Refresh > 1000 || area(mode) > area(preferred) {
			continue
		}
		if preferred.Refresh > 0 && float64(area(mode))*mode.Refresh > float64(area(preferred))*preferred.Refresh+1 || slices.ContainsFunc(tried, mode.same) {
			continue
		}
		tried = append(tried, mode)
		next := layout
		next.Outputs = slices.Clone(layout.Outputs)
		next.Outputs[index].Mode = mode
		candidate, err := arrange(current, next, logical)
		if err != nil {
			continue
		}
		if err := test(ctx, candidate); err == nil {
			return candidate, nil
		}
	}
	return nil, errors.New("Cet écran ne peut pas être réactivé avec les réglages actuels.")
}
