package main

import (
	"context"
	"testing"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/desktop"
	"github.com/wailsapp/wails/v3/pkg/application"
)

func TestBarWidthCannotShrinkOnLargerSecondaryScreen(t *testing.T) {
	for _, screen := range []bar.Screen{
		{Name: "eDP-1", Width: 1920, Height: 1080, Scale: 1},
		{Name: "DP-2", X: 1920, Width: 3440, Height: 1440, Scale: 1.25},
	} {
		_, _, opts := barWindowOptions(desktop.BarInfo{Mode: desktop.ModeBar, Output: screen.Name}, screen.Width, bar.BarHeight(screen), screen.Zoom())
		if !opts.Hidden {
			t.Fatal("bar visible before the first state")
		}
		if opts.Width != screen.Width || opts.MinWidth != screen.Width || opts.MaxWidth != screen.Width {
			t.Fatalf("%s: bar width = %d, limits = %d..%d; want %d", screen.Name, opts.Width, opts.MinWidth, opts.MaxWidth, screen.Width)
		}
	}
}

type namedScreenWindow struct {
	application.Window
	name string
}

func (w namedScreenWindow) Name() string { return w.name }
func screenContext(name string) context.Context {
	return context.WithValue(context.Background(), application.WindowKey, namedScreenWindow{name: name})
}

func TestScreenAPIRoutesCallerAndKeepsVeilReadOnly(t *testing.T) {
	api := &ScreenAPI{pages: map[string]*desktop.BarAPI{}}
	for _, mode := range []desktop.BarMode{desktop.ModeBar, desktop.ModeVeil, desktop.ModeBackdrop} {
		api.pages[string(mode)] = desktop.NewBarAPI(desktop.NewBar(desktop.BarInfo{Mode: mode, Output: "DP-2"}, ""))
	}
	for _, name := range []string{"bar", "veil", "backdrop"} {
		ctx := screenContext(name)
		info, err := api.Info(ctx)
		if err != nil || string(info.Mode) != name || info.Output != "DP-2" {
			t.Fatalf("%s routed incorrectly: %+v, %v", name, info, err)
		}
		if _, err := api.Snapshot(ctx); err != nil {
			t.Fatal(err)
		}
		err = api.Open(ctx, "home")
		if name == "bar" && err == nil {
			t.Fatal("bar must report its disconnected client")
		}
		if name != "bar" && err != nil {
			t.Fatalf("%s forwarded an opening request", name)
		}
	}
	for _, ctx := range []context.Context{context.Background(), screenContext("other")} {
		if _, err := api.Info(ctx); err == nil {
			t.Fatal("unknown caller received info")
		}
		if _, err := api.Snapshot(ctx); err == nil {
			t.Fatal("unknown caller received a snapshot")
		}
		if err := api.Open(ctx, "home"); err == nil {
			t.Fatal("unknown caller opened a view")
		}
		if err := api.PageError(ctx, "ignored"); err == nil {
			t.Fatal("unknown caller reached a page")
		}
	}
}
