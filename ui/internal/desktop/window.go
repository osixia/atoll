package desktop

import (
	"log"
	"strings"
)

// Window is a window of the interface, as Wails shows it (cmd/osixia-atoll-ui): the
// main window of the views, or that of a bar, a veil, a background or a
// placeholder. Sizes count pixels of the screen; the zoom gives its page
// the size of the display of that screen.
type Window interface {
	Show()
	Hide()
	Unminimise()
	SetTitle(title string)
	SetSize(width, height int)
	SetMinSize(width, height int)
	SetMaxSize(width, height int)
	SetZoom(level float64)
	SetBackgroundColour(r, g, b, a uint8)
	// Emit sends an event to the pages.
	Emit(name string, data any)
	// Quit ends the application.
	Quit()
}

// noWindow stands for the window before Wails gives it, and in the tests.
type noWindow struct{}

func (noWindow) Show()                                {}
func (noWindow) Hide()                                {}
func (noWindow) Unminimise()                          {}
func (noWindow) SetTitle(string)                      {}
func (noWindow) SetSize(int, int)                     {}
func (noWindow) SetMinSize(int, int)                  {}
func (noWindow) SetMaxSize(int, int)                  {}
func (noWindow) SetZoom(float64)                      {}
func (noWindow) SetBackgroundColour(_, _, _, _ uint8) {}
func (noWindow) Emit(string, any)                     {}
func (noWindow) Quit()                                {}

// sizeWindow gives a window a fixed size.
func sizeWindow(w Window, width, height int) {
	w.SetMinSize(width, height)
	w.SetMaxSize(width, height)
	w.SetSize(width, height)
}

// window is the window of the interface, noWindow until main gives it,
// before Wails runs: it never changes afterwards.
func (a *App) window() Window {
	if a.Window == nil {
		return noWindow{}
	}
	return a.Window
}

// pageError writes an error of a page in the log, for the assistance: the
// page is the interface's own, its message bounded and on one line.
func pageError(where, message string) {
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 500 {
		message = message[:500] + "…"
	}
	log.Printf("page %s: %s", where, message)
}

// PageError writes an error of the page of the views in the log.
func (p *API) PageError(message string) {
	pageDisplayError(p.app.window(), "interface", message)
}

// PageError writes an error of the page of a bar process in the log.
func (p *BarAPI) PageError(message string) {
	pageDisplayError(p.app.window(), string(p.app.Info.Mode)+" "+p.app.Info.Output, message)
}

func pageDisplayError(w Window, where, message string) {
	if strings.HasPrefix(message, "display:") {
		if d, ok := w.(interface{ DisplayMetrics() string }); ok {
			message += " " + d.DisplayMetrics()
		}
	}
	pageError(where, message)
}
