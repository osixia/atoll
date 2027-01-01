package main

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"

	picture "github.com/osixia/atoll/ui/internal/background"
	"github.com/osixia/atoll/ui/internal/desktop"
)

// window is a window of Wails 3 for the desktop package (desktop.Window).
type window struct {
	app *application.App
	w   *application.WebviewWindow
}

func (x window) Show()                 { x.w.Show() }
func (x window) Hide()                 { x.w.Hide() }
func (x window) Unminimise()           { x.w.UnMinimise() }
func (x window) SetTitle(title string) { x.w.SetTitle(title) }
func (x window) SetSize(w, h int)      { x.w.SetSize(w, h) }
func (x window) SetMinSize(w, h int)   { x.w.SetMinSize(w, h) }
func (x window) SetMaxSize(w, h int)   { x.w.SetMaxSize(w, h) }
func (x window) SetZoom(level float64) { x.w.SetZoom(level) }
func (x window) SetBackgroundColour(r, g, b, a uint8) {
	x.w.SetBackgroundColour(application.NewRGBA(r, g, b, a))
}

func (x window) Emit(name string, data any) { x.app.Event.Emit(name, data) }
func (x window) Quit()                      { x.app.Quit() }

func (x window) DisplayMetrics() string {
	w, h := x.w.Size()
	return fmt.Sprintf("native=%dx%d zoom=%g", w, h, x.w.GetZoom())
}

// assets serves the pages of the interface, and the picture of the
// background of this computer at its address (internal/background).
func assets(files fs.FS) application.AssetOptions {
	return application.AssetOptions{Handler: picture.HandlerAt(picture.OrganizationURL, desktop.OrganizationBackgroundFile, picture.Handler(desktop.BackgroundFile, application.AssetFileServerFS(files))), DisableLogging: true}

}

// The policy of WebKit for the graphics card: hardware acceleration keeps
// scrolling smooth; software rendering repaints the whole window on the
// processor at every frame.
const gpu = application.WebviewGpuPolicyOnDemand

// Wails turns off the DMA-BUF renderer of WebKit when the proprietary driver
// of NVIDIA renders, for the blank windows and the crashes it may cause
// (ARCHITECTURE.md 10, « Rendu de l’interface »): every frame is then copied
// by the processor, too slow for a large screen. Its init has run before this
// one, and WebKit reads the variable at its first window; the windows of the
// screens, started by this program, inherit it.
func init() { _ = os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "0") }
