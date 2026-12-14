package main

/*
#cgo pkg-config: gtk4
#include <gtk/gtk.h>
#include <stdlib.h>

// Wails intentionally skips setTitle on frameless GTK windows. A shared
// application needs distinct native titles for labwc to match each role.
static int atoll_window_title(void *window, const char *title) {
 if (window == NULL || !GTK_IS_WINDOW(window)) return 0;
 gtk_window_set_title(GTK_WINDOW(window), title);
 return 1;
}

// The theme of GTK 4 paints every window white, under the webview; Wails 3
// makes only the webview transparent there (its setTransparent is empty on
// GTK 4). This style sheet, above the theme, removes that background. GTK
// opens the display now; the startup of the application of Wails, later,
// finds it initialized and keeps it.
static int atoll_transparent(void) {
	gtk_init();
	GdkDisplay *display = gdk_display_get_default();
	if (display == NULL) {
		return 0;
	}
	GtkCssProvider *provider = gtk_css_provider_new();
	gtk_css_provider_load_from_string(provider, "window, window.background { background: transparent; box-shadow: none; }");
	gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
	g_object_unref(provider);
	return 1;
}*/
import "C"

import (
	"github.com/wailsapp/wails/v3/pkg/application"
	"log"
	"runtime"
	"unsafe"
)

// GTK, initialized here and run by Wails, belongs to the main thread.
func init() { runtime.LockOSThread() }

// transparentWindows removes the background of the windows of this process,
// so that a transparent window shows what is below it until its page paints:
// the views, a bar, a veil. It runs on the main thread, before Wails runs.
// This process has no other GTK window (no native dialog).
func transparentWindows() {
	if C.atoll_transparent() == 0 {
		log.Print("transparent windows: no display")
	}
}

// setNativeWindowTitle runs before the first Show of a grouped window.
func setNativeWindowTitle(w *application.WebviewWindow, title string) bool {
	var ok bool
	application.InvokeSync(func() {
		text := C.CString(title)
		defer C.free(unsafe.Pointer(text))
		ok = C.atoll_window_title(w.NativeWindow(), text) != 0
	})
	return ok
}
