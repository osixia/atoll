// Package uiscale fixes the base DPI of Atoll's GTK pages. Atoll applies
// the size chosen for each screen through the WebKit zoom, exactly once.
package uiscale

/*
#cgo pkg-config: gtk4
#include <gtk/gtk.h>

static void atoll_base_dpi(void) {
 gtk_init();
 GtkSettings *settings = gtk_settings_get_default();
 if (settings) g_object_set(settings, "gtk-xft-dpi", 96 * 1024, NULL);
}
*/
import "C"

import "runtime"

// Initialize runs before Wails initializes its windows. The default -1
// leaves WebKit to infer DPI from the monitors; hotplug can then add an
// unwanted scale to Atoll's explicit zoom. Only this process is affected.
func Initialize() {
	runtime.LockOSThread()
	C.atoll_base_dpi()
}
