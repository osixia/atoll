// Command osixia-atoll-viewer shows the screens of an environment VM, over SPICE on
// a local socket, with the GTK widget of spice-gtk.
//
// It opens one undecorated window per screen of the VM, with the application
// identifier "osixia-atoll-vm-<id>" and the title "Osixia Atoll · <environment> · <n>":
// the labwc rules of the interface place each screen on the host screen the
// environment has for it, below its Osixia Atoll bar (ARCHITECTURE.md 10.7). The
// interface starts the viewer of the environment it shows. The resolution of the
// guest follows the size of the windows, and its screens sit side by side in the
// order of the screens of the host (--screen-x). Automatic clipboard sharing,
// USB redirection and SPICE audio stay off. Only osixia-atoll-agent may request a
// bounded, temporary text transfer through a root-authenticated local socket.
// The devices and the sound go through the host
// (ARCHITECTURE.md 10.1 and 10.4).
//
// With --banner, it shows the captive portal VM instead (ARCHITECTURE.md
// 9.4): one window, of a fixed size and titled by --title, with above the
// screen of the VM a warning banner drawn by the host, which the page can
// neither hide nor imitate, and a button that closes it; the viewer then
// ends, and the interface stops the VM.
//
// With --handoff, osixia-atoll-agent hands over the open connection of each SPICE
// channel, which it shuts down itself to revoke the display; SPICE GL then
// brings the 3D images without a copy (ARCHITECTURE.md 11.3).
package main

/*
#cgo pkg-config: spice-client-gtk-3.0
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <gtk/gtk.h>
#include <spice-client-gtk.h>
#include "clipboard.h"

static const char *environment;
static int screens;
// The place of each screen, from the left: the guest puts them in this order.
int screen_x[16];
// The captive portal: its banner, the title and the size of its window.
static const char *banner, *portal_title;
static int portal_width, portal_height;
// The size of the screen of the portal window: its banner and its frame
// take it, the compositor keeping the screen at scale 1.
static double zoom = 1;
static int px(int n) { return (int)(n * zoom + 0.5); }
// The place of the page: a waiting message, then the screen of the VM.
static GtkWidget *portal_stack;
static SpiceMainChannel *main_channel;
// The SPICE address of the VM, whether it was ever reached, and the
// connection attempts so far.
static const char *vm_uri;
static gboolean connected;
static int attempts;
// The socket of osixia-atoll-agent that hands over each channel of the VM, instead
// of an address to connect to (ARCHITECTURE.md 11.3).
static const char *handoff_path;

static void close_lifeline(gpointer data) {
	close(GPOINTER_TO_INT(data) - 1);
}

// handoff_fd asks osixia-atoll-agent for a connection to the VM: it checks this
// viewer, the display of the islet and QEMU, then hands the open connection
// over. The control connection, in lifeline, stays open while the channel
// lives: its end releases the connection. -1 when refused.
static int handoff_fd(int *lifeline) {
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	if (strlen(handoff_path) >= sizeof addr.sun_path) {
		return -1;
	}
	strcpy(addr.sun_path, handoff_path);
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0) {
		return -1;
	}
	struct timeval wait = { .tv_sec = 3 };
	struct ucred cred;
	socklen_t len = sizeof cred;
	if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait) < 0 ||
		connect(s, (struct sockaddr *)&addr, sizeof addr) < 0 ||
		getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0 || cred.uid != 0) {
		close(s);
		return -1;
	}
	char byte = 0;
	union { struct cmsghdr header; char buf[CMSG_SPACE(sizeof(int))]; } control;
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.buf, .msg_controllen = sizeof control.buf };
	ssize_t n = recvmsg(s, &msg, MSG_CMSG_CLOEXEC);
	int fd = -1;
	struct cmsghdr *c = n == 1 ? CMSG_FIRSTHDR(&msg) : NULL;
	if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int))) {
		memcpy(&fd, CMSG_DATA(c), sizeof fd);
	}
	struct stat st;
	if (fd < 0 || byte != 'S' || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || fstat(fd, &st) < 0 || !S_ISSOCK(st.st_mode)) {
		if (fd >= 0) {
			close(fd);
		}
		close(s);
		return -1;
	}
	*lifeline = s;
	return fd;
}

// keep_open refuses to close a window: only Osixia Atoll closes the screens of an
// environment.
static gboolean keep_open(GtkWidget *window, GdkEvent *event, gpointer data) {
	return TRUE;
}

// portal_style draws the captive portal window as the interface draws its
// views: rounded, on the dark background of the Osixia Atoll bar, and the screen of
// the VM inside the frame. Colours only, no image: gdk-pixbuf would decode
// it in another program, which the viewer may not start (confine.go).
static void portal_style(void) {
	GtkCssProvider *css = gtk_css_provider_new();
	char *style = g_strdup_printf(
		"window.osixia-atoll-portal { background: transparent; }"
		".osixia-atoll-frame { background: #0a0a0a; border: 1px solid rgba(255, 255, 255, 0.1); border-radius: %dpx; }"
		".osixia-atoll-banner { background-color: #0a0a0a; border-radius: %dpx %dpx 0 0; color: #fafafa; font-size: %dpx; min-height: %dpx; padding: 0 %dpx 0 %dpx; }"
		".osixia-atoll-banner button { background: none; color: #fafafa; border: none; border-radius: %dpx; box-shadow: none; text-shadow: none;"
		" min-height: %dpx; min-width: %dpx; padding: 0; }"
		".osixia-atoll-banner button:hover { background: rgba(255, 255, 255, 0.15); }"
		".osixia-atoll-waiting { color: #a3a3a3; font-size: %dpx; }",
		px(12), px(11), px(11), px(12), px(28), px(2), px(10), px(6), px(24), px(24), px(15));

	gtk_css_provider_load_from_data(css, style, -1, NULL);
	g_free(style);
	gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
		GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
}

// portal_key lets through to the captive portal only the keys that fill a
// form: characters, with Shift or AltGr, editing, moving and Enter, and
// Ctrl with A, C, V, X or Z to edit in the page. Every other combination
// with Ctrl, Alt or Super, the function keys and the menu key stay on the
// host: the browser opens no tab, window, file or address of its own. The
// host filters them before the VM, which the page cannot work around.
static gboolean portal_key(GtkWidget *widget, GdkEventKey *event, gpointer data) {
	if (event->is_modifier) {
		return FALSE;
	}
	GdkModifierType mods = event->state & gtk_accelerator_get_default_mod_mask();
	guint key = gdk_keyval_to_lower(event->keyval);
	if (mods & (GDK_MOD1_MASK | GDK_SUPER_MASK | GDK_HYPER_MASK | GDK_META_MASK)) {
		return TRUE;
	}
	if (mods & GDK_CONTROL_MASK) {
		if (mods & GDK_SHIFT_MASK) {
			return TRUE;
		}
		switch (key) {
		case GDK_KEY_a: case GDK_KEY_c: case GDK_KEY_v: case GDK_KEY_x: case GDK_KEY_z:
			return FALSE;
		default:
			return TRUE;
		}
	}
	if ((key >= GDK_KEY_F1 && key <= GDK_KEY_F35) || key == GDK_KEY_Menu) {
		return TRUE;
	}
	return FALSE;
}

// banner_bar is the warning of the captive portal, on one line of the height
// of the Osixia Atoll bar, cut short when the window is narrow, whole on hover, with
// the cross that closes the page.
static GtkWidget *banner_bar(void) {
	GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
	gtk_style_context_add_class(gtk_widget_get_style_context(bar), "osixia-atoll-banner");
	GtkWidget *label = gtk_label_new(NULL);
	char *markup = g_markup_printf_escaped("<span foreground=\"#f59e0b\">⚠</span>  %s", banner);
	gtk_label_set_markup(GTK_LABEL(label), markup);
	g_free(markup);
	gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
	gtk_label_set_xalign(GTK_LABEL(label), 0);
	gtk_widget_set_tooltip_text(label, banner);
	GtkWidget *close = gtk_button_new_with_label("✕");
	gtk_widget_set_tooltip_text(close, "Fermer");
	gtk_widget_set_valign(close, GTK_ALIGN_CENTER);
	g_signal_connect(close, "clicked", G_CALLBACK(gtk_main_quit), NULL);
	gtk_box_pack_start(GTK_BOX(bar), label, TRUE, TRUE, 0);
	gtk_box_pack_end(GTK_BOX(bar), close, FALSE, FALSE, 0);
	return bar;
}

// screenshot_path, in development, saves the first screen of the VM there a
// few seconds after it shows, then ends the viewer: virsh cannot capture the
// screen of a VM with 3D.
const char *screenshot_path;

static gboolean save_screenshot(gpointer data) {
	GdkPixbuf *pixbuf = spice_display_get_pixbuf(SPICE_DISPLAY(data));
	if (pixbuf && gdk_pixbuf_save(pixbuf, screenshot_path, "png", NULL, NULL)) {
		g_print("osixia-atoll-viewer: %dx%d saved in %s\n", gdk_pixbuf_get_width(pixbuf), gdk_pixbuf_get_height(pixbuf), screenshot_path);
	} else {
		g_printerr("osixia-atoll-viewer: no screenshot\n");
	}
	gtk_main_quit();
	return G_SOURCE_REMOVE;
}

// Development measurements only. Bound output even if a guest changes
// surfaces repeatedly. Never record positions, pixels or individual events.
int trace_display;
static int reports;
static int requested_width[16], requested_height[16];

static void trace_main(SpiceMainChannel *channel, gpointer data) {
	if (reports >= 64) return;
	gint mode = 0;
	gboolean ready = FALSE;
	g_object_get(channel, "mouse-mode", &mode, "agent-connected", &ready, NULL);
	g_printerr("viewer-check agent=%d mouse=%s\n", ready,
		mode == SPICE_MOUSE_MODE_CLIENT ? "client" : mode == SPICE_MOUSE_MODE_SERVER ? "server" : "unknown");
	reports++;
}

static void trace_surface(SpiceDisplayChannel *channel, gint format, gint width, gint height,
		gint stride, gint shmid, gpointer pixels, gpointer data) {
	if (reports >= 64) return;
	g_printerr("viewer-check screen=%d surface=%dx%d\n", GPOINTER_TO_INT(data), width, height);
	reports++;
}

// A SPICE update is a rectangle, not a video frame. Count GTK draws
// following at least one update separately from unrelated redraws.
// Neither counts physical presentations. No timer or pixel access.
typedef struct {
	gint64 start, last, longest;
	guint updates, draws, changed, gaps;
	gint64 last_large;
	guint large, megapixel, fast, slow;
	guint64 pixels, large_pixels;
	gboolean pending;
} Cadence;
static Cadence cadence[16];
static int cadence_reports;

static void trace_cadence(int screen, gboolean draw) {
	if (cadence_reports >= 120) return;
	Cadence *c = &cadence[screen];
	gint64 now = g_get_monotonic_time();
	if (!c->start) c->start = now;
	if (draw) {
		c->draws++;
		if (c->pending) {
			c->changed++;
			c->pending = FALSE;
			if (c->last) {
				gint64 gap = now - c->last;
				c->longest = MAX(c->longest, gap);
				// Two frame periods at 24 fps.
				if (gap >= 83334) c->gaps++;
			}
			c->last = now;
		}
	} else {
		c->updates++;
		c->pending = TRUE;
	}
	if (now - c->start < 5 * G_USEC_PER_SEC) return;
	g_printerr("viewer-check cadence screen=%d ms=%lld updates=%u draws=%u changed=%u gaps=%u max_us=%lld large=%u megapixel=%u fast=%u slow=%u pixels=%" G_GUINT64_FORMAT " large_pixels=%" G_GUINT64_FORMAT "\n",
		screen, (long long)((now - c->start) / 1000), c->updates, c->draws,
		c->changed, c->gaps, (long long)c->longest, c->large, c->megapixel, c->fast, c->slow,
		c->pixels, c->large_pixels);
	cadence_reports++;
	*c = (Cadence){.start = now, .last = c->last, .last_large = c->last_large, .pending = c->pending};
}

static void trace_update(SpiceDisplayChannel *channel, gint x, gint y, gint w, gint h, gpointer data) {
	if (cadence_reports >= 120) return;
	int screen = GPOINTER_TO_INT(data);
	Cadence *c = &cadence[screen];
	// Size is a proxy only: the guest may split or combine rectangles.
	// Keep aggregate counts only, never positions or pixels.
	if (w <= 0 || h <= 0) return;
	// Count overlapping regions each time. This is not a wire byte count.
	guint64 area = (guint64)w * h;
	c->pixels += MIN(area, G_MAXUINT64 - c->pixels);
	if (area >= 100000) {
		c->large_pixels += MIN(area, G_MAXUINT64 - c->large_pixels);
		gint64 now = g_get_monotonic_time();
		if (c->last_large) {
			gint64 gap = now - c->last_large;
			if (gap < 20000) c->fast++;
			if (gap >= 62500) c->slow++;
		}
		c->last_large = now;
		c->large++;
		if (area >= 1000000) c->megapixel++;
	}
	trace_cadence(screen, FALSE);
}

static gboolean trace_draw(GtkWidget *widget, cairo_t *cr, gpointer data) {
	trace_cadence(GPOINTER_TO_INT(data), TRUE);
	return FALSE;
}

// Time only GTK dispatch through event-after, not the guest or scanout.
static gint64 motion_start, motion_total, motion_max;
static int motions;
static gboolean trace_event(GtkWidget *widget, GdkEvent *event, gpointer data) {
	if (event->type == GDK_MOTION_NOTIFY && motions < 1024)
		motion_start = g_get_monotonic_time();
	return FALSE;
}

static void trace_after(GtkWidget *widget, GdkEvent *event, gpointer data) {
	if (event->type != GDK_MOTION_NOTIFY || !motion_start) return;
	gint64 elapsed = g_get_monotonic_time() - motion_start;
	motion_start = 0;
	motion_total += elapsed;
	motion_max = MAX(motion_max, elapsed);
	if (++motions % 128 == 0) {
		g_printerr("viewer-check GTK motion n=128 mean_us=%lld max_us=%lld\n",
			(long long)(motion_total / 128), (long long)motion_max);
		motion_total = motion_max = 0;
	}
}

// guest_size gives the guest the size of a screen and its place: spice-gtk itself
// would say place 0 for all, and the guest would order them by number whatever
// their order on the host. spice-gtk then sets them side by side, without gaps.
// The compositor keeps the screens of the host at scale 1: the size of a
// window is that of its place in pixels of the screen, which the guest
// receives, so that its picture shows pixel for pixel, sharp. Its size of
// text and icons stays its own, which the host never changes, whatever
// the guest (ARCHITECTURE.md 10.2).
static void guest_size(GtkWidget *widget, GtkAllocation *allocation, gpointer data) {
	int screen = GPOINTER_TO_INT(data);
	if (main_channel) {
		if (trace_display && reports < 64 && (requested_width[screen] != allocation->width ||
				requested_height[screen] != allocation->height)) {
			requested_width[screen] = allocation->width;
			requested_height[screen] = allocation->height;
			g_printerr("viewer-check screen=%d requested=%dx%d\n", screen, allocation->width, allocation->height);
			reports++;
		}
		spice_main_channel_update_display(main_channel, screen, screen_x[screen], 0, allocation->width, allocation->height, TRUE);
	}
}

static void wheel_stop(void);

// screen_window shows one screen of the guest, which follows its size. QEMU
// gives each screen of a virtio-gpu, and each video card of Windows, its own
// display channel. The screen of the captive portal takes the place of its
// waiting message.
static void screen_window(SpiceSession *session, int screen) {
	SpiceDisplay *display = spice_display_new(session, screen);
	if (banner) {
		// The screen of the portal keeps its size: the window scales it.
		g_object_set(display, "resize-guest", FALSE, "scaling", TRUE, "grab-mouse", FALSE, NULL);
		// The screen sits inside the frame, below its rounded corners.
		gtk_widget_set_margin_start(GTK_WIDGET(display), px(6));
		gtk_widget_set_margin_end(GTK_WIDGET(display), px(6));
		gtk_widget_set_margin_bottom(GTK_WIDGET(display), px(6));
		gtk_stack_add_named(GTK_STACK(portal_stack), GTK_WIDGET(display), "screen");
		gtk_widget_show(GTK_WIDGET(display));
		wheel_stop();
		gtk_stack_set_visible_child_name(GTK_STACK(portal_stack), "screen");
		return;
	}
	GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
	char *title = g_strdup_printf("Osixia Atoll · %s · %d", environment, screen + 1);
	gtk_window_set_title(GTK_WINDOW(window), title);
	g_free(title);
	gtk_window_set_decorated(GTK_WINDOW(window), FALSE);
	// Black until the screen of the VM shows, never the white of the theme.
	gtk_style_context_add_class(gtk_widget_get_style_context(window), "osixia-atoll-vm");
	gtk_window_set_default_size(GTK_WINDOW(window), 1280, 720);
	g_object_set(display, "resize-guest", FALSE, "scaling", TRUE, "grab-mouse", FALSE, NULL);
	if (trace_display) {
		g_signal_connect(display, "draw", G_CALLBACK(trace_draw), GINT_TO_POINTER(screen));
		g_signal_connect(display, "event", G_CALLBACK(trace_event), NULL);
		g_signal_connect(display, "event-after", G_CALLBACK(trace_after), NULL);
	}
	g_signal_connect(display, "size-allocate", G_CALLBACK(guest_size), GINT_TO_POINTER(screen));
	if (main_channel) {
		spice_main_channel_update_display_enabled(main_channel, screen, TRUE, TRUE);
	}
	gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(display));
	g_signal_connect(window, "delete-event", G_CALLBACK(keep_open), NULL);
	gtk_widget_show_all(window);
	if (screenshot_path && screen == 0) {
		g_timeout_add_seconds(5, save_screenshot, display);
	}
}

// The waiting wheel of the portal window, drawn here: GtkSpinner is an image
// of the theme, which gdk-pixbuf decodes in another program (confine.go).
// It turns, one turn a second, only while it shows and waits; still when
// the settings of GTK turn the animations off.
#define WHEEL_STEPS 20
static guint wheel_timer;
static int wheel_step;

static gboolean wheel_draw(GtkWidget *widget, cairo_t *cr, gpointer data) {
	double width = gtk_widget_get_allocated_width(widget), height = gtk_widget_get_allocated_height(widget);
	double start = wheel_step * 2 * G_PI / WHEEL_STEPS - G_PI / 2, line = px(3), radius = (MIN(width, height) - line) / 2;
	GtkStyleContext *style = gtk_widget_get_style_context(widget);
	GdkRGBA color;
	gtk_style_context_get_color(style, gtk_style_context_get_state(style), &color);
	gdk_cairo_set_source_rgba(cr, &color);
	cairo_set_line_width(cr, line);
	cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
	cairo_arc(cr, width / 2, height / 2, radius, start, start + 1.5 * G_PI);
	cairo_stroke(cr);
	return FALSE;
}

static gboolean wheel_turn(gpointer widget) {
	wheel_step = (wheel_step + 1) % WHEEL_STEPS;
	gtk_widget_queue_draw(GTK_WIDGET(widget));
	return G_SOURCE_CONTINUE;
}

static void wheel_stop(void) {
	if (wheel_timer) {
		g_source_remove(wheel_timer);
		wheel_timer = 0;
	}
}

static void wheel_shown(GtkWidget *widget, gpointer data) {
	gboolean animated = TRUE;
	g_object_get(gtk_widget_get_settings(widget), "gtk-enable-animations", &animated, NULL);
	if (animated && !wheel_timer) {
		wheel_timer = g_timeout_add(1000 / WHEEL_STEPS, wheel_turn, widget);
	}
}

static void wheel_hidden(GtkWidget *widget, gpointer data) {
	wheel_stop();
}

static GtkWidget *wheel_new(void) {
	GtkWidget *wheel = gtk_drawing_area_new();
	gtk_widget_set_size_request(wheel, px(32), px(32));
	gtk_widget_set_halign(wheel, GTK_ALIGN_CENTER);
	g_signal_connect(wheel, "draw", G_CALLBACK(wheel_draw), NULL);
	g_signal_connect(wheel, "map", G_CALLBACK(wheel_shown), NULL);
	g_signal_connect(wheel, "unmap", G_CALLBACK(wheel_hidden), NULL);
	return wheel;
}

// portal_window shows the captive portal window at once, before the VM is
// ready: its banner, and in place of the page a message, until the screen of
// the VM takes its place.
static void portal_window(void) {
	GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
	gtk_window_set_title(GTK_WINDOW(window), portal_title);
	gtk_window_set_decorated(GTK_WINDOW(window), FALSE);
	// The window is transparent around its rounded frame.
	portal_style();
	GdkVisual *visual = gdk_screen_get_rgba_visual(gtk_widget_get_screen(window));
	if (visual) {
		gtk_widget_set_visual(window, visual);
	}
	gtk_widget_set_app_paintable(window, TRUE);
	gtk_style_context_add_class(gtk_widget_get_style_context(window), "osixia-atoll-portal");
	// The window sees the keys before the screen of the VM.
	g_signal_connect(window, "key-press-event", G_CALLBACK(portal_key), NULL);
	g_signal_connect(window, "key-release-event", G_CALLBACK(portal_key), NULL);
	gtk_window_set_default_size(GTK_WINDOW(window), portal_width, portal_height);
	GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
	gtk_style_context_add_class(gtk_widget_get_style_context(box), "osixia-atoll-frame");
	gtk_box_pack_start(GTK_BOX(box), banner_bar(), FALSE, FALSE, 0);
	GtkWidget *waiting = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
	gtk_style_context_add_class(gtk_widget_get_style_context(waiting), "osixia-atoll-waiting");
	gtk_widget_set_valign(waiting, GTK_ALIGN_CENTER);
	gtk_box_pack_start(GTK_BOX(waiting), wheel_new(), FALSE, FALSE, 0);
	gtk_box_pack_start(GTK_BOX(waiting), gtk_label_new("Ouverture de la page de connexion…"), FALSE, FALSE, 0);
	portal_stack = gtk_stack_new();
	gtk_stack_set_transition_type(GTK_STACK(portal_stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
	gtk_stack_add_named(GTK_STACK(portal_stack), waiting, "waiting");
	gtk_box_pack_start(GTK_BOX(box), portal_stack, TRUE, TRUE, 0);
	gtk_container_add(GTK_CONTAINER(window), box);
	g_signal_connect(window, "delete-event", G_CALLBACK(keep_open), NULL);
	gtk_widget_show_all(window);
}

static gboolean connect_vm(gpointer data);

// channel_open_fd gives a channel its connection, handed over by osixia-atoll-agent.
static void channel_open_fd(SpiceChannel *channel, gint with_tls, gpointer data) {
	int lifeline;
	int fd = handoff_fd(&lifeline);
	if (fd >= 0) {
		// A channel connected again releases its previous connection.
		g_object_set_data_full(G_OBJECT(channel), "osixia-atoll-lifeline", GINT_TO_POINTER(lifeline + 1), close_lifeline);
		if (spice_channel_open_fd(channel, fd)) {
			return;
		}
		close(fd);
	}
	// The captive portal VM is restored while its window waits, as below.
	if (banner && !connected && attempts < 150) {
		g_timeout_add(200, connect_vm, NULL);
		return;
	}
	g_printerr("osixia-atoll-viewer: the display of the VM was refused\n");
	gtk_main_quit();
}

static void channel_event(SpiceChannel *channel, SpiceChannelEvent event, gpointer data) {
	switch (event) {
	case SPICE_CHANNEL_OPENED:
		connected = TRUE;
		break;
	case SPICE_CHANNEL_ERROR_CONNECT:
		// The captive portal VM is restored while its window waits: the
		// connection is tried again for a while.
		if (banner && !connected && attempts < 150) {
			g_timeout_add(200, connect_vm, NULL);
			break;
		}
		// fallthrough
	case SPICE_CHANNEL_CLOSED:
	case SPICE_CHANNEL_ERROR_TLS:
	case SPICE_CHANNEL_ERROR_LINK:
	case SPICE_CHANNEL_ERROR_AUTH:
	case SPICE_CHANNEL_ERROR_IO:
		g_printerr("osixia-atoll-viewer: connection to the VM ended (%d)\n", event);
		gtk_main_quit();
		break;
	default:
		break;
	}
}

// send_screens gives the guest its screens again, a moment after one has come
// on: Windows turning on a new screen by itself keeps it at the wrong size and
// place until told. An agent with nothing to change ignores it, so it settles.
static gboolean screens_pending;

static gboolean send_screens(gpointer data) {
	screens_pending = FALSE;
	// A display can already show the boot screen before the guest agent
	// connects. Only repeat the configuration once it can receive it.
	gboolean connected = FALSE;
	if (main_channel) g_object_get(main_channel, "agent-connected", &connected, NULL);
	if (connected) {
		spice_main_channel_send_monitor_config(main_channel);
	}
	return G_SOURCE_REMOVE;
}

static void screen_marked(SpiceChannel *channel, gint mark, gpointer data) {
	if (mark && !screens_pending) {
		screens_pending = TRUE;
		g_timeout_add_seconds(1, send_screens, NULL);
	}
}

// channel_new shows a screen when its display channel appears. The screens of
// the VM beyond those shown are turned off in the guest: spice-gtk sends the
// sizes of the screens to the guest only once each one is on or off.
static void channel_new(SpiceSession *session, SpiceChannel *channel, gpointer data) {
	int id;
	g_object_get(channel, "channel-id", &id, NULL);
	if (handoff_path) {
		g_signal_connect(channel, "open-fd", G_CALLBACK(channel_open_fd), NULL);
	}
	if (SPICE_IS_MAIN_CHANNEL(channel)) {
		g_signal_connect(channel, "channel-event", G_CALLBACK(channel_event), NULL);
		main_channel = SPICE_MAIN_CHANNEL(channel);
		if (trace_display) {
			g_signal_connect(channel, "main-mouse-update", G_CALLBACK(trace_main), NULL);
			g_signal_connect(channel, "main-agent-update", G_CALLBACK(trace_main), NULL);
		}
		if (!banner) atoll_clipboard_setup(main_channel);
	} else if (SPICE_IS_DISPLAY_CHANNEL(channel) && id >= 0 && id < screens) {
		if (trace_display) {
			g_signal_connect(channel, "display-invalidate", G_CALLBACK(trace_update), GINT_TO_POINTER(id));
			g_signal_connect(channel, "display-primary-create", G_CALLBACK(trace_surface), GINT_TO_POINTER(id));
		}
		screen_window(session, id);
		if (screens > 1) {
			g_signal_connect(channel, "display-mark", G_CALLBACK(screen_marked), NULL);
		}
	} else if (SPICE_IS_DISPLAY_CHANNEL(channel) && main_channel) {
		spice_main_channel_update_display_enabled(main_channel, id, FALSE, TRUE);
	}
}

static int run(const char *uri, const char *handoff, const char *id, const char *name, int count, const char *warning, const char *title, int width, int height, double size) {
	environment = name;
	zoom = size;
	screens = count;
	banner = warning[0] ? warning : NULL;
	portal_title = title;
	portal_width = width;
	portal_height = height;
	vm_uri = uri;
	handoff_path = handoff[0] ? handoff : NULL;
	// The Wayland application identifier, matched by the labwc rules.
	char *prgname = g_strdup_printf("osixia-atoll-vm-%s", id);
	g_set_prgname(prgname);
	g_free(prgname);
	gtk_init(NULL, NULL);
	if (banner) {
		portal_window();
	} else {
		GtkCssProvider *css = gtk_css_provider_new();
		gtk_css_provider_load_from_data(css, "window.osixia-atoll-vm { background: #000000; }", -1, NULL);
		gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
			GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
	}
	connect_vm(NULL);
	gtk_main();
	return 0;
}

// connect_vm opens a new SPICE session to the VM; an attempt that fails
// before the first connection leaves its session behind.
static gboolean connect_vm(gpointer data) {
	attempts++;
	main_channel = NULL;
	SpiceSession *session = spice_session_new();
	g_object_set(session, "enable-usbredir", FALSE, "enable-audio", FALSE, "enable-smartcard", FALSE, NULL);
	if (!handoff_path) {
		g_object_set(session, "uri", vm_uri, NULL);
	} else {
		// spice-gtk offers SPICE GL only on a local socket, which it reads
		// here: the channels still take their connection from osixia-atoll-agent.
		g_object_set(session, "unix-path", handoff_path, NULL);
	}
	g_signal_connect(session, "channel-new", G_CALLBACK(channel_new), NULL);
 // Our explicit clipboard handlers must precede SpiceGtkSession's default
 // handlers, whose handled return otherwise consumes clipboard signals.
 g_object_set(spice_gtk_session_get(session), "auto-clipboard", FALSE, NULL);
	if (handoff_path ? !spice_session_open_fd(session, -1) : !spice_session_connect(session)) {
		g_printerr("osixia-atoll-viewer: cannot connect to the VM\n");
		gtk_main_quit();
	}
	return G_SOURCE_REMOVE;
}
*/
import "C"

import (
	"context"
	"errors"
	"flag"
	"github.com/osixia/atoll/contracts/clipboard"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"
)

// Set only for a diagnostic build with -ldflags "-X main.displayDiagnostics=1".
var displayDiagnostics string

func main() {
	uri := flag.String("uri", "", "spice+unix:// socket of the VM")
	handoffSocket := flag.String("handoff", "", "socket of osixia-atoll-agent that hands over each SPICE channel of the VM, instead of --uri")
	id := flag.String("id", "", "identifier of the environment, which names its windows for the labwc rules")
	environment := flag.String("environment", "", "name of the environment")
	screens := flag.Int("screens", 1, "screens of the VM to show")
	notifyScreens := flag.Bool("notify-screens", false, "signal the first SPICE agent connection on standard output")
	screenX := flag.String("screen-x", "", "place of each screen from the left on the host, separated by commas; by default in the order of the screens")
	banner := flag.String("banner", "", "warning of the captive portal VM, above its single screen")
	title := flag.String("title", "", "title of the captive portal window")
	width := flag.Int("width", 1280, "width of the captive portal window")
	height := flag.Int("height", 840, "height of the captive portal window")
	screenshot := flag.String("screenshot", "", "development: save the first screen of the VM in this PNG file a few seconds after it shows, then end; under its AppArmor profile, only /tmp/osixia-atoll-viewer-*.png")
	size := flag.Float64("zoom", 1, "size of the screen of the captive portal window, from 1 to 2: its banner and its frame take it")
	flag.Parse()
	portal := *banner != ""
	// spice-gtk otherwise lets this inherited variable override its limit.
	_ = os.Unsetenv("SPICE_MAX_CLIPBOARD")
	if flag.NArg() != 0 || (*uri == "") == (*handoffSocket == "") || *uri != "" && !strings.HasPrefix(*uri, "spice+unix://") || *handoffSocket != "" && !filepath.IsAbs(*handoffSocket) || *environment == "" || !validID(*id) || *screens < 1 || *screens > 16 ||
		portal && (*title == "" || *screens != 1 || *width < 320 || *height < 240) || !(*size >= 1 && *size <= 2) {
		log.Fatal("usage: osixia-atoll-viewer (--uri spice+unix://SOCKET | --handoff SOCKET) --id ID --environment NAME [--screens N] [--banner TEXT --title TITLE --width W --height H]")
	}
	// Confined before reading anything of the VM (confine.go). Only a
	// screenshot, in development, keeps the programs of gdk-pixbuf.
	if err := requireProfile(); err != nil {
		log.Fatal(err)
	}
	if err := reduceEnvironment(); err != nil {
		log.Fatal(err)
	}
	if err := confine(*screenshot != ""); err != nil {
		log.Fatal(err)
	}
	places, err := parsePlaces(*screenX, *screens)
	if err != nil {
		log.Fatal(err)
	}
	for i, x := range places {
		C.screen_x[i] = C.int(x)
	}
	cURI, cHandoff, cID, cEnvironment := C.CString(*uri), C.CString(*handoffSocket), C.CString(*id), C.CString(*environment)
	if !portal {
		if displayDiagnostics == "1" {
			C.trace_display = 1
		}
		if *notifyScreens && *screens > 1 {
			go func() {
				<-spiceAgentReady
				_, _ = os.Stdout.Write([]byte{1})
			}()
		}
		// The agent prepared a private directory for this session.
		// A stale socket makes startup fail closed; remove it only after proving
		// that no viewer still listens (the launcher normally ends the old one).
		go func() {
			if err := serveGuestClipboard(context.Background(), clipboard.Socket(*id), spiceAgentReady); err != nil {
				log.Printf("clipboard endpoint unavailable: %v", err)
			}
		}()
	}
	if *screenshot != "" {
		C.screenshot_path = C.CString(*screenshot)
	}
	cBanner, cTitle := C.CString(*banner), C.CString(*title)
	code := C.run(cURI, cHandoff, cID, cEnvironment, C.int(*screens), cBanner, cTitle, C.int(*width), C.int(*height), C.double(*size))

	for _, s := range []*C.char{cURI, cHandoff, cID, cEnvironment, cBanner, cTitle} {
		C.free(unsafe.Pointer(s))
	}
	os.Exit(int(code))
}

// validID accepts the identifiers of environments: lowercase letters, digits
// and dashes, as in a Wayland application identifier.
func validID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// parsePlaces reads the place of each screen, from the leftmost. Without a
// value, they follow their numbers.
func parsePlaces(value string, screens int) ([]int, error) {
	places := make([]int, screens)
	if value == "" {
		for i := range places {
			places[i] = i
		}
		return places, nil
	}
	fields := strings.Split(value, ",")
	if len(fields) != screens {
		return nil, errors.New("--screen-x: one place per screen")
	}
	lowest := 0
	for i, field := range fields {
		x, err := strconv.Atoi(field)
		if err != nil || x < -1<<20 || x > 1<<20 {
			return nil, errors.New("--screen-x: invalid place")
		}
		places[i] = x
		lowest = min(lowest, x)
	}
	for i := range places {
		places[i] -= lowest
	}
	return places, nil
}
