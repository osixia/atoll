// Package speaker gives each islet its own PipeWire sink, present only while
// it may play: QEMU plays into it alone (a root rule forbids any fallback or
// move, capture/90-osixia-atoll-capture.conf), and a loopback of this process carries it to
// the speakers the person chose. Without the right, there is no sink and no
// link: nothing of the islet reaches the speakers, whatever the guest does
// with its volume. No polling: Set is called on each change of right and of
// the audio graph.
package speaker

/*
#cgo pkg-config: libpipewire-0.3
#include <pipewire/pipewire.h>
#include <pipewire/impl.h>
#include <stdlib.h>
#include <string.h>

struct atoll_speakers {
 struct pw_thread_loop *loop;
 struct pw_context *context;
};
struct atoll_gate {
 struct atoll_speakers *s;
 struct pw_impl_module *module;
 struct spa_hook listener;
};
// The loopback gone by itself (PipeWire restarted, its streams failed),
// its gate is dead: the next Set loads it again, never a stale pointer.
static void spk_destroyed(void *data) {
 struct atoll_gate *g = data;
 spa_hook_remove(&g->listener);
 g->module = NULL;
}
static const struct pw_impl_module_events spk_events = {
 PW_VERSION_IMPL_MODULE_EVENTS, .destroy = spk_destroyed,
};
static void spk_free(struct atoll_speakers *s) {
 if (!s) return;
 if (s->loop) pw_thread_loop_stop(s->loop);
 if (s->context) pw_context_destroy(s->context);
 if (s->loop) pw_thread_loop_destroy(s->loop);
 free(s);
}
static struct atoll_speakers *spk_new(void) {
 struct atoll_speakers *s = calloc(1, sizeof(*s));
 if (!s) return NULL;
 s->loop = pw_thread_loop_new("osixia-atoll-speakers", NULL);
 if (!s->loop) goto fail;
 s->context = pw_context_new(pw_thread_loop_get_loop(s->loop), NULL, 0);
 if (!s->context) goto fail;
 if (pw_thread_loop_start(s->loop) < 0) goto fail;
 return s;
fail: spk_free(s); return NULL;
}
static struct atoll_gate *spk_open(struct atoll_speakers *s, const char *args) {
 struct atoll_gate *g = calloc(1, sizeof(*g));
 if (!g) return NULL;
 g->s = s;
 pw_thread_loop_lock(s->loop);
 g->module = pw_context_load_module(s->context, "libpipewire-module-loopback", args, NULL);
 if (g->module) pw_impl_module_add_listener(g->module, &g->listener, &spk_events, g);
 pw_thread_loop_unlock(s->loop);
 if (!g->module) { free(g); return NULL; }
 return g;
}
static int spk_alive(struct atoll_gate *g) {
 pw_thread_loop_lock(g->s->loop); int alive = g->module != NULL; pw_thread_loop_unlock(g->s->loop); return alive;
}
// Destroying the module removes the sink and its links at once.
static void spk_close(struct atoll_gate *g) {
 pw_thread_loop_lock(g->s->loop);
 if (g->module) pw_impl_module_destroy(g->module);
 pw_thread_loop_unlock(g->s->loop);
 free(g);
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"unsafe"
)

// Prefix names the sink of an islet, which QEMU targets; StreamPrefix its
// stream, which the root rule pins to it.
const (
	Prefix       = "osixia-atoll-speaker-"
	StreamPrefix = "osixia-atoll-vm-speaker-"
)

// Gates holds the sinks of the islets allowed to play.
type Gates struct {
	mu    sync.Mutex
	ptr   *C.struct_atoll_speakers
	gates map[string]*C.struct_atoll_gate
	err   string
}

var initPipeWire sync.Once

func valid(id string) bool {
	return id != "" && len(id) <= 64 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

// Set leaves a sink exactly to the islets of allowed: those no longer in it
// lose theirs at once, before Set returns; a dead one is opened again.
// ready false (no usable audio graph) closes every sink.
func (g *Gates) Set(allowed map[string]bool, ready bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, gate := range g.gates {
		if !ready || !allowed[id] || C.spk_alive(gate) == 0 {
			C.spk_close(gate)
			delete(g.gates, id)
		}
	}
	if !ready {
		return nil
	}
	var errs []error
	for id, on := range allowed {
		if !on || g.gates[id] != nil {
			continue
		}
		if !valid(id) {
			errs = append(errs, errors.New("Nom d’îlot invalide pour le son."))
			continue
		}
		if len(g.gates) >= 16 {
			errs = append(errs, errors.New("Trop d’îlots ont le son."))
			break
		}
		if g.ptr == nil {
			initPipeWire.Do(func() { C.pw_init(nil, nil) })
			if g.ptr = C.spk_new(); g.ptr == nil {
				return errors.New("Le son des îlots n’a pas pu être préparé.")
			}
			g.gates = map[string]*C.struct_atoll_gate{}
		}
		args := C.CString(loopbackArgs(id))
		gate := C.spk_open(g.ptr, args)
		C.free(unsafe.Pointer(args))
		if gate == nil {
			errs = append(errs, errors.New("Le son d’un îlot n’a pas pu être branché."))
			continue
		}
		g.gates[id] = gate
	}
	err := errors.Join(errs...)
	g.err = ""
	if err != nil {
		g.err = err.Error()
	}
	return err
}

// Error is the last failure to open a sink, empty after a full Set.
func (g *Gates) Error() string { g.mu.Lock(); defer g.mu.Unlock(); return g.err }

// Close removes every sink: no islet plays without this process.
func (g *Gates) Close() {
	_ = g.Set(nil, false)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ptr != nil {
		C.spk_free(g.ptr)
		g.ptr = nil
	}
}

// loopbackArgs are fixed, validated options, encoded as JSON, never text
// from the islet. The sink ranks last so it never becomes the default; the
// playback follows the speakers chosen by the person, Bluetooth included.
func loopbackArgs(id string) string {
	args := map[string]any{
		"node.description": "Osixia Atoll",
		"audio.channels":   2,
		"audio.position":   []string{"FL", "FR"},
		"capture.props": map[string]any{
			"node.name": Prefix + id, "media.class": "Audio/Sink", "node.virtual": true,
			"priority.session": -10000, "priority.driver": -10000,
		},
		"playback.props": map[string]any{
			"node.name": Prefix + id + "-output", "node.description": "Osixia Atoll",
		},
	}
	b, _ := json.Marshal(args)
	return string(b)
}
