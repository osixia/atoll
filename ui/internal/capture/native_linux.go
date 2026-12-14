// Package capture exposes host-controlled microphone sources to QEMU. Guest
// volume controls affect only its downstream stream, never this capture gate.
package capture

/*
#cgo pkg-config: libpipewire-0.3
#include <pipewire/pipewire.h>
#include <pipewire/impl.h>
#include <spa/param/audio/format-utils.h>
#include <spa/utils/result.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CAP_BYTES 32768
struct atoll_capture {
 struct pw_thread_loop *loop;
 struct pw_context *context;
 struct pw_core *core;
 struct spa_hook core_listener;
 struct pw_stream *source, *input;
 struct pw_impl_module *voice;
 struct spa_hook voice_listener;
 struct spa_hook source_listener, input_listener;
 unsigned char ring[CAP_BYTES];
 size_t used, read;
 uint64_t expires;
 int allowed, error, synced, pending;
 char *target;
};
static uint64_t cap_now(void) {
 struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
 return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int cap_open(struct atoll_capture *c) {
 return c->allowed && !c->error && cap_now() < c->expires;
}
static void cap_read(struct atoll_capture *c, void *dest, size_t size) {
 memset(dest, 0, size);
 if (cap_open(c)) {
  size_t take = SPA_MIN(size, c->used);
  size_t first = SPA_MIN(take, CAP_BYTES - c->read);
  memcpy(dest, c->ring + c->read, first);
  memcpy((unsigned char *)dest + first, c->ring, take - first);
  c->read = (c->read + take) % CAP_BYTES; c->used -= take;
 } else {
  memset(c->ring, 0, CAP_BYTES); c->used = c->read = 0;
 }
}
static int cap_selftest(void) {
 struct atoll_capture c = {0}; unsigned char out[64];
 memset(c.ring, 42, CAP_BYTES); c.used = CAP_BYTES; c.allowed = 1; c.expires = cap_now() + 1000;
 cap_read(&c, out, sizeof(out));
 for (size_t i=0; i<sizeof(out); i++) if (out[i]!=42) return 1;
 c.expires = 0; cap_read(&c, out, sizeof(out));
 for (size_t i=0; i<sizeof(out); i++) if (out[i]!=0) return 2;
 for (size_t i=0; i<CAP_BYTES; i++) if (c.ring[i]!=0) return 3;
 if (c.used || c.read) return 4;
 memset(c.ring, 42, CAP_BYTES); c.used = CAP_BYTES; c.allowed = 0; c.expires = cap_now()+1000;
 cap_read(&c,out,sizeof(out));
 for (size_t i=0;i<sizeof(out);i++) if(out[i]!=0) return 5;
 return c.used ? 6 : 0;
}
static void cap_input_process(void *data) {
 struct atoll_capture *c = data;
 struct pw_buffer *b = pw_stream_dequeue_buffer(c->input);
 if (!b) return;
 struct spa_buffer *buf = b->buffer;
 if (buf->n_datas > 0 && buf->datas[0].data && buf->datas[0].chunk && cap_open(c)) {
  struct spa_data *d = &buf->datas[0];
  uint32_t off = SPA_MIN(d->chunk->offset, d->maxsize);
  uint32_t size = SPA_MIN(d->chunk->size, d->maxsize - off) & ~1u;
  const unsigned char *p = (unsigned char *)d->data + off;
  // Drop old samples rather than retain a backlog of private sound.
  if (size > CAP_BYTES) { p += size - CAP_BYTES; size = CAP_BYTES; }
  if (size > CAP_BYTES - c->used) { c->used = 0; c->read = 0; }
  size_t write = (c->read + c->used) % CAP_BYTES;
  size_t first = SPA_MIN(size, CAP_BYTES - write);
  memcpy(c->ring + write, p, first);
  memcpy(c->ring, p + first, size - first);
  c->used += size;
 }
 pw_stream_queue_buffer(c->input, b);
}
static void cap_source_process(void *data) {
 struct atoll_capture *c = data;
 struct pw_buffer *b = pw_stream_dequeue_buffer(c->source);
 if (!b) return;
 struct spa_buffer *buf = b->buffer;
 if (buf->n_datas == 0 || !buf->datas[0].data || !buf->datas[0].chunk) {
  pw_stream_queue_buffer(c->source, b); return;
 }
 struct spa_data *d = &buf->datas[0];
 size_t size = (b->requested ? SPA_MIN(b->requested, (uint64_t)d->maxsize / 2) * 2 : SPA_MIN(2048u, d->maxsize)) & ~(size_t)1;
 cap_read(c, d->data, size);
 d->chunk->offset = 0; d->chunk->stride = 2; d->chunk->size = size;
 pw_stream_queue_buffer(c->source, b);
}
static const struct pw_stream_events cap_source_events = {
 PW_VERSION_STREAM_EVENTS, .process = cap_source_process,
};
static const struct pw_stream_events cap_input_events = {
 PW_VERSION_STREAM_EVENTS, .process = cap_input_process,
};
static void cap_done(void *data, uint32_t id, int seq) {
 struct atoll_capture *c = data;
 if (id == PW_ID_CORE && seq == c->pending) c->synced = 1;
 pw_thread_loop_signal(c->loop, false);
}
static void cap_error(void *data, uint32_t id, int seq, int res, const char *message) {
 struct atoll_capture *c = data;
 c->error = res ? res : -EIO; c->allowed = 0;
 pw_thread_loop_signal(c->loop, false);
}
static const struct pw_core_events cap_core_events = {
 PW_VERSION_CORE_EVENTS, .done = cap_done, .error = cap_error,
};
static void cap_voice_destroyed(void *data) {
 struct atoll_capture *c = data;
 c->voice = NULL; c->allowed = 0;
 memset(c->ring, 0, CAP_BYTES); c->used = c->read = 0;
 spa_hook_remove(&c->voice_listener);
}
static const struct pw_impl_module_events cap_voice_events = {
 PW_VERSION_IMPL_MODULE_EVENTS, .destroy = cap_voice_destroyed,
};
static int cap_connect(struct pw_stream *s, enum pw_direction direction, enum pw_stream_flags flags) {
 unsigned char buffer[1024]; struct spa_pod_builder b = SPA_POD_BUILDER_INIT(buffer, sizeof(buffer));
 const struct spa_pod *params[1];
 struct spa_audio_info_raw info = { .format = SPA_AUDIO_FORMAT_S16_LE, .rate = 48000, .channels = 1, .position = { SPA_AUDIO_CHANNEL_MONO } };
 params[0] = spa_format_audio_raw_build(&b, SPA_PARAM_EnumFormat, &info);
 return pw_stream_connect(s, direction, PW_ID_ANY, flags | PW_STREAM_FLAG_MAP_BUFFERS, params, 1);
}
static void cap_free(struct atoll_capture *c) {
 if (!c) return;
 if (c->loop) pw_thread_loop_stop(c->loop);
 if (c->input) pw_stream_destroy(c->input);
 if (c->voice) pw_impl_module_destroy(c->voice);
 if (c->source) pw_stream_destroy(c->source);
 if (c->core) pw_core_disconnect(c->core);
 if (c->context) pw_context_destroy(c->context);
 if (c->loop) pw_thread_loop_destroy(c->loop);
 free(c->target); memset(c, 0, sizeof(*c)); free(c);
}
static struct atoll_capture *cap_new(const char *name) {
 struct atoll_capture *c = calloc(1, sizeof(*c));
 if (!c) return NULL;
 c->loop = pw_thread_loop_new("osixia-atoll-capture", NULL);
 if (!c->loop) goto fail;
 c->context = pw_context_new(pw_thread_loop_get_loop(c->loop), NULL, 0);
 if (!c->context) goto fail;
 c->core = pw_context_connect(c->context, NULL, 0);
 if (!c->core) goto fail;
 pw_core_add_listener(c->core, &c->core_listener, &cap_core_events, c);
 c->source = pw_stream_new(c->core, name, pw_properties_new(
  PW_KEY_MEDIA_TYPE, "Audio", PW_KEY_MEDIA_CATEGORY, "Capture",
  PW_KEY_MEDIA_CLASS, "Audio/Source", PW_KEY_NODE_NAME, name,
  PW_KEY_NODE_DESCRIPTION, "Osixia Atoll microphone gate",
  PW_KEY_NODE_VIRTUAL, "true", "priority.session", "-10000", NULL));
 if (!c->source) goto fail;
 pw_stream_add_listener(c->source, &c->source_listener, &cap_source_events, c);
 if (cap_connect(c->source, PW_DIRECTION_OUTPUT, 0) < 0) goto fail;
 if (pw_thread_loop_start(c->loop) < 0) goto fail;
 pw_thread_loop_lock(c->loop);
 c->pending = pw_core_sync(c->core, PW_ID_CORE, 0);
 for (int i = 0; i < 5 && !c->synced && !c->error; i++) pw_thread_loop_timed_wait(c->loop, 1);
 int ok = c->synced && !c->error;
 pw_thread_loop_unlock(c->loop);
 if (!ok) goto fail;
 return c;
fail: cap_free(c); return NULL;
}
static int cap_set(struct atoll_capture *c, int allow, const char *target, int lease_ms, const char *voice_args, const char *voice_source) {
 int result = 0;
 pw_thread_loop_lock(c->loop);
 if (cap_now() >= c->expires) { memset(c->ring, 0, CAP_BYTES); c->used = c->read = 0; }
 c->allowed = 0;
 int want_voice = voice_args && *voice_args;
 if (c->error) result = c->error;
 if (!allow || c->error || !target || !*target || (c->target && strcmp(c->target, target)) || (!!c->voice != want_voice)) {
  if (c->input) { pw_stream_destroy(c->input); c->input = NULL; }
  if (c->voice) { pw_impl_module_destroy(c->voice); c->voice = NULL; }
  memset(c->ring, 0, CAP_BYTES); c->used = c->read = 0;
 }
 if (allow && !c->error && target && *target) {
  if (!c->input) {
   free(c->target); c->target = strdup(target);
   if (want_voice) {
    if (c->voice) { pw_impl_module_destroy(c->voice); c->voice = NULL; }
    c->voice = pw_context_load_module(c->context, "libpipewire-module-echo-cancel", voice_args, NULL);
    if (!c->voice) { result = -EIO; goto done; }
    pw_impl_module_add_listener(c->voice, &c->voice_listener, &cap_voice_events, c);
   }
   c->input = pw_stream_new(c->core, "Osixia Atoll microphone feed", pw_properties_new(
    PW_KEY_MEDIA_TYPE, "Audio", PW_KEY_MEDIA_CATEGORY, "Capture",
    PW_KEY_MEDIA_CLASS, "Stream/Input/Audio", PW_KEY_NODE_NAME, "osixia-atoll-capture-feed",
    PW_KEY_TARGET_OBJECT, want_voice ? voice_source : target, "node.dont-fallback", "true", "node.dont-move", "true", "node.linger", "true", NULL));
   if (!c->input) { result = -ENOMEM; goto done; }
   pw_stream_add_listener(c->input, &c->input_listener, &cap_input_events, c);
   result = cap_connect(c->input, PW_DIRECTION_INPUT, PW_STREAM_FLAG_AUTOCONNECT);
   if (result < 0) { pw_stream_destroy(c->input); c->input = NULL; goto done; }
  }
  c->expires = cap_now() + SPA_MIN(lease_ms, 8000); c->allowed = 1;
 }
done:
 pw_thread_loop_unlock(c->loop); return result;
}
static int cap_voice_loaded(struct atoll_capture *c) {
 pw_thread_loop_lock(c->loop); int loaded = c->voice != NULL; pw_thread_loop_unlock(c->loop); return loaded;
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
	"unsafe"
)

var initPipeWire sync.Once

// Source always starts closed. Refresh grants a short lease from a current
// agent decision. Revocation and shutdown synchronously erase queued samples.
type Source struct {
	mu   sync.Mutex
	ptr  *C.struct_atoll_capture
	name string
}

func Open(name string) (*Source, error) {
	if !strings.HasPrefix(name, Prefix) || len(name) > 128 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return nil, errors.New("Nom de microphone protégé invalide.")
	}
	initPipeWire.Do(func() { C.pw_init(nil, nil) })
	n := C.CString(name)
	defer C.free(unsafe.Pointer(n))
	ptr := C.cap_new(n)
	if ptr == nil {
		return nil, errors.New("Le microphone protégé n’a pas pu être préparé.")
	}
	return &Source{ptr: ptr, name: name}, nil
}

// Refresh opens the gate for lease at most, or closes it.
func (s *Source) Refresh(allow bool, target string, lease time.Duration, voice ...bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ptr == nil {
		return errors.New("Le microphone protégé est fermé.")
	}
	t := C.CString(target)
	defer C.free(unsafe.Pointer(t))
	on := C.int(0)
	if allow {
		on = 1
	}
	args := ""
	if len(voice) > 0 && voice[0] {
		args = voiceArgs(s.name, target)
	}
	a := C.CString(args)
	defer C.free(unsafe.Pointer(a))
	v := C.CString(s.name + "-voice")
	defer C.free(unsafe.Pointer(v))
	if C.cap_set(s.ptr, on, t, C.int(lease.Milliseconds()), a, v) < 0 {
		return errors.New("Le microphone n’a pas pu être connecté.")
	}
	return nil
}

// Only fixed, validated options; names are encoded as JSON, never shell text.
func voiceArgs(name, target string) string {
	args := map[string]any{
		"library.name": "aec/libspa-aec-webrtc", "monitor.mode": true, "audio.rate": 48000, "audio.channels": 1,
		"aec.args":      map[string]bool{"webrtc.noise_suppression": false, "webrtc.high_pass_filter": true, "webrtc.gain_control": true, "webrtc.voice_detection": true, "webrtc.transient_suppression": false, "webrtc.mobile_mode": false},
		"capture.props": map[string]any{"node.name": name + "-voice-capture", "target.object": target, "node.dont-fallback": true, "node.dont-move": true, "node.linger": true},
		"source.props":  map[string]any{"node.name": name + "-voice", "node.description": "Osixia Atoll voice", "priority.session": -10000},
		"sink.props":    map[string]string{"node.name": name + "-voice-monitor"},
	}
	b, _ := json.Marshal(args)
	return string(b)
}

func (s *Source) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ptr != nil {
		C.cap_free(s.ptr)
		s.ptr = nil
	}
}

func nativeGateSelfTest() int { return int(C.cap_selftest()) }
func (s *Source) VoiceLoaded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ptr != nil && C.cap_voice_loaded(s.ptr) != 0
}
