package main

/*
#include "clipboard.h"
*/
import "C"

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/osixia/atoll/contracts/clipboard"
)

type clipResult struct {
	text []byte
	ok   bool
}

var clipMu sync.Mutex
var clipWait = map[uint64]chan clipResult{}
var clipSequence atomic.Uint64
var clipboardReady = make(chan struct{})
var clipboardReadyOnce sync.Once

//export clipboardAgentConnected
func clipboardAgentConnected() {
	clipboardReadyOnce.Do(func() { close(clipboardReady) })
}

// Do not publish a listener while the new viewer still connects to the
// guest's clipboard agent. osixia-atoll-agent already bounds its wait for this socket.
// After startup the C handlers still reject a disconnected agent immediately.
func serveGuestClipboard(ctx context.Context, path string, ready <-chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ready:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return clipboard.Serve(ctx, path, guestClipboard{})
}

//export clipboardResult
func clipboardResult(id C.ulonglong, text unsafe.Pointer, size C.int, ok C.int) {
	clipMu.Lock()
	defer clipMu.Unlock()
	ch := clipWait[uint64(id)]
	if ch == nil {
		return
	}
	result := clipResult{ok: ok != 0}
	if result.ok && size > 0 && size <= 65536 {
		result.text = C.GoBytes(text, size)
	}
	select {
	case ch <- result:
	default:
		clear(result.text)
	}
}

type guestClipboard struct{}

func (guestClipboard) operation(ctx context.Context, text []byte, read bool) ([]byte, error) {
	id := clipSequence.Add(1)
	ch := make(chan clipResult, 1)
	clipMu.Lock()
	clipWait[id] = ch
	clipMu.Unlock()
	defer func() {
		clipMu.Lock()
		delete(clipWait, id)
		select {
		case r := <-ch:
			clear(r.text)
		default:
		}
		clipMu.Unlock()
	}()
	var ptr unsafe.Pointer
	if len(text) > 0 {
		ptr = unsafe.Pointer(&text[0])
	}
	reading := 0
	if read {
		reading = 1
	}
	C.atoll_clipboard_start(C.ulonglong(id), ptr, C.int(len(text)), C.int(reading))
	success := false
	defer func() {
		if !success {
			C.atoll_clipboard_cancel(C.ulonglong(id))
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if !r.ok {
			return nil, errors.New("guest clipboard unavailable")
		}
		if !read {
			success = true
			context.AfterFunc(ctx, func() { C.atoll_clipboard_cancel(C.ulonglong(id)) })
		}
		return r.text, nil
	}
}
func (b guestClipboard) Read(ctx context.Context) ([]byte, error) { return b.operation(ctx, nil, true) }
func (b guestClipboard) Write(ctx context.Context, text []byte) error {
	_, err := b.operation(ctx, text, false)
	return err
}
