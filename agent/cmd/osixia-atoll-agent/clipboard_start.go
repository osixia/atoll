package main

import (
	"context"
	"github.com/osixia/atoll/agent/internal/clipboardrelay"
	"net"
	"os"
)

func startClipboardRelay(ctx context.Context, source *net.UnixConn) (*clipboardWorker, error) {
	return startClipboardMode(ctx, source, "clipboard")
}
func startClipboardMode(ctx context.Context, source *net.UnixConn, mode string) (*clipboardWorker, error) {
	f, err := source.File()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	control, peer, err := clipboardrelay.Pair()
	if err != nil {
		return nil, err
	}
	defer peer.Close()
	kill, err := startRelayUnit(ctx, []string{"/osixia-atoll-file-relay", "--" + mode}, []*os.File{f, peer})
	if err != nil {
		control.Close()
		return nil, err
	}
	return &clipboardWorker{control: control, kill: kill}, nil
}
