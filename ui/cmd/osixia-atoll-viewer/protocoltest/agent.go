package protocoltest

import "C"

// clipboardAgentConnected stands for the function the viewer exports to
// clipboard.c, told when the clipboard agent of the guest connects; the
// tests simulate the signals, not the publication of the listener.
//
//export clipboardAgentConnected
func clipboardAgentConnected() {}
