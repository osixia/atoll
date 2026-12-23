package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// Why a tunnel of IKEv2 failed, as charon tells it by its plugin
// error-notify (strongSwan, src/libcharon/plugins/error_notify), rather
// than by the English of its journal: on its Unix socket, to each client,
// one message per alert, of a fixed size, never read back (struct
// error_notify_msg_t, error_notify_msg.h, packed): a type of 32 bits, in
// the order of the network, then four strings, each ended by NUL in its
// field, charon having zeroed the message: a description (384 bytes), the
// name of the connection (64), the identity of the server (256), its
// address (60). The message has no version: its size and its types are
// checked. What it carries comes partly from what charon read on the
// Internet: only the type and the name are used, the name that of a
// tunnel.

const (
	notifySocket = charonDir + "/charon.enfy"
	// notifySize is the size of a message: 4 + 384 + 64 + 256 + 60.
	notifySize = 768
	// notifyLastType is the last type strongSwan 6.0 knows
	// (ERROR_NOTIFY_CERT_POLICY_VIOLATION); one beyond is of a format this
	// agent does not know.
	notifyLastType = 32
)

// The types of messages that tell why a tunnel failed, of
// error_notify_msg.h.
const (
	notifyLocalAuthFailed       = 2  // our authentication failed, or the server refused it
	notifyPeerAuthFailed        = 3  // the server did not prove it is the one expected
	notifyRetransmitSendTimeout = 6  // no answer to a request, all retransmits sent
	notifyHalfOpenTimeout       = 7  // a connection not established in time
	notifyProposalMismatchIKE   = 8  // no algorithms in common for the connection
	notifyProposalMismatchChild = 9  // nor for its traffic
	notifyPeerInitUnreachable   = 24 // no answer to the first message
)

// notifyFailures are the failures the types of messages tell, the others
// telling none of the causes this agent reports.
var notifyFailures = map[uint32]vpnvmv1.TunnelFailure{
	// Our account (EAP) refused, and a refusal of the server
	// (AUTHENTICATION_FAILED), are both this one: charon does not tell
	// them apart.
	notifyLocalAuthFailed:       vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED,
	notifyPeerAuthFailed:        vpnvmv1.TunnelFailure_TUNNEL_FAILURE_SERVER_UNTRUSTED,
	notifyProposalMismatchIKE:   vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS,
	notifyProposalMismatchChild: vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS,
	notifyRetransmitSendTimeout: vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
	notifyHalfOpenTimeout:       vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
	notifyPeerInitUnreachable:   vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER,
}

// notifyString is the string of a field: up to its NUL, which it must have.
func notifyString(field []byte) (string, error) {
	n := bytes.IndexByte(field, 0)
	if n < 0 {
		return "", errors.New("error-notify: string without its end")
	}
	return string(field[:n]), nil
}

// notifyFailure reads a message: the tunnel and its failure, ok if it tells
// one; an error if it is not of the format known.
func notifyFailure(m *[notifySize]byte) (string, vpnvmv1.TunnelFailure, bool, error) {
	kind := binary.BigEndian.Uint32(m[0:4])
	if kind == 0 || kind > notifyLastType {
		return "", 0, false, fmt.Errorf("error-notify: type %d", kind)
	}
	// Every string ends in its field, even those not used.
	var name string
	for i, field := range [][]byte{m[4:388], m[388:452], m[452:708], m[708:768]} {
		s, err := notifyString(field)
		if err != nil {
			return "", 0, false, err
		}
		if i == 1 {
			name = s
		}
	}
	f, ok := notifyFailures[kind]
	if !ok || len(name) < 2 || name[0] != 't' || !vpnvm.ValidID(name[1:]) {
		return "", 0, false, nil
	}
	return name[1:], f, true, nil
}

// readNotify tells failed the failures of the messages read on r, until it
// ends or a message is not of the format known.
func readNotify(r io.Reader, failed func(string, vpnvmv1.TunnelFailure)) error {
	var m [notifySize]byte
	for {
		if _, err := io.ReadFull(r, m[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		id, f, ok, err := notifyFailure(&m)
		if err != nil {
			return err
		}
		if ok {
			log.Printf("IKEv2: tunnel %s: %s", id, f)
			failed(id, f)
		}
	}
}

// watchNotify reads the messages of charon on conn, its subscription, until
// charon or this agent closes it. Read at once, as they come: charon waits
// for each to be written.
func (t *tunnels) watchNotify(conn net.Conn) {
	defer conn.Close()
	if err := readNotify(conn, t.setFailure); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("charon: error-notify: %v", err)
	}
}
