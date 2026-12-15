// Package conntrack forgets the connections the kernel tracks for the
// address of an environment, in the firewall and VPN VMs (ARCHITECTURE.md
// 12.10, « Révocation lors du retrait »): once forgotten, an answer meant
// for the islet that had this address is no longer taken for an answer to
// the islet that receives it next, nor translated back to it.
//
// It speaks ctnetlink with the standard library, as package vpn reads the
// generation of nf_tables: the module nf_conntrack_netlink must be in the
// image of the VM (scripts/build-fwvm.sh, scripts/build-vpnvm.sh).
package conntrack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"
)

// Messages and attributes of ctnetlink (linux/netfilter/nfnetlink_conntrack.h).
const (
	subsys       = 1 // NFNL_SUBSYS_CTNETLINK
	msgNew       = 0 // IPCTNL_MSG_CT_NEW, each entry of a dump
	msgGet       = 1
	msgDelete    = 2
	ctaTupleOrig = 1
	ctaTupleRep  = 2
	ctaZone      = 18
	ctaTupleIP   = 1
	ctaIPv4Src   = 1
	ctaIPv4Dst   = 2
	nlmDumpIntr  = 0x10 // NLM_F_DUMP_INTR
	nlaTypeMask  = 0x3fff
	nfgenLen     = 4
)

// Bounds: the entries deleted per dump, and the dumps before giving up. The
// table of a VM holds at most nf_conntrack_max entries; a dump that finds
// more than perRound to forget is followed by another.
const (
	perRound = 1 << 14
	rounds   = 8
	timeout  = 2 * time.Second
)

// Forget deletes the IPv4 connections whose original or reply direction
// has one of addrs as source or destination, NAT included: the reply
// direction of a masked connection names the address it was masked
// behind, its original direction the address of the environment. A dump
// the kernel reports as interrupted is done again, so that no entry is
// missed. An entry gone meanwhile is not an error.
func Forget(addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return nil
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	k := &kernel{fd: fd, buf: make([]byte, 1<<16)}
	return forget(k, addrs)
}

// link is the exchange with the kernel, a fake one in tests: send a
// request, receive the next datagram of answers.
type link interface {
	send([]byte) error
	receive() ([]byte, error)
}

// forget dumps and deletes until a whole, uninterrupted dump finds nothing
// left to delete, within rounds.
func forget(k link, addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return nil
	}
	seq := uint32(1)
	for range rounds {
		seq++
		if err := k.send(dumpRequest(seq)); err != nil {
			return err
		}
		matched, interrupted, err := readDump(k, seq, addrs)
		if err != nil {
			return err
		}
		for _, orig := range matched {
			seq++
			if err := k.send(deleteRequest(seq, orig)); err != nil {
				return err
			}
			if err := readAck(k, seq); err != nil && !errors.Is(err, syscall.ENOENT) {
				return err
			}
		}
		if !interrupted && len(matched) < perRound {
			// Entries deleted, or none left: a further dump is needed
			// only when this one was incomplete.
			return nil
		}
	}
	return errors.New("conntrack: entries still tracked after every round")
}

// readDump reads the answers of the dump seq and keeps, at most perRound,
// the entries that concern addrs, by their original tuple and zone,
// ready to be deleted.
func readDump(k link, seq uint32, addrs []netip.Addr) (matched [][]byte, interrupted bool, err error) {
	for {
		b, err := k.receive()
		if err != nil {
			return nil, false, err
		}
		messages, err := syscall.ParseNetlinkMessage(b)
		if err != nil {
			return nil, false, err
		}
		for _, m := range messages {
			if m.Header.Seq != seq {
				continue
			}
			if m.Header.Flags&nlmDumpIntr != 0 {
				interrupted = true
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return matched, interrupted, nil
			case syscall.NLMSG_ERROR:
				// Never a success: a dump ends by NLMSG_DONE.
				if err := ackError(m.Data); err != nil {
					return nil, false, err
				}
				return nil, false, errors.New("conntrack: dump ended without its end")
			case subsys<<8 | msgNew:
				orig, ok, err := selectEntry(m.Data, addrs)
				if err != nil {
					return nil, false, err
				}
				if ok {
					if len(matched) == perRound {
						// Deleted in this round, the rest in the next.
						interrupted = true
						continue
					}
					matched = append(matched, orig)
				}
			default:
				return nil, false, fmt.Errorf("conntrack: unexpected message %d", m.Header.Type)
			}
		}
	}
}

// readAck reads the acknowledgement of the request seq.
func readAck(k link, seq uint32) error {
	for {
		b, err := k.receive()
		if err != nil {
			return err
		}
		messages, err := syscall.ParseNetlinkMessage(b)
		if err != nil {
			return err
		}
		for _, m := range messages {
			if m.Header.Seq == seq && m.Header.Type == syscall.NLMSG_ERROR {
				return ackError(m.Data)
			}
		}
	}
}

// ackError is the error an acknowledgement carries, nil for success.
func ackError(data []byte) error {
	if len(data) < 4 {
		return errors.New("conntrack: short acknowledgement")
	}
	if code := int32(binary.NativeEndian.Uint32(data)); code < 0 {
		return syscall.Errno(-code)
	}
	return nil
}

// selectEntry reads an entry of the dump, after its nfnetlink header: if
// an address of its original or reply tuple is in addrs, it returns the
// attributes that name it for its deletion, its original tuple and its
// zone, as the kernel gave them. Attributes are bounded and checked; a
// malformed entry is an error, never skipped.
func selectEntry(data []byte, addrs []netip.Addr) ([]byte, bool, error) {
	if len(data) < nfgenLen {
		return nil, false, errors.New("conntrack: short entry")
	}
	var orig, zone []byte
	match := false
	err := walk(data[nfgenLen:], func(kind uint16, attr, payload []byte) error {
		switch kind {
		case ctaTupleOrig, ctaTupleRep:
			if kind == ctaTupleOrig {
				orig = attr
			}
			found, err := tupleHas(payload, addrs)
			match = match || found
			return err
		case ctaZone:
			zone = attr
		}
		return nil
	})
	if err != nil || !match {
		return nil, false, err
	}
	if orig == nil {
		return nil, false, errors.New("conntrack: entry without original tuple")
	}
	return append(padded(orig), padded(zone)...), true, nil
}

// padded is a copy of attr aligned on 4, as attributes follow each other.
func padded(attr []byte) []byte {
	return append(append([]byte(nil), attr...), make([]byte, (4-len(attr)%4)%4)...)
}

// tupleHas tells whether the source or destination of tuple is in addrs.
func tupleHas(tuple []byte, addrs []netip.Addr) (bool, error) {
	found := false
	err := walk(tuple, func(kind uint16, _, payload []byte) error {
		if kind != ctaTupleIP {
			return nil
		}
		return walk(payload, func(kind uint16, _, a []byte) error {
			if kind != ctaIPv4Src && kind != ctaIPv4Dst {
				return nil
			}
			if len(a) != 4 {
				return errors.New("conntrack: malformed address")
			}
			for _, want := range addrs {
				if want.Unmap() == netip.AddrFrom4([4]byte(a)) {
					found = true
				}
			}
			return nil
		})
	})
	return found, err
}

// walk calls f on each attribute of b, its kind without flags, the
// attribute whole and its payload, checking every length.
func walk(b []byte, f func(kind uint16, attr, payload []byte) error) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return errors.New("conntrack: truncated attribute")
		}
		size := int(binary.NativeEndian.Uint16(b))
		if size < 4 || size > len(b) {
			return errors.New("conntrack: malformed attribute")
		}
		if err := f(binary.NativeEndian.Uint16(b[2:])&nlaTypeMask, b[:size], b[4:size]); err != nil {
			return err
		}
		b = b[min((size+3)&^3, len(b)):]
	}
	return nil
}

// header is a netlink header, then that of nfnetlink for IPv4.
func header(seq uint32, kind, flags uint16, size int) []byte {
	b := make([]byte, syscall.NLMSG_HDRLEN+nfgenLen, size)
	binary.NativeEndian.PutUint16(b[4:], subsys<<8|kind)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	b[syscall.NLMSG_HDRLEN] = syscall.AF_INET
	return b
}

// dumpRequest asks every IPv4 entry of the table.
func dumpRequest(seq uint32) []byte {
	b := header(seq, msgGet, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, syscall.NLMSG_HDRLEN+nfgenLen)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

// deleteRequest deletes the entry that attrs, its original tuple and
// zone, name.
func deleteRequest(seq uint32, attrs []byte) []byte {
	b := header(seq, msgDelete, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK, syscall.NLMSG_HDRLEN+nfgenLen+len(attrs))
	b = append(b, attrs...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

// kernel is the socket of ctnetlink.
type kernel struct {
	fd  int
	buf []byte
}

func (k *kernel) send(b []byte) error {
	return syscall.Sendto(k.fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

// receive returns the next datagram of the kernel, never of another
// sender.
func (k *kernel) receive() ([]byte, error) {
	for {
		n, from, err := syscall.Recvfrom(k.fd, k.buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); !ok || sender.Pid != 0 {
			continue
		}
		return k.buf[:n], nil
	}
}
