package vpn

import (
	"encoding/binary"
	"errors"
	"syscall"
	"time"
)

// The generation of nf_tables counts the transactions of the rules of this
// network namespace, of every program: read with one message to the kernel,
// it tells, without running nft, that nothing changed since the rules of the
// agent were written (nftKept).
const (
	nfnlSubsysNFTables = 10
	nftMsgNewGen       = 15
	nftMsgGetGen       = 16
	nftaGenID          = 1
	generationTimeout  = time.Second
)

var errGeneration = errors.New("nf_tables generation unreadable")

// NFTGeneration reads the generation of nf_tables, which needs the right to
// manage the network, as osixia-atoll-agent has.
func NFTGeneration() (uint32, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, err
	}
	timeout := syscall.NsecToTimeval(generationTimeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return 0, err
	}
	const seq = 1
	if err := syscall.Sendto(fd, generationRequest(seq), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, err
	}
	buf := make([]byte, 4096)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); !ok || sender.Pid != 0 {
			continue
		}
		return parseGeneration(buf[:n], seq)
	}
}

// generationRequest asks the generation: a netlink header and the header
// of nfnetlink, family unspecified.
func generationRequest(seq uint32) []byte {
	b := make([]byte, syscall.NLMSG_HDRLEN+4)
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], nfnlSubsysNFTables<<8|nftMsgGetGen)
	binary.NativeEndian.PutUint16(b[6:], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return b
}

// parseGeneration reads the answer of the kernel, bounded and checked:
// anything else than a generation of the request is an error.
func parseGeneration(b []byte, seq uint32) (uint32, error) {
	messages, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return 0, err
	}
	for _, m := range messages {
		if m.Header.Seq != seq {
			continue
		}
		switch m.Header.Type {
		case syscall.NLMSG_ERROR:
			if len(m.Data) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(m.Data)); code < 0 {
					return 0, syscall.Errno(-code)
				}
			}
			return 0, errGeneration
		case nfnlSubsysNFTables<<8 | nftMsgNewGen:
			// After the header of nfnetlink, attributes aligned on 4.
			attrs := m.Data
			if len(attrs) < 4 {
				return 0, errGeneration
			}
			for attrs = attrs[4:]; len(attrs) >= 4; {
				size := int(binary.NativeEndian.Uint16(attrs))
				kind := binary.NativeEndian.Uint16(attrs[2:]) & 0x3fff
				if size < 4 || size > len(attrs) {
					return 0, errGeneration
				}
				if kind == nftaGenID && size == 8 {
					return binary.BigEndian.Uint32(attrs[4:8]), nil
				}
				attrs = attrs[min((size+3)&^3, len(attrs)):]
			}
			return 0, errGeneration
		}
	}
	return 0, errGeneration
}
