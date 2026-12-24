package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"github.com/osixia/atoll/agent/internal/fwvm"
	officecheckv1 "github.com/osixia/atoll/agent/internal/officecheckproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/probesign"
	"golang.org/x/sys/unix"
)

// The task of officeCheck, in a process of its own: it joins the one address
// the agent gives, then the kernel refuses it any other before it reads a
// byte of the network.

// ServeOfficeCheck runs only under the unprivileged socket-activated unit,
// for one exchange that the agent, root, asks.
func ServeOfficeCheck() error {
	peer, err := unix.GetsockoptUcred(int(os.Stdin.Fd()), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Uid != 0 || peer.Pid <= 0 || os.Geteuid() == 0 {
		return errOfficeCheck
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer conn.Close()
	return officeTask{page: privatePage, seal: keepConnections}.serve(conn)
}

type officeTask struct {
	// page tells whether a page may be at an address, seal has the kernel
	// refuse any connection but those open.
	page func(netip.Addr) bool
	seal func() error
}

func privatePage(a netip.Addr) bool { return fwvm.Private(netip.PrefixFrom(a, 32)) }

// serve makes the exchange asked on conn.
func (t officeTask) serve(conn net.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), presenceTime)
	defer cancel()
	if err := conn.SetDeadline(time.Now().Add(presenceTime)); err != nil {
		return err
	}
	request := &officecheckv1.Request{}
	if err := frame.Read(conn, request, officeCheckFrame, nil); err != nil {
		return err
	}
	if r := request.GetRelay(); r != nil {
		return t.relay(ctx, conn, r)
	}
	// The agent says nothing more: it hung up.
	go func() {
		conn.Read(make([]byte, 1))
		cancel()
	}()
	var answer *officecheckv1.Answer
	var err error
	switch {
	case request.GetLookup() != nil:
		answer, err = t.lookup(ctx, request.GetLookup())
	case request.GetPage() != nil:
		answer, err = t.ask(ctx, request.GetPage())
	default:
		err = errOfficeCheck
	}
	switch {
	case errors.Is(err, errOfficeCheck):
		return err
	case err != nil:
		// No page there, as anywhere but at the office: hung up, no failure of
		// the task.
		return nil
	}
	return frame.Write(conn, answer, officeCheckFrame)
}

// join opens the only connection of the task.
func (t officeTask) join(ctx context.Context, network string, address netip.Addr, port uint16) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, netip.AddrPortFrom(address, port).String())
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	if err := t.seal(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: not confined: %v", errOfficeCheck, err)
	}
	return conn, nil
}

// lookup asks l.Name, exactly, to l.Server alone.
func (t officeTask) lookup(ctx context.Context, l *officecheckv1.Lookup) (*officecheckv1.Answer, error) {
	server, ok := netip.AddrFromSlice(l.Server)
	if !ok || !fwvm.Internal(netip.PrefixFrom(server, 32)) || !serverName(l.Name) {
		return nil, errOfficeCheck
	}
	conn, err := t.join(ctx, "udp4", server, 53)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return askName(conn, l.Name)
}

// askName asks the addresses of name on conn, joined to its DNS.
func askName(conn net.Conn, name string) (*officecheckv1.Answer, error) {
	question := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
	exchange := &dns.Conn{Conn: conn}
	if err := exchange.WriteMsg(question); err != nil {
		return nil, err
	}
	for {
		reply, err := exchange.ReadMsg()
		if err != nil {
			return nil, err
		}
		if reply.Id != question.Id || !reply.Response || !slices.Equal(reply.Question, question.Question) {
			continue
		}
		answer := &officecheckv1.Answer{}
		for _, record := range reply.Answer {
			if a, ok := record.(*dns.A); ok && a.A.To4() != nil && len(answer.Ipv4) < officeCheckAddresses {
				answer.Ipv4 = append(answer.Ipv4, a.A.To4())
			}
		}
		if reply.Rcode != dns.RcodeSuccess || len(answer.Ipv4) == 0 {
			return nil, errors.New("no DNS answer")
		}
		return answer, nil
	}
}

// server is the server of a page, at raw and port.
func (t officeTask) server(raw []byte, port uint32) (netip.Addr, uint16, error) {
	address, ok := netip.AddrFromSlice(raw)
	if !ok || !address.Is4() || !t.page(address) || port == 0 || port > 65535 {
		return netip.Addr{}, 0, errOfficeCheck
	}
	return address, uint16(port), nil
}

// relay passes bytes between the agent, on conn, and the server of r, until
// one of them hangs up, too many have passed or ctx ends.
func (t officeTask) relay(ctx context.Context, conn net.Conn, r *officecheckv1.Relay) error {
	address, port, err := t.server(r.Address, r.Port)
	if err != nil {
		return err
	}
	server, err := t.join(ctx, "tcp4", address, port)
	if errors.Is(err, errOfficeCheck) {
		return err
	} else if err != nil {
		return nil
	}
	defer server.Close()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(server, io.LimitReader(conn, officeCheckSent))
		server.Close()
	}()
	_, _ = io.Copy(conn, io.LimitReader(server, officeCheckReceived))
	conn.Close()
	<-sent
	return nil
}

// ask asks the page of p with its challenge. The request says its address
// and the challenge only, and the certificate of the server proves nothing.
func (t officeTask) ask(ctx context.Context, p *officecheckv1.Page) (*officecheckv1.Answer, error) {
	address, port, err := t.server(p.Address, p.Port)
	if err != nil || len(p.Challenge) != probesign.ChallengeSize {
		return nil, errOfficeCheck
	}
	conn, err := t.join(ctx, "tcp4", address, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	scheme := "http"
	if p.Https {
		scheme = "https"
		// No server name: nothing of the organisation in clear.
		secure := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = secure
	}
	page, err := probesign.WithChallenge(scheme+"://"+netip.AddrPortFrom(address, port).String()+"/", p.Challenge)
	if err != nil {
		return nil, err
	}
	response, err := getPage(ctx, conn, page, "")
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, probesign.MaxAnswer+1))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || len(body) == 0 || len(body) > probesign.MaxAnswer {
		return nil, errors.New("not a signed page")
	}
	return &officecheckv1.Answer{Page: body}, nil
}

// sealedCalls reach another address, let one in, start a program or go
// around the filter. sendto and its like name an address too.
var sealedCalls = []uint32{
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_ACCEPT, unix.SYS_ACCEPT4,
	unix.SYS_SENDTO, unix.SYS_SENDMSG, unix.SYS_SENDMMSG,
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_PTRACE, unix.SYS_PIDFD_GETFD,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
}

// keepConnections refuses for good, to every thread, any connection but
// those already open.
func keepConnections() error {
	arch, ok := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH]
	if !ok {
		return errors.New("no filter for this architecture")
	}
	const load, ret = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, unix.BPF_RET | unix.BPF_K
	filter := []unix.SockFilter{
		{Code: load, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: arch, Jt: 1},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: load, K: 0},
		// The x32 calls of amd64, under other numbers.
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: 0x40000000, Jf: 1},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	for _, call := range sealedCalls {
		filter = append(filter, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: call, Jf: 1},
			unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
	}
	filter = append(filter, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// TSYNC gives the other threads the no_new_privs of this one.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	thread, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return errno
	}
	if thread != 0 {
		return errors.New("a thread keeps its connections open")
	}
	return nil
}
