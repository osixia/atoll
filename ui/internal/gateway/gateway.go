// Package gateway is the guest gateway: it parses messages from untrusted
// guest agents and reports the connected instances to the Wails backend. The
// guest agents receive no host state, which the Osixia Atoll bar of the host shows, only
// the number of screens shown and what concerns their offers to send files to
// another islet (ARCHITECTURE.md 11.7).
//
// It holds no secret and has no route to the agent, the MDM or the network.
// The origin of a guest message is the channel directory chosen by the agent,
// never an identifier sent by the guest. Nothing waits for an interface that
// does not answer: the guests are told at once (ARCHITECTURE.md 7.1).
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/clockchange"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	guestpackage "github.com/osixia/atoll/contracts/guestpackage/capability"
	"github.com/osixia/atoll/contracts/regional"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
	"github.com/osixia/atoll/ui/internal/seqpacket"
	"google.golang.org/protobuf/proto"
)

const (
	// ProtocolVersion is the guest agent protocol version spoken by this gateway.
	ProtocolVersion = 8
	// MinProtocolVersion is the oldest version it accepts: the guest agents inside
	// existing guests are not updated with the host.
	MinProtocolVersion = 3
	// screensVersion is the first version that receives Screens.
	screensVersion = 4
	// filesVersion is the first version that offers sends between islets.
	filesVersion = 5
	// regionalVersion is the first version that receives the keyboard of
	// this computer (Regional).
	regionalVersion = 8
	// maxScreens bounds what the interface may ask, as MAX_DISPLAY of SPICE does.
	maxScreens = 16
	// maxInstances bounds the numbers of screens kept.
	maxInstances = 256
	// ChannelName is the socket QEMU creates in each instance directory.
	ChannelName = "guest-agent.sock"

	helloTimeout = 5 * time.Second
	frameTimeout = 2 * time.Second
	writeTimeout = time.Second
	// scanInterval is how often the directory is read without inotify, and
	// the pause before connecting again to an instance whose VM runs;
	// rescanInterval how often it is read with inotify, which tells the VMs
	// that start (watchChannels). freshChannel: a channel refused younger
	// than that may be that of a QEMU not yet listening, tried again.
	scanInterval   = time.Second
	rescanInterval = 30 * time.Second
	freshChannel   = 10 * time.Second
	// writable is W_OK of access(2): connecting to a socket needs it.
	writable = 2
)

var instanceID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

type instance struct {
	id      string
	conn    net.Conn
	version uint32
	writeMu sync.Mutex
	// offer is the open offer, nil without one; guarded by Gateway.mu.
	offer      *gatewayv1.SendOffer
	update     *updatev1.Capability
	lastUpdate time.Time
}

func (in *instance) send(m *guestagentv1.HostMessage) error {
	in.writeMu.Lock()
	defer in.writeMu.Unlock()
	_ = in.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return frame.Write(in.conn, m, frame.MaxGuestAgentSize)
}

// Gateway connects to instance channels found in GuestAgentDir and serves one
// Wails backend, identified by its user ID, on a SOCK_SEQPACKET socket.
type Gateway struct {
	GuestAgentDir string
	// ManagedDir, when set, holds the channels of the islets piloted by
	// osixia-atoll-agent, watched as GuestAgentDir (ARCHITECTURE.md 7.1).
	ManagedDir string
	// Account is the user ID of the interface allowed now, false for none:
	// read at each connection, and again by Recheck.
	Account func() (uint32, bool)

	mu        sync.Mutex
	instances map[string]*instance
	budgets   map[string]*guestBudget
	pending   map[string]bool
	// screens holds the numbers of screens the interface last gave.
	screens map[string]uint32
	ui      *net.UnixConn
	// uiUID is the account of ui; served, that of the last interface
	// accepted, which another account replaces only after the guests of the
	// first are let go.
	uiUID   uint32
	served  uint32
	known   bool
	uiWrite sync.Mutex
	sharing bool
	// regional is the keyboard of this computer the interface last gave,
	// nil before; every guest agent receives it.
	regional *guestagentv1.Regional
	// wake asks for a reading of the directory (scan).
	wake chan struct{}
}

// Run scans for instance channels and accepts Wails connections on ln until
// ctx ends.
func (g *Gateway) Run(ctx context.Context, ln *net.UnixListener) error {
	g.mu.Lock()
	g.instances = map[string]*instance{}
	g.pending = map[string]bool{}
	g.screens = map[string]uint32{}
	g.wake = make(chan struct{}, 1)
	g.mu.Unlock()
	go func() { <-ctx.Done(); ln.Close() }()
	go g.scan(ctx, g.GuestAgentDir)
	clock, err := clockchange.Follow(ctx)
	if err != nil {
		log.Printf("clock: changes not followed: %v", err)
	} else {
		go g.followClock(clock)
	}
	if g.ManagedDir != "" && g.ManagedDir != g.GuestAgentDir {
		go g.scan(ctx, g.ManagedDir)
	}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go g.serveUI(ctx, c)
	}
}

// scan connects to the channels of the instances: read again when inotify
// tells a VM started, when a connection to a running VM ended, and every
// rescanInterval; every scanInterval without inotify. A closed VM leaves its
// channel, refused: it is no longer tried every second.
func (g *Gateway) scan(ctx context.Context, dir string) {
	ticker := time.NewTicker(scanInterval)
	defer ticker.Stop()
	g.mu.Lock()
	wake := g.wake
	g.mu.Unlock()
	var lost <-chan struct{}
	// given up: the watch ended, read every scanInterval until the end.
	watched, givenUp := false, false
	for {
		// Watched once the directory exists, which the first VM may make.
		if !watched && !givenUp {
			if lost, watched = watchChannels(ctx, dir, g.wakeScan, func(id string) {
				g.recheckChannel(filepath.Join(dir, id, ChannelName), id)
			}); watched {
				ticker.Reset(rescanInterval)
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("guest agent directory: %v", err)
		}
		for _, entry := range entries {
			id := entry.Name()
			if !entry.IsDir() || !instanceID.MatchString(id) {
				continue
			}
			g.mu.Lock()
			busy := g.pending[id] || g.instances[id] != nil
			if !busy {
				g.pending[id] = true
			}
			g.mu.Unlock()
			if !busy {
				go g.serveInstance(ctx, id, filepath.Join(dir, id, ChannelName))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-wake:
		case <-lost:
			lost, watched, givenUp = nil, false, true
			if ctx.Err() == nil {
				log.Printf("guest agent directory no longer watched, read every %v", scanInterval)
				ticker.Reset(scanInterval)
			}
		}
	}
}

// wakeScan reads the directory again.
func (g *Gateway) wakeScan() {
	g.mu.Lock()
	wake := g.wake
	g.mu.Unlock()
	select {
	case wake <- struct{}{}:
	default:
	}
}

// again connects again to the instance after scanInterval, unless its VM is
// closed: its channel refused, older than freshChannel, the next VM that
// starts making it again (watchChannels); or unless the channel is not given
// to the gateway, which osixia-atoll-agent does when it starts the VM, and
// takes back for the islets of another person: watchChannels tells it too.
func (g *Gateway) again(path string, err error) {
	if errors.Is(err, syscall.EACCES) {
		return
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		if info, statErr := os.Stat(path); statErr != nil || time.Since(info.ModTime()) > freshChannel {
			return
		}
	}
	time.AfterFunc(scanInterval, g.wakeScan)
}

func (g *Gateway) serveInstance(ctx context.Context, id, path string) {
	defer func() {
		g.mu.Lock()
		delete(g.pending, id)
		g.mu.Unlock()
	}()
	// An islet kept away after a violation or a flood is connected again
	// only once its cooldown is over (ARCHITECTURE.md 7.1).
	if wait := g.blockedFor(id, time.Now()); wait > 0 {
		time.AfterFunc(wait, g.wakeScan)
		return
	}
	if err := g.takeGuest(id, 0, 0, time.Now()); err != nil {
		g.again(path, nil)
		return
	}
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		g.again(path, err)
		return
	}
	// Ended, from either side, while the VM may still run.
	defer func() { g.again(path, nil) }()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	in := &instance{id: id, conn: conn}
	if err := g.handshake(in); err != nil {
		log.Printf("instance %s: handshake: %v", id, err)
		if isViolation(err) {
			g.penalize(id, time.Now())
		}
		return
	}
	g.mu.Lock()
	g.instances[id] = in
	// Serialize the initial flag with changes so an old value cannot follow
	// a new one on a newly connected guest agent.
	g.sendSharing(in, g.sharing)
	g.sendRegional(in, g.regional)
	g.sendClock(in)
	screens, wanted := g.screens[id]
	g.mu.Unlock()
	log.Printf("instance %s: connected", id)
	if wanted {
		g.sendScreens(in, screens)
	}
	g.notifyUI(&gatewayv1.GatewayMessage{Message: &gatewayv1.GatewayMessage_InstanceConnected{InstanceConnected: &gatewayv1.InstanceConnected{InstanceId: id, Update: in.update}}})
	err = g.readInstance(in)
	if isViolation(err) {
		g.penalize(id, time.Now())
	}
	g.mu.Lock()
	// Let go for another account (serveUI), it was never told to it.
	current := g.instances[id] == in
	if current {
		delete(g.instances, id)
	}
	g.mu.Unlock()
	log.Printf("instance %s: disconnected: %v", id, err)
	if current {
		g.notifyUI(&gatewayv1.GatewayMessage{Message: &gatewayv1.GatewayMessage_InstanceDisconnected{InstanceDisconnected: &gatewayv1.InstanceDisconnected{InstanceId: id}}})
	}
}

// recheckChannel lets go of the instance id when its channel is no longer
// given to the gateway: osixia-atoll-agent took it back, for an islet of
// another person (ARCHITECTURE.md 7.1). A connection made before would
// otherwise outlive the change.
func (g *Gateway) recheckChannel(path, id string) {
	g.mu.Lock()
	in := g.instances[id]
	g.mu.Unlock()
	if in == nil || syscall.Access(path, writable) == nil {
		return
	}
	log.Printf("instance %s: channel no longer given", id)
	in.conn.Close()
}

func (g *Gateway) handshake(in *instance) error {
	_ = in.conn.SetReadDeadline(time.Now().Add(helloTimeout))
	var m guestagentv1.GuestMessage
	if err := g.readGuest(in, &m, nil); err != nil {
		return err
	}
	hello := m.GetHello()
	if hello == nil {
		return violation{errors.New("first message is not hello")}
	}
	if hello.GetProtocolVersion() < MinProtocolVersion {
		return violation{fmt.Errorf("unsupported protocol version %d", hello.GetProtocolVersion())}
	}
	in.version = min(hello.GetProtocolVersion(), ProtocolVersion)
	if hello.Update != nil {
		if in.version < 6 || guestpackage.CheckCapability(hello.Update) != nil {
			return violation{errors.New("invalid update capability")}
		}
		in.update = hello.Update
	}
	return in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Welcome{Welcome: &guestagentv1.Welcome{ProtocolVersion: in.version}}})
}

// sendScreens tells a guest agent the number of screens shown; older guest agents ignore it
// by not receiving it. A channel that cannot take it closes and reconnects.
func (g *Gateway) sendScreens(in *instance, count uint32) {
	if in.version < screensVersion {
		return
	}
	if err := in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Screens{Screens: &guestagentv1.Screens{Count: count}}}); err != nil {
		log.Printf("instance %s: screens: %v", in.id, err)
		in.conn.Close()
	}
}

// readInstance serves the guest messages after Hello until the end of the
// channel: offers to send files, from version 5. Any other message, or an
// offer out of the contract, closes the channel.
func (g *Gateway) readInstance(in *instance) error {
	for {
		_ = in.conn.SetReadDeadline(time.Time{})
		var m guestagentv1.GuestMessage
		err := g.readGuest(in, &m, func() {
			_ = in.conn.SetReadDeadline(time.Now().Add(frameTimeout))
		})
		if err != nil {
			return err
		}
		if capability := m.GetUpdate(); capability != nil {
			if in.version < 6 || guestpackage.CheckCapability(capability) != nil {
				return violation{errors.New("invalid update capability")}
			}
			if time.Since(in.lastUpdate) < time.Second {
				continue
			}
			g.mu.Lock()
			in.update = capability
			in.lastUpdate = time.Now()
			g.mu.Unlock()
			g.notifyUI(&gatewayv1.GatewayMessage{Message: &gatewayv1.GatewayMessage_Update{Update: &gatewayv1.UpdateCapability{InstanceId: in.id, Capability: capability}}})
			continue
		}
		offer := m.GetSendOffer()
		if offer == nil || in.version < filesVersion {
			return violation{errors.New("unexpected guest message")}
		}
		if err := g.offer(in, offer); err != nil {
			return err
		}
	}
}

// offer checks an offer and reports it to the interface. One made while
// another is open is ignored, so that a guest cannot fill the bar; totals
// beyond the contract are reported as too large, for the bar to say so.
// Without an interface, it is not kept: the guest is told at once that
// nothing was sent.
func (g *Gateway) offer(in *instance, o *guestagentv1.SendOffer) error {
	if o.GetOfferId() == 0 {
		return violation{errors.New("offer without identifier")}
	}
	if err := files.CheckName(o.GetName()); err != nil {
		return violation{err}
	}
	_, err := files.CheckOffer(o, files.MaxTotalSize)
	report := &gatewayv1.SendOffer{InstanceId: in.id, OfferId: o.GetOfferId(), Name: o.GetName(),
		ItemCount: o.GetItemCount(), FileCount: o.GetFileCount(), FolderCount: o.GetFolderCount(),
		TotalSize: o.GetTotalSize(), Skipped: o.GetSkipped(), TooLarge: err != nil}
	g.mu.Lock()
	if in.offer != nil {
		g.mu.Unlock()
		return nil
	}
	if g.ui == nil {
		g.mu.Unlock()
		log.Printf("instance %s: offer %d without interface", in.id, o.GetOfferId())
		g.sendClosed(in, o.GetOfferId(), false)
		return nil
	}
	in.offer = report
	g.mu.Unlock()
	log.Printf("instance %s: offer %d", in.id, o.GetOfferId())
	g.notifyUI(&gatewayv1.GatewayMessage{Message: &gatewayv1.GatewayMessage_SendOffer{SendOffer: report}})
	return nil
}

// closeOffer ends the open offer of a guest agent and tells it whether it was sent.
func (g *Gateway) closeOffer(c *gatewayv1.CloseOffer) {
	g.mu.Lock()
	in := g.instances[c.GetInstanceId()]
	if in == nil || in.offer == nil || in.offer.OfferId != c.GetOfferId() {
		g.mu.Unlock()
		return
	}
	in.offer = nil
	g.mu.Unlock()
	g.sendClosed(in, c.GetOfferId(), c.GetSent())
}

// sendClosed tells the guest agent the end of its offer.
func (g *Gateway) sendClosed(in *instance, offer uint32, sent bool) {
	outcome := guestagentv1.SendClosed_OUTCOME_NOT_SENT
	if sent {
		outcome = guestagentv1.SendClosed_OUTCOME_SENT
	}
	if err := in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_SendClosed{SendClosed: &guestagentv1.SendClosed{OfferId: offer, Outcome: outcome}}}); err != nil {
		in.conn.Close()
	}
}

// dropOffersLocked ends the open offers, which no interface will answer: the
// one that knew them is gone. Called with g.mu held.
func (g *Gateway) dropOffersLocked() {
	for _, in := range g.instances {
		if in.offer != nil {
			offer := in.offer.OfferId
			in.offer = nil
			g.sendClosed(in, offer, false)
		}
	}
}

// openFiles tells a guest agent that its files port is open for a send.
func (g *Gateway) openFiles(id string) {
	g.mu.Lock()
	in := g.instances[id]
	g.mu.Unlock()
	if in == nil || in.version < filesVersion {
		return
	}
	if err := in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_FilesOpen{FilesOpen: &guestagentv1.FilesOpen{}}}); err != nil {
		in.conn.Close()
	}
}

// allowed tells whether uid is the account of the interface allowed now.
func (g *Gateway) allowed(uid uint32) bool {
	if g.Account == nil {
		return false
	}
	want, ok := g.Account()
	return ok && uid == want
}

func (g *Gateway) serveUI(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	uid, err := seqpacket.PeerUID(c)
	if err != nil || !g.allowed(uid) {
		log.Printf("refused interface connection from uid %d: %v", uid, err)
		return
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	// The newest backend replaces the previous one, for example after a restart.
	g.mu.Lock()
	if g.ui != nil {
		g.ui.Close()
	}
	// Its offers die with it: the new one never learns them.
	g.dropOffersLocked()
	if g.known && g.served != uid {
		// Another account: nothing of the first passes to it. Its
		// guests are let go, and found again only where
		// osixia-atoll-agent gives their channels (ARCHITECTURE.md 7.1).
		for id, in := range g.instances {
			delete(g.instances, id)
			in.conn.Close()
		}
		g.screens = map[string]uint32{}
		g.setSharingLocked(false)
	}
	g.ui, g.uiUID, g.served, g.known = c, uid, uid, true
	connected := make([]*gatewayv1.InstanceConnected, 0, len(g.instances))
	for id, in := range g.instances {
		connected = append(connected, &gatewayv1.InstanceConnected{InstanceId: id, Update: in.update})
	}
	g.mu.Unlock()
	log.Printf("interface of uid %d connected", uid)
	for _, event := range connected {
		g.notifyUI(&gatewayv1.GatewayMessage{Message: &gatewayv1.GatewayMessage_InstanceConnected{InstanceConnected: event}})
	}
	err = g.readUI(c)
	g.mu.Lock()
	if g.ui == c {
		g.ui = nil
		// The guests are told at once: nothing to send to, and their
		// offers end (ARCHITECTURE.md 7.1).
		g.setSharingLocked(false)
		g.dropOffersLocked()
	}
	g.mu.Unlock()
	log.Printf("interface disconnected: %v", err)
}

// Recheck lets go of the interface when its account is no longer the one
// allowed: osixia-atoll-agent serves another, or none.
func (g *Gateway) Recheck() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ui != nil && !g.allowed(g.uiUID) {
		log.Printf("interface of uid %d no longer allowed", g.uiUID)
		g.ui.Close()
	}
}

// readUI serves the messages of the interface until its connection ends.
func (g *Gateway) readUI(c *net.UnixConn) error {
	for {
		var m gatewayv1.UiMessage
		if err := seqpacket.Read(c, &m); err != nil {
			return err
		}
		var err error
		switch {
		case m.GetSetScreens() != nil:
			err = g.setScreens(m.GetSetScreens().GetInstanceId(), m.GetSetScreens().GetCount())
		case m.GetSharing() != nil:
			g.setSharing(m.GetSharing().GetAvailable())
		case m.GetRegional() != nil:
			err = g.setRegional(m.GetRegional())
		case m.GetResumed() != nil:
			g.resumed(m.GetResumed().GetInstanceId())
		case m.GetCloseOffer() != nil:
			g.closeOffer(m.GetCloseOffer())
		case m.GetOpenFiles() != nil:
			g.openFiles(m.GetOpenFiles().GetInstanceId())
		default:
			err = errors.New("unexpected interface message")
		}
		if err != nil {
			return err
		}
	}
}

func (g *Gateway) setScreens(id string, count uint32) error {
	if !instanceID.MatchString(id) || count < 1 || count > maxScreens {
		return errors.New("invalid screens")
	}
	g.mu.Lock()
	_, known := g.screens[id]
	if !known && len(g.screens) >= maxInstances {
		g.mu.Unlock()
		return errors.New("too many instances")
	}
	g.screens[id] = count
	in := g.instances[id]
	g.mu.Unlock()
	if in != nil {
		g.sendScreens(in, count)
	}
	return nil
}

func (g *Gateway) notifyUI(m *gatewayv1.GatewayMessage) {
	g.mu.Lock()
	c := g.ui
	g.mu.Unlock()
	if c == nil {
		return
	}
	g.uiWrite.Lock()
	defer g.uiWrite.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := seqpacket.Write(c, m); err != nil {
		c.Close()
	}
}

// setRegional gives every guest agent the keyboard and the time zone of
// this computer, kept
// for those that connect later; one that does not hold is refused.
func (g *Gateway) setRegional(r *guestagentv1.Regional) error {
	if !regional.ValidKeyboard(r.GetKeyboardLayout(), r.GetKeyboardVariant()) || r.GetTimeZone() != "" && !regional.ValidTimeZone(r.GetTimeZone()) {
		return errors.New("invalid keyboard or time zone")
	}
	next := &guestagentv1.Regional{KeyboardLayout: r.GetKeyboardLayout(), KeyboardVariant: r.GetKeyboardVariant(), TimeZone: r.GetTimeZone()}
	g.mu.Lock()
	defer g.mu.Unlock()
	if proto.Equal(next, g.regional) {
		return nil
	}
	g.regional = next
	for _, in := range g.instances {
		g.sendRegional(in, next)
	}
	return nil
}

// sendRegional tells in the keyboard, if known and if it can apply it.
// Called with g.mu held, as the flag of sharing.
func (g *Gateway) sendRegional(in *instance, r *guestagentv1.Regional) {
	if r == nil || in.version < regionalVersion {
		return
	}
	if err := in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Regional{Regional: r}}); err != nil {
		in.conn.Close()
	}
}

// resumed gives the islet id, resuming after a pause, the time of this
// computer: its clock stopped with it. An islet not connected gets it at
// its connection.
func (g *Gateway) resumed(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if in := g.instances[id]; in != nil {
		g.sendClock(in)
	}
}

// followClock gives every islet connected the time of this computer each time
// changed tells it was set (ARCHITECTURE.md 10.6), until changed closes.
func (g *Gateway) followClock(changed <-chan struct{}) {
	for range changed {
		g.mu.Lock()
		for _, in := range g.instances {
			g.sendClock(in)
		}
		g.mu.Unlock()
	}
}

// sendClock gives in the time of this computer, now; not a time out of
// bounds, for which the guest agent would close the connection. Called with
// g.mu held.
func (g *Gateway) sendClock(in *instance) {
	now := time.Now().UnixMilli()
	if in.version < regionalVersion || !regional.ValidTime(now) {
		return
	}
	if err := in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Clock{Clock: &guestagentv1.Clock{UnixMillis: now}}}); err != nil {
		in.conn.Close()
	}
}

// Sharing is advisory presentation state; osixia-atoll-agent still checks each send.
func (g *Gateway) setSharing(available bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.setSharingLocked(available)
}

func (g *Gateway) setSharingLocked(available bool) {
	g.sharing = available
	for _, in := range g.instances {
		g.sendSharing(in, available)
	}
}

func (g *Gateway) sendSharing(in *instance, available bool) {
	if in.version < 7 {
		return
	}
	if err := in.send(&guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Sharing{Sharing: &guestagentv1.Sharing{Available: available}}}); err != nil {
		in.conn.Close()
	}
}
