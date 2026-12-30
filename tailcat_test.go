// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/go-cmp/cmp"
	"github.com/tailscale/wireguard-go/device"
	"go4.org/mem"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine/filter"
)

// TestMain keeps the tests hermetic: engines under test must not
// touch the real network. The test binary links tailscale.com
// features that the tailcat library and the released binary omit
// (build-tags.txt strips them via ts_omit_portmapper and
// ts_omit_captiveportal), and untagged builds of those features probe
// the real world during every full netcheck:
//
//   - The portmapper sends UPnP/NAT-PMP/PCP queries to the machine's
//     default gateway, and netcheck blocks its report on the probe
//     finishing. Home routers can take over a second to answer, which
//     delayed the engine's DERP connection and made every
//     engine-starting test that much slower. IN_TS_TEST is
//     magicsock's own knob for skipping it (netcheck's
//     SkipExternalNetwork).
//
//   - Captive portal detection makes HTTP requests to detection
//     endpoints across the machine's interfaces, and netcheck also
//     blocks its report on it. The hook stub reports "done, no
//     captive portal" immediately.
func TestMain(m *testing.M) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(ctx context.Context, c *netcheck.Client, dm *tailcfg.DERPMap, preferredDERP tailcfg.DERPRegionID, setCaptivePortal func(bool)) (done <-chan struct{}, stop func()) {
		return syncs.ClosedChan(), func() {}
	})
	os.Exit(m.Run())
}

const testNICID = 1

func newTestTCPStack(t *testing.T, addr tcpip.Address) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ep := channel.New(16, 1500, "")
	if err := s.CreateNIC(testNICID, ep); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(testNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: addr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: testNICID}})
	t.Cleanup(func() {
		ep.Close()
		s.Close()
		s.Wait()
	})
	return s, ep
}

func relayTestPackets(ctx context.Context, src, dst *channel.Endpoint, packet func(*stack.PacketBuffer) bool) {
	for {
		pkt := src.ReadContext(ctx)
		if pkt == nil {
			return
		}
		forward := packet == nil || packet(pkt)
		if forward {
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: pkt.ToBuffer()})
			dst.InjectInbound(pkt.NetworkProtocolNumber, in)
			in.DecRef()
		}
		pkt.DecRef()
	}
}

func testPacketTCPFlags(pkt *stack.PacketBuffer) header.TCPFlags {
	v := pkt.ToView()
	defer v.Release()
	ip := header.IPv4(v.AsSlice())
	if ip.TransportProtocol() != tcp.ProtocolNumber {
		return 0
	}
	return header.TCP(ip[ip.HeaderLength():]).Flags()
}

type testTCPStateEndpoint interface {
	tcpStateEndpoint
	LockUser()
	UnlockUser()
}

func checkTestTCPState(t *testing.T, c *gonet.TCPConn, want tcp.EndpointState) {
	t.Helper()
	ep, _ := gonetTCPConnInternals(c)
	lep := ep.(testTCPStateEndpoint)
	lep.LockUser()
	got := tcp.EndpointState(ep.State())
	lep.UnlockUser()
	if got != want {
		t.Fatalf("TCP state = %v; want %v", got, want)
	}
}

func TestCloseProxyConnRetransmitsFIN(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	clientAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	serverAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	clientStack, clientLink := newTestTCPStack(t, clientAddr)
	serverStack, serverLink := newTestTCPStack(t, serverAddr)

	go relayTestPackets(ctx, clientLink, serverLink, nil)
	firstServerFIN := make(chan struct{})
	secondServerFIN := make(chan struct{})
	finCount := 0
	go relayTestPackets(ctx, serverLink, clientLink, func(pkt *stack.PacketBuffer) bool {
		if testPacketTCPFlags(pkt)&header.TCPFlagFin == 0 {
			return true
		}
		finCount++
		switch finCount {
		case 1:
			close(firstServerFIN)
			return false
		case 2:
			close(secondServerFIN)
		}
		return true
	})

	ln, err := gonet.ListenTCP(serverStack, tcpip.FullAddress{
		NIC:  testNICID,
		Addr: serverAddr,
		Port: 1234,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	accepted := make(chan *gonet.TCPConn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- c.(*gonet.TCPConn)
	}()
	client, err := gonet.DialTCP(clientStack, tcpip.FullAddress{
		NIC:  testNICID,
		Addr: serverAddr,
		Port: 1234,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer client.Close()
	server := <-accepted

	// Put the server in LAST-ACK: first receive the client's FIN, then send
	// the server FIN. The packet relay deliberately drops that first FIN.
	if err := client.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	if _, err := io.Copy(io.Discard, server); err != nil {
		t.Fatalf("server read to EOF: %v", err)
	}
	checkTestTCPState(t, server, tcp.StateCloseWait)
	if err := server.CloseWrite(); err != nil {
		t.Fatalf("server CloseWrite: %v", err)
	}
	select {
	case <-firstServerFIN:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not send its first FIN")
	}

	closed := make(chan struct{})
	go func() {
		closeProxyConnTimeout(server, time.Second)
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("closeProxyConn returned before the dropped FIN was retransmitted")
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case <-secondServerFIN:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not retransmit its FIN")
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("client SetReadDeadline: %v", err)
	}
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("client read after retransmitted FIN = %d, %v; want 0, EOF", n, err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		sep, _ := gonetTCPConnInternals(server)
		cep, _ := gonetTCPConnInternals(client)
		t.Logf("states: server=%v client=%v", tcp.EndpointState(sep.State()), tcp.EndpointState(cep.State()))
		t.Fatal("closeProxyConn did not return after the retransmitted FIN was acknowledged")
	}
}

func mkLogger(t testing.TB, name string) logger.Logf {
	return func(format string, args ...any) {
		t.Helper()
		if t.Failed() {
			return
		}
		t.Logf("        ["+name+"] "+format, args...)
	}
}

func TestTailcat(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	t.Logf("DERPMap: %v", logger.AsJSON(dm))

	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}
	priv := key.NewNode()

	s := &Server{Key: priv, Logf: mkLogger(t, "server"), Region: reg}
	t.Cleanup(func() { s.Close() })

	s.OnTCP = func(port uint16) (handler func(net.Conn)) {
		t.Logf("test: OnTCP(port %v) ...", port)
		if port != 80 {
			return nil
		}
		return func(c net.Conn) {
			io.WriteString(c, "Hello from port 80\n")
			c.Close()
		}
	}
	s.OnTCPForward = func(dst netip.AddrPort) (handler func(net.Conn)) {
		t.Logf("test: OnTCPForward(%v) ...", dst)
		return func(c net.Conn) {
			io.WriteString(c, "Hello from relay\n")
			c.Close()
		}
	}
	// Start with a non-matching allowlist entry so the first ping can verify
	// that disallowed clients get no acknowledgement.
	var allow KeySet
	allow.Add(key.NewNode().Public())
	s.AllowClient = allow.Contains

	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	t.Logf("server: %v", s.TailcatAddr())

	// Even an explicitly allowed client that knows the server's public keys
	// cannot establish a tunnel without the PSK from the real address.
	badInfo, err := ParseAddr(s.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	for badInfo.PresharedKey.Equal(s.lb.presharedKey) {
		badInfo.PresharedKey = NewPresharedKey()
	}
	bad := &Client{Server: badInfo.Addr(), Logf: mkLogger(t, "wrong-psk-client")}
	allow.Add(bad.PublicKey())
	PingForTest(t, s, bad) // the pre-WireGuard discovery handshake still works
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	if conn, err := bad.DialTCPPort(ctx, 80); err == nil {
		conn.Close()
		t.Fatal("client with wrong pre-shared key established a tunnel")
	}
	cancel()
	bad.Close()

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })

	t.Logf("Client is %v", c.PublicKey())

	WaitForDERPForTest(t, s, c)
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	if _, err := c.Ping(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Ping from disallowed client = %v; want context deadline exceeded", err)
	}
	cancel()
	allow.Add(c.PublicKey())

	pi := PingForTest(t, s, c)
	t.Logf("got ping: %+v", pi)

	// No sleep here: a successful Ping means the server has fully
	// added us as a peer and we may dial immediately.

	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatalf("UserDial = %v, %v", conn, err)
	}
	all, err := io.ReadAll(conn)
	t.Logf("Got: %q, %v", all, err)

	// And dialing arbitrary IPs...
	conn, err = c.DialTCP(ctx, netip.MustParseAddrPort("192.0.2.1:123"))
	if err != nil {
		t.Fatalf("DialTCP = %v, %v", conn, err)
	}

}

// TestStatusReportsPeers checks that each end reports its connected peer.
func TestStatusReportsPeers(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	var allow KeySet
	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: reg, AllowClient: allow.Contains}
	t.Cleanup(func() { s.Close() })
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	if got := c.Status(); got != nil {
		t.Fatalf("Status before start = %v, want nil", got)
	}
	allow.Add(c.PublicKey())

	// A successful ping means the server has fully added us as a peer.
	PingForTest(t, s, c)

	checkPeer := func(status func() *ipnstate.Status, peer key.NodePublic) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			st := status()
			if st == nil || st.Peer[peer] == nil {
				t.Fatalf("Status missing peer %v: %v", peer, st)
			}
			ps := st.Peer[peer]
			if ps.CurAddr != "" || ps.Relay != "" {
				return
			}
			// The path may still be settling.
			if time.Now().After(deadline) {
				t.Fatalf("peer status has neither CurAddr nor Relay: %v", logger.AsJSON(ps))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	checkPeer(s.Status, c.PublicKey())
	checkPeer(c.Status, s.Key.Public())

	// A status poll may overlap shutdown.
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	c.Status()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if got := c.Status(); got != nil {
		t.Fatalf("Status after close = %v, want nil", got)
	}
}

// TestNetmonFallback checks that a Server and Client still work when the
// OS network state can't be monitored, as in sandboxes without netlink.
//
// It isn't parallel because it replaces netmonNew for the whole package.
func TestNetmonFallback(t *testing.T) {
	var failed atomic.Int32
	tstest.Replace(t, &netmonNew, func(*eventbus.Bus, logger.Logf) (*netmon.Monitor, error) {
		failed.Add(1)
		return nil, errors.New("netlink unavailable")
	})

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: dm.Regions[1]}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) (handler func(net.Conn)) {
		return func(c net.Conn) {
			io.WriteString(c, "Hello without netmon\n")
			c.Close()
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	if got := failed.Load(); got != 2 {
		t.Errorf("netmonNew called %d times; want 2 (server and client)", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatalf("DialTCPPort: %v", err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if want := "Hello without netmon\n"; string(got) != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

// pingRejectedForTest checks that the server never acknowledges c's
// meow: a disallowed client gets no reply, so Ping must run out its
// context deadline rather than fail fast.
func pingRejectedForTest(t testing.TB, s *Server, c *Client) {
	t.Helper()
	WaitForDERPForTest(t, s, c)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.Ping(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Ping from disallowed client = %v; want context deadline exceeded", err)
	}
}

// TestAllowClient checks that Server.AllowClient admits and rejects
// clients, is asked once per admission rather than on every meow,
// and may block and call back into the Server without deadlocking.
func TestAllowClient(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	approved := key.NewNode()
	rejected := key.NewNode()
	slow := key.NewNode()

	var (
		mu       sync.Mutex
		calls    = map[key.NodePublic]int{}
		inFlight = map[key.NodePublic]bool{}
	)
	var s *Server
	s = &Server{
		Logf:   mkLogger(t, "server"),
		Region: reg,
		AllowClient: func(k key.NodePublic) bool {
			mu.Lock()
			calls[k]++
			if inFlight[k] {
				t.Errorf("concurrent AllowClient calls for %v", k)
			}
			inFlight[k] = true
			mu.Unlock()
			defer func() {
				mu.Lock()
				defer mu.Unlock()
				inFlight[k] = false
			}()
			if k == slow.Public() {
				// Outlast a meow retry, so a second meow arrives
				// while this one is pending, and take the backend
				// lock via Status to prove the hook runs without it.
				time.Sleep(1500 * time.Millisecond)
				s.Status()
			}
			return k != rejected.Public()
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	newClient := func(name string, k key.NodePrivate) *Client {
		c := &Client{Server: s.TailcatAddr(), Key: k, Logf: mkLogger(t, name)}
		t.Cleanup(func() { c.Close() })
		return c
	}
	callsFor := func(k key.NodePublic) int {
		mu.Lock()
		defer mu.Unlock()
		return calls[k]
	}

	// An approved key is admitted, and once connected the client's
	// later pings are acknowledged without asking again.
	approvedClient := newClient("approved", approved)
	PingForTest(t, s, approvedClient)
	PingForTest(t, s, approvedClient)
	if n := callsFor(approved.Public()); n != 1 {
		t.Errorf("AllowClient called %d times for the approved key; want 1", n)
	}

	// A rejected key gets no reply, but the hook was consulted.
	pingRejectedForTest(t, s, newClient("rejected", rejected))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for callsFor(rejected.Public()) < 1 {
		select {
		case <-ctx.Done():
			t.Fatal("AllowClient never called for the rejected key")
		case <-time.After(time.Millisecond):
		}
	}

	// A slow hook delays only its own client, which is still admitted.
	// Meows arriving while the hook is pending are dropped rather than
	// starting a second call.
	PingForTest(t, s, newClient("slow", slow))
	if n := callsFor(slow.Public()); n != 1 {
		t.Errorf("AllowClient called %d times for the slow key; want 1", n)
	}
}

// TestDisconnectClient checks that dropping a connected client
// removes it from the server and stops its traffic, while leaving
// other clients untouched.
func TestDisconnectClient(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	var allow KeySet
	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: reg, AllowClient: allow.Contains}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) func(net.Conn) {
		if port != 80 {
			return nil
		}
		return func(c net.Conn) {
			io.WriteString(c, "hello\n")
			c.Close()
		}
	}
	if s.DisconnectClient(key.NewNode().Public()) {
		t.Error("DisconnectClient before Start reported a connected client")
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	revokedKey := key.NewNode()
	revoked := &Client{Server: s.TailcatAddr(), Key: revokedKey, Logf: mkLogger(t, "revoked")}
	t.Cleanup(func() { revoked.Close() })
	kept := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "kept")}
	t.Cleanup(func() { kept.Close() })
	allow.Add(revoked.PublicKey())
	allow.Add(kept.PublicKey())

	PingForTest(t, s, revoked)
	PingForTest(t, s, kept)
	if _, ok := s.Status().Peer[revoked.PublicKey()]; !ok {
		t.Fatal("revoked client not a peer before removal")
	}

	// Revoke: stop admitting the key, then drop the live client.
	allow.Remove(revoked.PublicKey())
	if !s.DisconnectClient(revoked.PublicKey()) {
		t.Fatal("DisconnectClient reported the revoked client as not connected")
	}
	if s.DisconnectClient(revoked.PublicKey()) {
		t.Fatal("second DisconnectClient reported the revoked client as still connected")
	}

	if _, ok := s.Status().Peer[revoked.PublicKey()]; ok {
		t.Fatal("revoked client still reported as a peer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if conn, err := revoked.DialTCPPort(ctx, 80); err == nil {
		conn.Close()
		t.Fatal("revoked client dialed the server after removal")
	}
	cancel()

	// A fresh client presenting the revoked key is ignored at the meow.
	again := &Client{Server: s.TailcatAddr(), Key: revokedKey, Logf: mkLogger(t, "again")}
	t.Cleanup(func() { again.Close() })
	pingRejectedForTest(t, s, again)

	// The other client is unaffected.
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := kept.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatalf("kept client DialTCPPort = %v", err)
	}
	if got, _ := io.ReadAll(conn); string(got) != "hello\n" {
		t.Fatalf("kept client read %q; want %q", got, "hello\n")
	}
}

// TestDisconnectClientDuringAllowClient checks that a client revoked
// while its AllowClient call is in flight isn't admitted on that call's
// answer, whether the client is new or was set aside as idle, and that
// it can still connect if allowed again.
func TestDisconnectClientDuringAllowClient(t *testing.T) {
	t.Parallel()
	for _, setAside := range []bool{false, true} {
		t.Run(fmt.Sprintf("setAside=%v", setAside), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				testDisconnectClientDuringAllowClient(t, setAside)
			})
		})
	}
}

func testDisconnectClientDuringAllowClient(t *testing.T, setAside bool) {
	mn := newMemNetForTest(t)
	s := mn.newServer(t, "server")
	var allow KeySet
	var block atomic.Bool // whether AllowClient holds its answer until release
	var calls atomic.Int32
	release := make(chan struct{})
	s.AllowClient = func(k key.NodePublic) bool {
		calls.Add(1)
		ok := allow.Contains(k)
		if block.Load() {
			<-release
		}
		return ok
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	nodeKey := key.NewNode()
	pub := nodeKey.Public()
	allow.Add(pub)

	if setAside {
		PingForTest(t, s, mn.newClient(t, s, nodeKey, "old"))
		time.Sleep(2 * clientIdleTimeout)
		synctest.Wait()
		if connected, dormant := s.clientStatesForTest(pub); connected || !dormant {
			t.Fatalf("idle client: connected=%v, dormant=%v; want set aside", connected, dormant)
		}
	}

	calls.Store(0)
	block.Store(true)
	c := mn.newClient(t, s, nodeKey, "client")
	ctx, cancel := context.WithCancel(context.Background())
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		c.Ping(ctx)
	}()
	defer func() {
		cancel()
		<-pingDone
	}()

	// Revoke the key while the hook is holding its answer, which is yes.
	// The client keeps meowing once a second, before and after.
	time.Sleep(5 * time.Second)
	allow.Remove(pub)
	if got := s.DisconnectClient(pub); got != setAside {
		t.Errorf("DisconnectClient = %v; want %v", got, setAside)
	}
	time.Sleep(5 * time.Second)
	if n := calls.Load(); n != 1 {
		t.Errorf("AllowClient called %d times while its first call was pending; want 1", n)
	}

	block.Store(false)
	close(release)
	synctest.Wait()
	if connected, dormant := s.clientStatesForTest(pub); connected || dormant {
		t.Errorf("revoked client: connected=%v, dormant=%v; want neither", connected, dormant)
	}

	// The disconnect applies only to the pending call.
	allow.Add(pub)
	PingForTest(t, s, c)
}

// TestClientRestartSameKey checks that when a client process restarts
// with the same node key, the server stops using the old process's
// direct UDP path as soon as the new process's meow arrives. The server
// used to keep that path, so its WireGuard handshake response could go
// to a dead port and the new client waited for the handshake retry,
// about 5 s.
//
// It runs in a [synctest] bubble on an in-memory network, so its time
// is fake: the sleeps and timeouts cost nothing, and a 5 s handshake
// retry is measured exactly.
func TestClientRestartSameKey(t *testing.T) {
	t.Parallel()
	synctest.Test(t, testClientRestartSameKey)
}

func testClientRestartSameKey(t *testing.T) {
	mn := newMemNetForTest(t)
	s := mn.newServer(t, "server")
	s.OnTCP = func(port uint16) func(net.Conn) {
		if port != 80 {
			return nil
		}
		return func(c net.Conn) {
			io.WriteString(c, "hello\n")
			c.Close()
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	dial := func(c *Client, timeout time.Duration) (time.Duration, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		t0 := time.Now()
		conn, err := c.DialTCPPort(ctx, 80)
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(timeout))
		got, err := io.ReadAll(conn)
		if err != nil {
			return 0, err
		}
		if string(got) != "hello\n" {
			return 0, fmt.Errorf("read %q; want %q", got, "hello\n")
		}
		return time.Since(t0), nil
	}

	nodeKey := key.NewNode()

	// serverPath reports the direct address the server uses for nodeKey,
	// or "" if it sends over DERP.
	serverPath := func() string {
		if ps, ok := s.Status().Peer[nodeKey.Public()]; ok {
			return ps.CurAddr
		}
		return ""
	}
	// waitDirect waits until c and the server both use a direct path and
	// returns the server's address for c.
	waitDirect := func(c *Client) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			res, err := c.DiscoPing(ctx)
			cancel()
			if err == nil && res.Endpoint != "" {
				if p := serverPath(); p != "" {
					return p
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("no direct path both ways (last ping %+v, %v; server path %q)", res, err, serverPath())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	prev := mn.newClient(t, s, nodeKey, "client0")
	PingForTest(t, s, prev)
	if _, err := dial(prev, 10*time.Second); err != nil {
		t.Fatalf("client0: %v", err)
	}

	// Restart twice, so the second restart replaces a client that was
	// itself a restart.
	for i := 1; i <= 2; i++ {
		oldPath := waitDirect(prev)

		// Another meow from the same Client, like a retry or a later
		// Ping, must keep the direct path.
		MeowForTest(t, s, prev)
		if p := serverPath(); p == "" {
			t.Errorf("client%d: a repeated meow from the same Client dropped its direct path %s", i-1, oldPath)
		}

		prev.Close()
		// WireGuard rounds handshake timestamps down to about 16.8 ms and
		// rejects one that isn't newer than the last from the same key
		// as a replay. A real process restart takes longer than that.
		time.Sleep(50 * time.Millisecond)

		name := fmt.Sprintf("client%d", i)
		c := mn.newClient(t, s, nodeKey, name)

		// Hand the new process's meow to the server before the client goes
		// on the network. Once it is up, the client advertises its endpoints,
		// and on a fast machine the server can find the new path that way
		// before the first dial, which hides the bug. Here only the meow can
		// make the server drop the previous process's path.
		MeowForTest(t, s, c)
		if p := serverPath(); p == oldPath {
			t.Errorf("%s: after the new process's meow, the server still sends to the previous process at %s", name, p)
		}

		PingForTest(t, s, c)
		d, err := dial(c, 10*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("%s dialed in %v", name, d)
		prev = c
	}
}

func TestUDP(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	type flow struct {
		local, remote netip.AddrPort
	}
	flows := make(chan flow, 2)
	handlerErr := make(chan error, 2)
	var onUDPCalls atomic.Int32

	s := &Server{Logf: mkLogger(t, "server"), Region: reg}
	t.Cleanup(func() { s.Close() })
	s.OnUDP = func(port uint16) func(ConnPacketConn) {
		onUDPCalls.Add(1)
		if port != 53 {
			return nil
		}
		return func(c ConnPacketConn) {
			defer c.Close()
			local, err := netip.ParseAddrPort(c.LocalAddr().String())
			if err != nil {
				handlerErr <- err
				return
			}
			remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
			if err != nil {
				handlerErr <- err
				return
			}
			flows <- flow{local, remote}
			for range 2 {
				buf := make([]byte, 65535)
				n, err := c.Read(buf)
				if err != nil {
					handlerErr <- err
					return
				}
				if _, err := c.Write(buf[:n]); err != nil {
					handlerErr <- err
					return
				}
			}
			handlerErr <- nil
		}
	}
	s.ServedUDPPorts = []filter.PortRange{{First: 53, Last: 53}}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	clients := []*Client{
		{Server: s.ConnBlob(), Logf: mkLogger(t, "client1")},
		{Server: s.ConnBlob(), Logf: mkLogger(t, "client2")},
	}
	for _, c := range clients {
		t.Cleanup(func() { c.Close() })
		PingForTest(t, s, c)
		pc, err := c.DialUDPPort(t.Context(), 53)
		if err != nil {
			t.Fatalf("DialUDPPort: %v", err)
		}
		defer pc.Close()
		if err := pc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// MaxUDPPayload is the largest datagram that fits Tailcat's 1280-byte
		// IPv6 tunnel MTU without fragmentation.
		for _, payload := range [][]byte{[]byte("small datagram"), bytes.Repeat([]byte("m"), MaxUDPPayload)} {
			if n, err := pc.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("UDP Write = %d, %v; want %d, nil", n, err, len(payload))
			}
			got := make([]byte, len(payload)+1)
			n, err := pc.Read(got)
			if err != nil {
				t.Fatalf("UDP Read: %v", err)
			}
			if !bytes.Equal(got[:n], payload) {
				t.Fatalf("UDP echo = %d bytes; want %d-byte datagram", n, len(payload))
			}
		}
		gotFlow := <-flows
		if gotFlow.local != netip.AddrPortFrom(s.Addr(), 53) {
			t.Errorf("server flow local address = %v; want %v:53", gotFlow.local, s.Addr())
		}
		clientLocal, err := netip.ParseAddrPort(pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		if gotFlow.remote != clientLocal {
			t.Errorf("server flow remote address = %v; want client %v", gotFlow.remote, clientLocal)
		}
		if err := <-handlerErr; err != nil {
			t.Fatalf("UDP handler: %v", err)
		}
	}

	// Dialing a filtered UDP port creates a local socket immediately, but its
	// datagrams must be silently dropped before reaching OnUDP.
	pc, err := clients[0].DialUDPPort(t.Context(), 54)
	if err != nil {
		t.Fatalf("DialUDPPort(54): %v", err)
	}
	defer pc.Close()
	pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := pc.Write([]byte("drop me")); err != nil {
		t.Fatal(err)
	}
	if n, err := pc.Read(make([]byte, 32)); err == nil {
		t.Fatalf("filtered UDP read = %d, nil; want timeout", n)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("filtered UDP read error = %v; want timeout", err)
	}
	if got := onUDPCalls.Load(); got != int32(len(clients)) {
		t.Fatalf("OnUDP called %d times; want %d served flows and no filtered flow", got, len(clients))
	}
}

func TestUDPForward(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := backend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := backend.WriteToUDP(buf[:n], src); err != nil {
				return
			}
		}
	}()
	backendAddr := backend.LocalAddr().(*net.UDPAddr).AddrPort()

	s := &Server{Logf: mkLogger(t, "server"), Region: reg}
	t.Cleanup(func() { s.Close() })
	s.OnUDPForward = func(dst netip.AddrPort) func(ConnPacketConn) {
		if dst != backendAddr {
			return nil
		}
		return func(c ConnPacketConn) {
			upstream, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst))
			if err != nil {
				c.Close()
				return
			}
			ProxyPacketConns(c, upstream)
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.ConnBlob(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	forwarded, err := c.DialUDP(t.Context(), backendAddr)
	if err != nil {
		t.Fatalf("DialUDP(%v): %v", backendAddr, err)
	}
	defer forwarded.Close()
	forwarded.SetDeadline(time.Now().Add(5 * time.Second))
	const payload = "forwarded datagram"
	if _, err := forwarded.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := forwarded.Read(buf)
	if err != nil {
		t.Fatalf("reading forwarded UDP echo: %v", err)
	}
	if got := string(buf[:n]); got != payload {
		t.Fatalf("forwarded UDP echo = %q; want %q", got, payload)
	}
}

func TestUDPIdleTimeout(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	handlerStarted := make(chan struct{})
	handlerDone := make(chan error, 1)
	s := &Server{
		Logf:           mkLogger(t, "server"),
		Region:         reg,
		UDPIdleTimeout: 50 * time.Millisecond,
		OnUDP: func(port uint16) func(ConnPacketConn) {
			if port != 53 {
				return nil
			}
			return func(c ConnPacketConn) {
				defer c.Close()
				close(handlerStarted)
				buf := make([]byte, 1)
				if _, err := c.Read(buf); err != nil {
					handlerDone <- err
					return
				}
				_, err := c.Read(buf)
				handlerDone <- err
			}
		},
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.ConnBlob(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	pc, err := c.DialUDPPort(t.Context(), 53)
	if err != nil {
		t.Fatalf("DialUDPPort: %v", err)
	}
	defer pc.Close()
	if _, err := pc.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handlerStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("UDP handler did not start")
	}
	select {
	case err := <-handlerDone:
		if err == nil {
			t.Fatal("UDP flow ended without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UDP flow did not time out")
	}
}

func TestServerRejectsNegativeUDPIdleTimeout(t *testing.T) {
	s := &Server{UDPIdleTimeout: -time.Second}
	if err := s.Start(); err == nil {
		t.Fatal("Server.Start succeeded with a negative UDP idle timeout")
	}
}

func TestUDPIdleTimeoutDefault(t *testing.T) {
	if got := (&Server{}).udpIdleTimeout(); got != DefaultUDPIdleTimeout {
		t.Fatalf("zero UDPIdleTimeout = %v; want DefaultUDPIdleTimeout %v", got, DefaultUDPIdleTimeout)
	}
	const custom = 5 * time.Second
	if got := (&Server{UDPIdleTimeout: custom}).udpIdleTimeout(); got != custom {
		t.Fatalf("custom UDPIdleTimeout = %v; want %v", got, custom)
	}
}

func TestUDPForwardIdleTimeout(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := backend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := backend.WriteToUDP(buf[:n], src); err != nil {
				return
			}
		}
	}()
	backendAddr := backend.LocalAddr().(*net.UDPAddr).AddrPort()

	handlerDone := make(chan struct{})
	s := &Server{
		Logf:           mkLogger(t, "server"),
		Region:         reg,
		UDPIdleTimeout: 50 * time.Millisecond,
	}
	t.Cleanup(func() { s.Close() })
	s.OnUDPForward = func(dst netip.AddrPort) func(ConnPacketConn) {
		if dst != backendAddr {
			return nil
		}
		return func(c ConnPacketConn) {
			defer close(handlerDone)
			upstream, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst))
			if err != nil {
				c.Close()
				return
			}
			ProxyPacketConns(c, upstream)
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.ConnBlob(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	forwarded, err := c.DialUDP(t.Context(), backendAddr)
	if err != nil {
		t.Fatalf("DialUDP(%v): %v", backendAddr, err)
	}
	defer forwarded.Close()
	if err := forwarded.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const payload = "forwarded datagram"
	if _, err := forwarded.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := forwarded.Read(buf)
	if err != nil {
		t.Fatalf("reading forwarded UDP echo: %v", err)
	}
	if got := string(buf[:n]); got != payload {
		t.Fatalf("forwarded UDP echo = %q; want %q", got, payload)
	}
	// Now go idle: the server-side forward flow must time out and the
	// ProxyPacketConns handler must return.
	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("forwarded UDP flow did not time out")
	}
}

func TestUDPIdleTimeoutReset(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	handlerDone := make(chan error, 1)
	s := &Server{
		Logf:           mkLogger(t, "server"),
		Region:         reg,
		UDPIdleTimeout: 200 * time.Millisecond,
		OnUDP: func(port uint16) func(ConnPacketConn) {
			if port != 53 {
				return nil
			}
			return func(c ConnPacketConn) {
				defer c.Close()
				buf := make([]byte, 32)
				for {
					n, err := c.Read(buf)
					if err != nil {
						handlerDone <- err
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						handlerDone <- err
						return
					}
				}
			}
		},
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.ConnBlob(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	pc, err := c.DialUDPPort(t.Context(), 53)
	if err != nil {
		t.Fatalf("DialUDPPort: %v", err)
	}
	defer pc.Close()
	if err := pc.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Each exchange resets the 200ms idle timer; the flow must survive
	// well past the original deadline as long as activity continues.
	for i := range 4 {
		msg := []byte{byte('a' + i)}
		if _, err := pc.Write(msg); err != nil {
			t.Fatalf("UDP Write %d: %v", i, err)
		}
		buf := make([]byte, 32)
		n, err := pc.Read(buf)
		if err != nil {
			t.Fatalf("UDP Read %d (flow closed despite activity): %v", i, err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("UDP echo %d = %q; want %q", i, buf[:n], msg)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Now go idle: the server must close the flow.
	select {
	case err := <-handlerDone:
		if err == nil {
			t.Fatal("UDP flow ended without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("UDP flow did not time out after going idle")
	}
}

// TestHalfClose tests that a client's write shutdown (CloseWrite)
// propagates through the server's TCP proxying as a half-close
// rather than tearing down the whole connection: the backend must
// still be able to send its response after seeing the client's EOF,
// netcat style.
func TestHalfClose(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	// The backend reads until EOF and only then writes its response.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				got, err := io.ReadAll(c)
				if err != nil {
					t.Logf("backend read: %v", err)
					return
				}
				fmt.Fprintf(c, "read %d bytes", len(got))
			}()
		}
	}()

	s := &Server{Logf: mkLogger(t, "server"), Region: reg}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) (handler func(net.Conn)) {
		return func(c net.Conn) {
			backend, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Logf("backend dial: %v", err)
				c.Close()
				return
			}
			ProxyConns(c, backend)
		}
	}
	s.ServedTCPPorts = []filter.PortRange{{First: 80, Last: 80}}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatalf("DialTCPPort: %v", err)
	}
	defer conn.Close()

	const req = "hello, backend"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write: %v", err)
	}
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("conn type %T doesn't support CloseWrite", conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("reading response after half-close: %v", err)
	}
	if want := fmt.Sprintf("read %d bytes", len(req)); string(resp) != want {
		t.Fatalf("response = %q; want %q", resp, want)
	}

	// The packet filter (ServedTCPPorts) must drop SYNs to unserved
	// ports before they reach OnTCP, whose handler above would accept
	// any port. A filter drop is silent, so the dial must ride out
	// the context deadline rather than fail fast with a RST.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	c2, err := c.DialTCPPort(ctx2, 81)
	if err == nil {
		c2.Close()
		t.Fatal("dial to filtered port 81 unexpectedly succeeded")
	}
	if ctx2.Err() == nil {
		t.Fatalf("dial to filtered port 81 failed fast (%v); want silent drop until context deadline", err)
	}
}

func TestServerCloseClosesActiveConnections(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	clientKey := key.NewNode()
	accepted := make(chan net.Conn, 1)
	handlerDone := make(chan struct{})
	s := &Server{
		Logf:           mkLogger(t, "server"),
		Region:         reg,
		AllowClient:    func(k key.NodePublic) bool { return k == clientKey.Public() },
		ServedTCPPorts: []filter.PortRange{{First: 80, Last: 80}},
		OnTCP: func(port uint16) func(net.Conn) {
			if port != 80 {
				return nil
			}
			return func(conn net.Conn) {
				accepted <- conn
				defer close(handlerDone)
				var buf [1]byte
				_, _ = conn.Read(buf[:])
			}
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	c := &Client{Server: s.TailcatAddr(), Key: clientKey, Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientConn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatalf("DialTCPPort: %v", err)
	}
	t.Cleanup(func() { clientConn.Close() })

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
		t.Cleanup(func() { serverConn.Close() })
	case <-ctx.Done():
		t.Fatalf("waiting for accepted connection: %v", ctx.Err())
	}

	if err := s.Close(); err != nil {
		t.Fatalf("server Close: %v", err)
	}

	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server Close left an active netstack connection open")
	}
}

// TestCloseWithManyTimeWaitEndpoints checks that Server.Close and
// Client.Close return promptly when the netstack holds more TCP
// endpoints in TIME-WAIT than its 512-packet outbound queue. Before
// tailscale/tailscale#21668, netstack.Impl.Close blocked forever
// there (tailscale/tailcat#151).
func TestCloseWithManyTimeWaitEndpoints(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	clientKey := key.NewNode()
	s := &Server{
		Logf:           mkLogger(t, "server"),
		Region:         reg,
		AllowClient:    func(k key.NodePublic) bool { return k == clientKey.Public() },
		ServedTCPPorts: []filter.PortRange{{First: 80, Last: 80}},
		OnTCP: func(port uint16) func(net.Conn) {
			if port != 80 {
				return nil
			}
			// Closing first puts the server's endpoint in TIME-WAIT.
			return func(conn net.Conn) { conn.Close() }
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	c := &Client{Server: s.TailcatAddr(), Key: clientKey, Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)

	st := tcpipStackOf(s.lb.ns)
	var got tcpip.TCPTimeWaitTimeoutOption
	if err := st.TransportProtocolOption(tcp.ProtocolNumber, &got); err != nil {
		t.Fatalf("getting TIME-WAIT timeout: %v", err)
	}
	if time.Duration(got) != tcpTimeWaitTimeout {
		t.Errorf("TIME-WAIT timeout = %v; want %v", time.Duration(got), tcpTimeWaitTimeout)
	}
	// Restore gVisor's default for this test so no endpoint leaves
	// TIME-WAIT before Close, however slowly the dials below go.
	long := tcpip.TCPTimeWaitTimeoutOption(tcp.DefaultTCPTimeWaitTimeout)
	if err := s.lb.ns.SetTransportProtocolOption(tcp.ProtocolNumber, &long); err != nil {
		t.Fatalf("setting TIME-WAIT timeout: %v", err)
	}

	const numConns = 600 // more than netstack's 512-packet outbound queue
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// A dial whose ephemeral port matches a server endpoint still in
	// TIME-WAIT has its SYN dropped (gvisor/gvisor#15013), so bound each
	// dial and retry on failure until numConns connections complete.
	var completed atomic.Int64
	var wg sync.WaitGroup
	for range 32 { // dial concurrency
		wg.Go(func() {
			for completed.Load() < numConns && ctx.Err() == nil {
				dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
				conn, err := c.DialTCPPort(dctx, 80)
				dcancel()
				if err != nil {
					continue
				}
				// Wait for the server's FIN so the server closed first.
				_, err = io.Copy(io.Discard, conn)
				conn.Close()
				if err == nil {
					completed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if n := completed.Load(); n < numConns {
		t.Fatalf("completed %d connections; want %d", n, numConns)
	}

	timeWait := func() (n int) {
		for _, ep := range st.RegisteredEndpoints() {
			if se, ok := ep.(interface{ State() uint32 }); ok && tcp.EndpointState(se.State()) == tcp.StateTimeWait {
				n++
			}
		}
		return n
	}
	// The server endpoints enter TIME-WAIT once they process the
	// client's FIN, which may lag the client's Close.
	for timeWait() < numConns {
		if ctx.Err() != nil {
			t.Fatalf("got %d server endpoints in TIME-WAIT; want %d", timeWait(), numConns)
		}
		time.Sleep(10 * time.Millisecond)
	}

	closed := make(chan error, 2)
	go func() { closed <- s.Close() }()
	go func() { closed <- c.Close() }()
	for range 2 {
		select {
		case err := <-closed:
			if err != nil {
				t.Errorf("Close: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Close hung with many TCP endpoints in TIME-WAIT")
		}
	}
}

func TestAddr(t *testing.T) {
	akey := func(a [32]byte) NodePublic {
		return NodePublic{key.NodePublicFromRaw32(mem.B(a[:]))}
	}
	tests := []struct {
		name string
		ci   ConnInfo
		want Addr      // if non-empty, check exact encoding
		back *ConnInfo // if non-nil, round-tripped form we want
	}{
		{
			name: "just_key",
			ci: ConnInfo{
				ServerPublic: akey([32]byte{1: 1, 2: 2, 31: 31}),
			},
			want: "tcoWFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHw",
		},
		{
			name: "key_with_full_custom_region",
			ci: ConnInfo{
				ServerPublic: akey([32]byte{1: 1, 2: 2, 31: 31}),
				Region: []*tailcfg.DERPRegion{
					{
						Nodes: []*tailcfg.DERPNode{
							{
								Name:     "1a",
								IPv4:     "400.400.400.400",
								HostName: "my-derp.custom.example",
							},
							{
								Name:     "1b",
								IPv4:     "400.400.400.400",
								HostName: "my-derp2.custom.example",
							},
						},
					},
				},
			},
			back: &ConnInfo{
				ServerPublic: akey([32]byte{1: 1, 2: 2, 31: 31}),
				Region: []*tailcfg.DERPRegion{
					{
						RegionID:   1,
						RegionCode: "1",
						Nodes: []*tailcfg.DERPNode{
							{
								RegionID: 1,
								Name:     "my-derp.custom.example",
								IPv4:     "400.400.400.400",
								HostName: "my-derp.custom.example",
							},
							{
								RegionID: 1,
								Name:     "my-derp2.custom.example",
								IPv4:     "400.400.400.400",
								HostName: "my-derp2.custom.example",
							},
						},
					},
				},
			},
		},

		{
			name: "remove_implicit_fields_on_marshal",
			ci: ConnInfo{
				ServerPublic: akey([32]byte{1: 1, 2: 2, 31: 31}),
				Region: []*tailcfg.DERPRegion{
					{
						RegionID:   123,
						RegionName: "Seattle",
						Nodes: []*tailcfg.DERPNode{
							{
								RegionID: 123,
								Name:     "1a",
								HostName: "tc1a.ipn.dev",
							},
							{
								RegionID: 123,
								Name:     "1b",
								HostName: "derp1b.tailscale.com",
							},
						},
					},
				},
			},
			back: &ConnInfo{
				ServerPublic: akey([32]byte{1: 1, 2: 2, 31: 31}),
				Region: []*tailcfg.DERPRegion{
					{
						RegionID:   1,
						RegionCode: "1",
						Nodes: []*tailcfg.DERPNode{
							{
								RegionID: 1,
								Name:     "tc1a.ipn.dev",
								HostName: "tc1a.ipn.dev",
							},
							{
								RegionID: 1,
								Name:     "derp1b.tailscale.com",
								HostName: "derp1b.tailscale.com",
							},
						},
					},
				},
			},
		},

		{
			name: "region_id",
			ci: ConnInfo{
				ServerPublic: akey([32]byte{1: 1, 2: 2, 31: 31}),
				RegionID:     10,
			},
			want: "tcomFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH2FpCg",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.ci.Addr()
			t.Logf("length: %v (%v)", len(got), got)
			if tt.want != "" && got != tt.want {
				t.Fatalf("ConnInfo.Addr marshal wrong.\n got: %s\nwant: %s\n", got, tt.want)
			}

			gotCI, err := ParseAddr(got)
			if err != nil {
				t.Fatalf("ParseAddr: %v", err)
			}
			want := tt.ci
			if tt.back != nil {
				want = *tt.back
			}
			if diff := cmp.Diff(want, gotCI); diff != "" {
				t.Errorf("ParseAddr result back diff:\n%s", diff)
			}
		})
	}
}

func TestAddrSeparateDiscoKey(t *testing.T) {
	priv := key.NewNode()
	discoPub := DiscoPublicForNode(priv)
	ci := ConnInfo{
		ServerPublic:      NodePublic{priv.Public()},
		ServerDiscoPublic: discoPub,
		RegionID:          10,
	}
	got, err := ParseAddr(ci.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if !got.ServerDiscoPublic.Equal(discoPub) {
		t.Fatalf("disco public key changed in round trip: got %v, want %v", got.ServerDiscoPublic, discoPub)
	}
	if got.ServerDiscoPublic.Raw32() == got.ServerPublic.Raw32() {
		t.Fatal("server disco public key exposes the server node public key")
	}
	if again := DiscoPublicForNode(priv); !again.Equal(discoPub) {
		t.Fatal("disco key derivation is not stable")
	}
	// Reproduce the report's reconstruction strategy: treating the public
	// key visible in a direct-path disco frame as the server node key must
	// not recover the tailcat address.
	reconstructed := (&ConnInfo{
		ServerPublic: NodePublic{key.NodePublicFromRaw32(mem.B(discoPub.AppendTo(nil)))},
		RegionID:     ci.RegionID,
	}).Addr()
	if reconstructed == ci.Addr() {
		t.Fatal("disco public key can reconstruct the tailcat address")
	}
}

func TestAddrPresharedKey(t *testing.T) {
	psk := NewPresharedKey()
	if psk.IsZero() {
		t.Fatal("NewPresharedKey returned zero")
	}
	priv := NewPrivateKey()
	priv.Public.PresharedKey = psk
	priv.Public.RegionID = 10

	got, err := ParseAddr(priv.Public.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if !got.PresharedKey.Equal(psk) {
		t.Fatalf("pre-shared key changed in address round trip: got %x, want %x", got.PresharedKey, psk)
	}

	j, err := json.Marshal(priv)
	if err != nil {
		t.Fatal(err)
	}
	var back PrivateKey
	if err := json.Unmarshal(j, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Public.PresharedKey.Equal(psk) {
		t.Fatalf("pre-shared key changed in JSON round trip: got %x, want %x", back.Public.PresharedKey, psk)
	}
	if !strings.Contains(string(j), `"PresharedKey":"psk:`) {
		t.Fatalf("JSON pre-shared key is not in typed text form: %s", j)
	}

	withoutPSK := priv.Public
	withoutPSK.PresharedKey = PresharedKey{}
	if got, want := len(withoutPSK.Addr()), len(priv.Public.Addr()); got >= want {
		t.Errorf("address without PSK length = %d; want less than %d", got, want)
	}
}

func TestClientRejectsLegacyAddr(t *testing.T) {
	legacy := (&ConnInfo{
		ServerPublic: NodePublic{key.NewNode().Public()},
		RegionID:     10,
	}).Addr()
	c := NewClient(legacy)
	_, err := c.Ping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "legacy tailcat address") {
		t.Fatalf("Ping error = %v; want legacy address rejection", err)
	}
}

func TestClientAcceptsAddrWithoutPresharedKey(t *testing.T) {
	priv := key.NewNode()
	addr := (&ConnInfo{
		ServerPublic:      NodePublic{priv.Public()},
		ServerDiscoPublic: DiscoPublicForNode(priv),
		RegionID:          10,
	}).Addr()
	c := NewClient(addr)
	c.Logf = mkLogger(t, "client")
	c.startMu.Lock()
	err := c.initLocked()
	c.startMu.Unlock()
	if err != nil {
		t.Fatalf("initLocked: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if !c.lb.presharedKey.IsZero() {
		t.Fatal("client configured a PSK for an address without one")
	}
}

func TestParseAddrMalformedPublicKey(t *testing.T) {
	for name, keyBytes := range map[string][]byte{
		"short": make([]byte, key.NodePublicRawLen-1),
		"long":  make([]byte, key.NodePublicRawLen+1),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := cbor.Marshal(map[string][]byte{"p": keyBytes})
			if err != nil {
				t.Fatal(err)
			}
			addr := Addr("tc" + base64.RawURLEncoding.EncodeToString(raw))
			assertParseError := func(name string, parse func() error) {
				t.Helper()
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("%s panicked: %v", name, r)
					}
				}()
				if err := parse(); err == nil {
					t.Errorf("%s unexpectedly accepted malformed public key", name)
				}
			}
			assertParseError("ParseAddr", func() error {
				_, err := ParseAddr(addr)
				return err
			})
			assertParseError("ParseAddrRaw", func() error {
				_, err := ParseAddrRaw(addr)
				return err
			})
		})
	}
}

func TestParseAddrMalformedDiscoPublicKey(t *testing.T) {
	for name, keyBytes := range map[string][]byte{
		"short": make([]byte, key.DiscoPublicRawLen-1),
		"long":  make([]byte, key.DiscoPublicRawLen+1),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := cbor.Marshal(map[string][]byte{
				"p": key.NewNode().Public().AppendTo(nil),
				"k": keyBytes,
			})
			if err != nil {
				t.Fatal(err)
			}
			addr := Addr("tc" + base64.RawURLEncoding.EncodeToString(raw))
			if _, err := ParseAddr(addr); err == nil {
				t.Fatal("ParseAddr unexpectedly accepted malformed disco public key")
			}
		})
	}
}

func TestParseAddrMalformedPresharedKey(t *testing.T) {
	for name, keyBytes := range map[string][]byte{
		"short": make([]byte, presharedKeyLen-1),
		"long":  make([]byte, presharedKeyLen+1),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := cbor.Marshal(map[string][]byte{
				"p": key.NewNode().Public().AppendTo(nil),
				"q": keyBytes,
			})
			if err != nil {
				t.Fatal(err)
			}
			addr := Addr("tc" + base64.RawURLEncoding.EncodeToString(raw))
			if _, err := ParseAddr(addr); err == nil {
				t.Fatal("ParseAddr unexpectedly accepted malformed pre-shared key")
			}
		})
	}
}

func TestPeerConfigIncludesPresharedKey(t *testing.T) {
	server := key.NewNode().Public()
	psk := NewPresharedKey()
	b := &locoBackend{serverPub: server, presharedKey: psk}
	conf, ok := b.peerConfig(server)
	if !ok {
		t.Fatal("peerConfig did not find server peer")
	}
	if conf.PresharedKey != device.NoisePresharedKey(psk) {
		t.Fatalf("peerConfig pre-shared key = %x, want %x", conf.PresharedKey, psk)
	}
}

func TestAddrHybrid(t *testing.T) {
	priv := NewPrivateKey()
	priv.Public.RegionID = 10
	classic := priv.Public
	hybrid := priv.Public
	hybrid.Hybrid = true

	got, err := ParseAddr(hybrid.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Hybrid {
		t.Error("Hybrid lost in address round trip")
	}
	if want := classic.PresharedKey.ForHybrid(); !got.PresharedKey.Equal(want) {
		t.Errorf("hybrid pre-shared key = %x; want %x", got.PresharedKey, want)
	}
	if got, err := ParseAddr(classic.Addr()); err != nil || got.Hybrid {
		t.Errorf("classic address parsed as Hybrid=%v, %v; want false, nil", got.Hybrid, err)
	}

	noPSK := hybrid
	noPSK.PresharedKey = PresharedKey{}
	if got, err := ParseAddr(noPSK.Addr()); err != nil || !got.Hybrid || !got.PresharedKey.IsZero() {
		t.Errorf("hybrid address without PSK parsed as Hybrid=%v, PSK %x, %v; want true, zero, nil", got.Hybrid, got.PresharedKey, err)
	}

	// The CBOR bool costs 2 bytes; the shorter key saves 16.
	if got, want := len(hybrid.Addr()), len(classic.Addr())-18; got > want {
		t.Errorf("hybrid address length = %d; want at most %d", got, want)
	}
}

// TestOldClientsRejectHybridAddr verifies that tailcat clients from before
// the hybrid handshake, which decoded the pre-shared key straight into a
// [PresharedKey], fail to parse a hybrid address instead of trying a
// classic handshake the server never answers.
func TestOldClientsRejectHybridAddr(t *testing.T) {
	type oldWireConnInfo struct {
		ServerPublic      NodePublic    `cbor:"p"`
		ServerDiscoPublic *DiscoPublic  `cbor:"k,omitempty"`
		PresharedKey      *PresharedKey `cbor:"q,omitempty"`
		RegionID          int64         `cbor:"i,omitempty"`
	}
	decodeOld := func(a Addr) error {
		x, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(string(a), "tc"))
		if err != nil {
			t.Fatal(err)
		}
		return cbor.Unmarshal(x, new(oldWireConnInfo))
	}

	priv := NewPrivateKey()
	priv.Public.RegionID = 10
	if err := decodeOld(priv.Public.Addr()); err != nil {
		t.Fatalf("old decoder rejected classic address: %v", err)
	}
	priv.Public.Hybrid = true
	if err := decodeOld(priv.Public.Addr()); err == nil {
		t.Fatal("old decoder accepted hybrid address")
	}
}

func TestParseAddrMalformedHybrid(t *testing.T) {
	for name, fields := range map[string]map[string]any{
		"long-psk":          {"y": true, "q": make([]byte, presharedKeyLen)},
		"classic-short-psk": {"q": make([]byte, hybridPresharedKeyLen)},
	} {
		t.Run(name, func(t *testing.T) {
			fields["p"] = key.NewNode().Public().AppendTo(nil)
			raw, err := cbor.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			addr := Addr("tc" + base64.RawURLEncoding.EncodeToString(raw))
			if _, err := ParseAddr(addr); err == nil {
				t.Fatal("ParseAddr unexpectedly accepted malformed hybrid address")
			}
		})
	}
}

func TestPeerConfigHybrid(t *testing.T) {
	server := key.NewNode().Public()
	b := &locoBackend{serverPub: server, presharedKey: NewPresharedKey(), hybrid: true}
	conf, ok := b.peerConfig(server)
	if !ok {
		t.Fatal("peerConfig did not find server peer")
	}
	if !conf.Hybrid {
		t.Fatal("peerConfig Hybrid = false; want true")
	}
}

// TestHybridTunnel verifies that a hybrid server and client complete a
// hybrid WireGuard handshake, and that a client using the classic
// handshake with the same keys cannot reach the server.
func TestHybridTunnel(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	s := &Server{Logf: mkLogger(t, "server"), Region: dm.Regions[1], Hybrid: true}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) (handler func(net.Conn)) {
		return func(c net.Conn) {
			io.WriteString(c, "hybrid hello")
			c.Close()
		}
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	ci, err := ParseAddr(s.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	if !ci.Hybrid {
		t.Fatal("hybrid server's address isn't hybrid")
	}

	classicInfo := ci
	classicInfo.Hybrid = false
	classic := &Client{Server: classicInfo.Addr(), Logf: mkLogger(t, "classic-client")}
	PingForTest(t, s, classic) // the pre-WireGuard discovery handshake still works
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	if conn, err := classic.DialTCPPort(ctx, 80); err == nil {
		conn.Close()
		t.Fatal("classic-handshake client established a tunnel with a hybrid server")
	}
	cancel()
	classic.Close()

	before := hybridResponderHandshakes()
	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(conn)
	if string(all) != "hybrid hello" {
		t.Fatalf("read %q, %v; want %q", all, err, "hybrid hello")
	}
	if after := hybridResponderHandshakes(); after <= before {
		t.Errorf("hybrid responder handshakes = %d, unchanged from before the dial", after)
	}
}

// hybridResponderHandshakes returns wireguard-go's process-wide count of
// completed hybrid handshakes in which it was the responder.
func hybridResponderHandshakes() int64 {
	for _, m := range clientmetric.Metrics() {
		if m.Name() == "wireguard_handshake_hybrid_responder_completed" {
			return m.Value()
		}
	}
	return 0
}

// TestFetchDERPMapMemoryCache verifies the default in-memory DERP map
// cache: a second fetch of the same URL within the freshness window
// makes no network request.
func TestFetchDERPMapMemoryCache(t *testing.T) {
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		fmt.Fprint(w, `{"Regions":{"1":{"RegionID":1}}}`)
	}))
	defer srv.Close()

	for range 2 {
		dm, err := FetchDERPMap(context.Background(), DERPMapURL(srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		if len(dm.Regions) != 1 {
			t.Fatalf("got %d regions; want 1", len(dm.Regions))
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("fetches = %d; want 1", n)
	}
}

// TestParseAddrNullInArrays checks that ParseAddr rejects addresses whose
// region or node arrays contain a CBOR null. Those decode to nil pointers, and
// before this was checked they panicked when dereferenced. Addrs come from
// untrusted places, so a panic here takes down the process.
func TestParseAddrNullInArrays(t *testing.T) {
	addr := func(t *testing.T, m map[string]any) Addr {
		t.Helper()
		b, err := cbor.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return Addr("tc" + base64.RawURLEncoding.EncodeToString(b))
	}
	pub := key.NewNode().Public().AppendTo(nil)

	tests := []struct {
		name string
		addr Addr
	}{
		{
			name: "null_region",
			addr: addr(t, map[string]any{"p": pub, "r": []any{nil}}),
		},
		{
			name: "null_node",
			addr: addr(t, map[string]any{"p": pub, "r": []any{
				map[string]any{"i": 1, "N": []any{nil}},
			}}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseAddr(tt.addr); err == nil {
				t.Fatal("ParseAddr succeeded; want an error")
			}
		})
	}
}

// TestParseAddrRawKeepsNulls documents that the raw form stays permissive:
// "tailcat parse" is a diagnostic for looking at a broken address, so it shows the
// nulls instead of rejecting them.
func TestParseAddrRawKeepsNulls(t *testing.T) {
	b, err := cbor.Marshal(map[string]any{
		"p": key.NewNode().Public().AppendTo(nil),
		"r": []any{nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := Addr("tc" + base64.RawURLEncoding.EncodeToString(b))
	got, err := ParseAddrRaw(addr)
	if err != nil {
		t.Fatalf("ParseAddrRaw: %v", err)
	}
	w, ok := got.(*wireConnInfo)
	if !ok {
		t.Fatalf("got %T; want *wireConnInfo", got)
	}
	if len(w.Region) != 1 || w.Region[0] != nil {
		t.Errorf("Region = %v; want a single nil element", w.Region)
	}
}

func TestPeerKey(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	type peerKey struct {
		key key.NodePublic
		ok  bool
	}
	tcpKey := make(chan peerKey, 1)
	udpKey := make(chan peerKey, 1)

	s := &Server{Logf: mkLogger(t, "server"), Region: reg}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) func(net.Conn) {
		return func(c net.Conn) {
			defer c.Close()
			k, ok := s.PeerKey(c.RemoteAddr())
			tcpKey <- peerKey{k, ok}
		}
	}
	s.OnUDP = func(port uint16) func(ConnPacketConn) {
		return func(c ConnPacketConn) {
			defer c.Close()
			k, ok := s.PeerKey(c.RemoteAddr())
			udpKey <- peerKey{k, ok}
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	want := c.PublicKey()

	conn, err := c.DialTCPPort(t.Context(), 80)
	if err != nil {
		t.Fatalf("DialTCPPort: %v", err)
	}
	io.Copy(io.Discard, conn)
	conn.Close()

	pc, err := c.DialUDPPort(t.Context(), 53)
	if err != nil {
		t.Fatalf("DialUDPPort: %v", err)
	}
	defer pc.Close()
	if _, err := pc.Write([]byte("hello")); err != nil {
		t.Fatalf("UDP Write: %v", err)
	}

	for _, tt := range []struct {
		proto string
		ch    chan peerKey
	}{
		{"TCP", tcpKey},
		{"UDP", udpKey},
	} {
		select {
		case got := <-tt.ch:
			if !got.ok {
				t.Errorf("PeerKey on %s: ok=false; want the client's key", tt.proto)
				continue
			}
			if got.key != want {
				t.Errorf("PeerKey on %s = %v; want %v", tt.proto, got.key, want)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("timeout waiting for the %s handler", tt.proto)
		}
	}
}

// clientStatesForTest reports whether the server has k as a connected
// client and whether it has k set aside as idle.
func (s *Server) clientStatesForTest(k key.NodePublic) (connected, dormant bool) {
	s.lb.mu.Lock()
	defer s.lb.mu.Unlock()
	_, connected = s.lb.clients[k]
	_, dormant = s.lb.dormant[k]
	return connected, dormant
}

// TestIdleClientsSetAside checks that the server sets aside clients
// with no connections, that it takes one back when it dials again
// (without a new meow, which a client sends only once), unless
// AllowClient now rejects it, and that a client with an open but
// quiet connection is left alone.
func TestIdleClientsSetAside(t *testing.T) {
	t.Parallel()
	synctest.Test(t, testIdleClientsSetAside)
}

func testIdleClientsSetAside(t *testing.T) {
	mn := newMemNetForTest(t)
	s := mn.newServer(t, "server")
	var allow KeySet
	s.AllowClient = allow.Contains
	s.OnTCP = func(port uint16) func(net.Conn) {
		switch port {
		case 80:
			return func(c net.Conn) {
				io.WriteString(c, "hello\n")
				c.Close()
			}
		case 81:
			return func(c net.Conn) {
				io.Copy(io.Discard, c) // hold the connection open, quietly
				c.Close()
			}
		}
		return nil
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	newClient := func(name string) *Client {
		c := mn.newClient(t, s, key.NewNode(), name)
		allow.Add(c.PublicKey())
		return c
	}
	back := newClient("back")
	revoked := newClient("revoked")
	busy := newClient("busy")

	hello := func(c *Client, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		conn, err := c.DialTCPPort(ctx, 80)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(timeout))
		if got, err := io.ReadAll(conn); string(got) != "hello\n" {
			return fmt.Errorf("read %q, %v; want hello", got, err)
		}
		return nil
	}
	for _, c := range []*Client{back, revoked} {
		PingForTest(t, s, c)
		if err := hello(c, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	PingForTest(t, s, busy)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	held, err := busy.DialTCPPort(ctx, 81)
	if err != nil {
		t.Fatalf("busy client DialTCPPort = %v", err)
	}
	defer held.Close()

	// The sweep runs every quarter of clientIdleTimeout, so idle clients
	// are set aside within 1.25 timeouts. Wait twice that, in fake time.
	time.Sleep(2 * clientIdleTimeout)
	synctest.Wait()
	for _, c := range []*Client{back, revoked} {
		if connected, dormant := s.clientStatesForTest(c.PublicKey()); connected || !dormant {
			t.Fatalf("idle client: connected=%v, dormant=%v; want set aside", connected, dormant)
		}
	}
	if connected, dormant := s.clientStatesForTest(busy.PublicKey()); !connected || dormant {
		t.Errorf("client with an open connection: connected=%v, dormant=%v; want connected", connected, dormant)
	}

	// A set-aside client that dials again is taken back. Its first
	// packet is dropped, so this takes a WireGuard retransmit.
	if err := hello(back, 10*time.Second); err != nil {
		t.Fatalf("set-aside client dialing again: %v", err)
	}
	if connected, _ := s.clientStatesForTest(back.PublicKey()); !connected {
		t.Error("client that dialed again isn't connected")
	}

	// Unless AllowClient no longer admits it.
	allow.Remove(revoked.PublicKey())
	if err := hello(revoked, 10*time.Second); err == nil {
		t.Fatal("revoked client dialed the server after being set aside")
	}
	if connected, dormant := s.clientStatesForTest(revoked.PublicKey()); connected || dormant {
		t.Errorf("revoked client: connected=%v, dormant=%v; want neither", connected, dormant)
	}

	// The busy client's connection still works.
	if _, err := io.WriteString(held, "still here\n"); err != nil {
		t.Errorf("writing to the busy client's connection: %v", err)
	}
}

// TestCallMeMaybeOnlyToMeowingClient checks that when a client meows,
// the server sends its endpoints in a CallMeMaybe to that client only,
// not to every client it knows (which cost a busy server a DERP packet
// per known client for every new connection), including when a known
// client restarts. When the server's endpoints change, it still tells
// every client.
func TestCallMeMaybeOnlyToMeowingClient(t *testing.T) {
	t.Parallel()
	synctest.Test(t, testCallMeMaybeOnlyToMeowingClient)
}

func testCallMeMaybeOnlyToMeowingClient(t *testing.T) {
	mn := newMemNetForTest(t)
	s := mn.newServer(t, "server")
	var mu sync.Mutex
	sent := map[key.NodePublic]int{} // CallMeMaybes sent, by peer
	s.testHookCallMeMaybe = func(peer key.NodePublic) {
		mu.Lock()
		defer mu.Unlock()
		sent[peer]++
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	// Let the server settle on its endpoints before any client meows,
	// so that no endpoint change broadcasts to every client mid-test.
	time.Sleep(time.Minute)

	// takeSent waits for the bubble to go idle and returns, and resets,
	// the CallMeMaybes sent so far.
	takeSent := func() map[key.NodePublic]int {
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		m := maps.Clone(sent)
		clear(sent)
		return m
	}
	check := func(what string, want map[key.NodePublic]int) {
		t.Helper()
		if got := takeSent(); !maps.Equal(got, want) {
			t.Errorf("after %s, CallMeMaybes sent = %v; want %v", what, got, want)
		}
	}
	if got := takeSent(); len(got) != 0 {
		t.Fatalf("CallMeMaybes sent before any client = %v", got)
	}

	var keys []key.NodePrivate
	for i := range 3 {
		k := key.NewNode()
		keys = append(keys, k)
		name := fmt.Sprintf("client%d", i)
		PingForTest(t, s, mn.newClient(t, s, k, name))
		check(name+"'s meow", map[key.NodePublic]int{k.Public(): 1})
	}

	// A new process for a known key, as when a client with a saved key
	// restarts, needs our endpoints too, but the others don't.
	PingForTest(t, s, mn.newClient(t, s, keys[0], "client0-restarted"))
	check("client0's restart", map[key.NodePublic]int{keys[0].Public(): 1})

	// When the server's endpoints change, every client hears about it.
	s.lb.advertiseEndpoints(key.NodePublic{})
	all := map[key.NodePublic]int{}
	for _, k := range keys {
		all[k.Public()] = 1
	}
	check("an endpoint change", all)
}
