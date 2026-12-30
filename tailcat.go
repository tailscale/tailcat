// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package tailcat implements a control-plane-free network pipe built on
// Tailscale's data plane which provides encryption (WireGuard) and NAT traversal.
// This is the library behind the "tailcat" CLI command (cmd/tailcat).
//
// A [Server] listens for incoming clients via a DERP relay. Clients discover
// the server through a compact [Addr] (a tailcat address) that encodes the
// server's WireGuard and path-discovery public keys, optional WireGuard
// pre-shared key, and DERP region. DERP is used only for the initial
// bootstrap; once both sides learn each other's endpoints, Tailscale's
// magicsock layer upgrades to a direct peer-to-peer UDP path whenever possible,
// just like the normal Tailscale data plane. DERP remains available as a
// fallback relay if a direct path cannot be established.
//
// Once connected, the two sides exchange arbitrary TCP streams and UDP
// datagrams over the WireGuard tunnel with no Tailscale account or coordination
// server required.
// Optionally, the server can run an SSH server on port 22, either requiring
// authorized public keys or relying on the tunnel for client identity.
//
// The name "tailcat" is a nod to the classic "netcat" tool, but with
// Tailscale's WireGuard encryption + NAT traversal.
//
// Using Tailscale's DERP servers is not required; you can run your own DERP
// server and provide its region information in the tailcat address.
//
// This package has no API stability promises: types, functions, and
// the wire format may all change. See the Stability section of the
// README (https://github.com/tailscale/tailcat/#readme) for details,
// including the terms of Tailscale's public DERP relays.
package tailcat

import (
	"cmp"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/fxamacker/cbor/v2"
	"github.com/tailscale/wireguard-go/device"
	go4mem "go4.org/mem"
	"go4.org/netipx"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/netx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/nettype"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/mak"
	"tailscale.com/util/set"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/netstack"
	"tailscale.com/wgengine/router"
	"tailscale.com/wgengine/wgcfg"
)

// Verbose controls whether extra diagnostic logging is emitted during
// DERP region auto-detection (netcheck).
var Verbose = false

// DefaultDERPMapURL is the URL of the JSON-encoded [tailcfg.DERPMap]
// that [ConnInfo.Expand] fetches when no alternate DERP map source is
// specified via options.
const DefaultDERPMapURL = "https://tailcat.dev/derpmap.json"

// DERPMapURL is an option for [ConnInfo.Expand] specifying an
// alternate URL to fetch the DERP map from instead of
// [DefaultDERPMapURL].
type DERPMapURL string

// DERPMapCache is an option for [ConnInfo.Expand] and [FetchDERPMap]
// that caches fetched DERP maps. Without one, a process-wide
// in-memory cache is used; provide an implementation (like the
// tailcat CLI's on-disk one) to persist across processes.
// Implementations just store bytes; the freshness policy lives in the
// fetcher: a stored map younger than an hour is used without any
// network traffic, an older one is revalidated with If-None-Match
// (the ETag is opaque to us), and a stored map of any age is used as
// a fallback if the fetch fails or times out.
type DERPMapCache interface {
	// Get returns the previously stored DERP map response for url:
	// its raw JSON, the server's ETag (or ""), and when it was
	// stored. It returns ok == false if nothing usable is stored.
	Get(url string) (data []byte, etag string, storedAt time.Time, ok bool)

	// Put stores the DERP map response for url, replacing any prior
	// entry and marking it stored as of now. An empty etag means the
	// server sent none.
	Put(url string, data []byte, etag string) error
}

// derpMapCacheMaxAge is how old a cached DERP map may be and still be
// used without revalidating with the server.
const derpMapCacheMaxAge = time.Hour

// ExpandForServer is an option for [ConnInfo.Expand] that marks the
// DERP map fetch as being on behalf of a tailcat server (which will
// listen on the chosen region) rather than a client. It is sent as a
// hint header to the DERP map server.
var ExpandForServer expandForServer

type expandForServer struct{}

// Addr is a compact, URL-safe tailcat address that a server gives to clients
// so they can connect. It is the "tc"-prefixed base64url encoding of a
// CBOR-encoded [ConnInfo]. A typical Addr looks like "tcomFwWC…".
type Addr string

// ConnInfo describes how to reach a server: its WireGuard and path-discovery
// public keys, WireGuard pre-shared key, and which DERP relay region to use. It is serialized into an
// [Addr] for exchange,
// via the wire types in wire.go.
type ConnInfo struct {
	ServerPublic NodePublic // a key.NodePublic
	// ServerDiscoPublic is the server's public key for path discovery.
	// It is deliberately independent from ServerPublic: disco packets carry
	// this key in cleartext on direct UDP paths, while ServerPublic is the
	// unguessable part of the server's tailcat address.
	ServerDiscoPublic DiscoPublic // a key.DiscoPublic

	// PresharedKey is mixed into the WireGuard handshake. It is an independent
	// random secret, providing post-quantum confidentiality and preventing a
	// DERP operator that observes the peers' node public keys from joining the
	// tunnel. When non-zero, treat the entire tailcat address as a secret
	// because it contains this key. The zero value disables the pre-shared-key
	// layer for compatibility with old clients.
	PresharedKey PresharedKey

	// Hybrid is whether the server uses the experimental hybrid
	// post-quantum (ML-KEM-768) WireGuard handshake, which clients must
	// then use too: there is no fallback between handshake types. Its
	// post-quantum protection doesn't depend on the address staying
	// secret, so a hybrid address carries a shorter, 128-bit pre-shared
	// key (see [PresharedKey.ForHybrid]), if any.
	Hybrid bool `json:",omitempty"`

	// Region, if non-empty, lists the regions of a DERPMap.
	// Either Region or RegionID must be set. If Region is set
	// the client can avoid doing a lookup to discover the DERP map
	// but the tailcat address is longer.
	//
	// As of 2023-09-22, a maximum of 1 region may be provided.
	// In the future, a server might advertise its presence in
	// multiple DERP regions and clients could try them all.
	Region []*tailcfg.DERPRegion `json:",omitempty"`

	// RegionID lists the number of one of Tailscale's provided
	// DERP servers. If set, Region may be omitted and the tailcat address
	// is shorter, at the cost of the client needing to fetch
	// the derpmap from tailscale.com once at startup.
	// If -1 (for use when saving a keypair to disk for reuse later), a region
	// is selected automatically at startup based on latency.
	RegionID tailcfg.DERPRegionID `json:",omitempty"`
}

// NodePublic is a wrapper around key.NodePublic just so we can have a slightly
// smaller CBOR representation without the "np" prefix.
type NodePublic struct {
	key.NodePublic
}

// DiscoPublic is a wrapper around key.DiscoPublic that uses its raw 32-byte
// representation in tailcat addresses.
type DiscoPublic struct {
	key.DiscoPublic
}

const presharedKeyLen = device.NoisePresharedKeySize

// hybridPresharedKeyLen is the length of the pre-shared key in an address
// using the hybrid handshake. The key there only keeps strangers who know
// the server's public key, such as a DERP operator, out of the tunnel, so
// it doesn't need 256 bits. It still needs enough that it can't be guessed
// offline: any client the server admits gets a handshake response, from
// which it can test guesses at the key.
//
// Clients from before the hybrid handshake reject an address with a
// pre-shared key of this length, so they fail early with a parse error
// rather than retrying a handshake that can never succeed. (A hybrid
// address without a pre-shared key gets no such early failure.)
const hybridPresharedKeyLen = 16

// PresharedKey is an optional 256-bit WireGuard pre-shared key. Tailcat
// addresses generated by current servers always contain a non-zero key. It is
// a named form of [device.NoisePresharedKey] so it can define the CBOR and JSON
// encodings used by tailcat addresses and persisted server keys.
type PresharedKey device.NoisePresharedKey

// NewPresharedKey returns a new cryptographically random WireGuard pre-shared
// key.
func NewPresharedKey() (ret PresharedKey) {
	for ret.IsZero() {
		if _, err := cryptorand.Read(ret[:]); err != nil {
			panic(fmt.Sprintf("generating WireGuard pre-shared key: %v", err))
		}
	}
	return ret
}

// ForHybrid returns p truncated to the 128-bit pre-shared key used with
// the hybrid handshake, zero-padded to the WireGuard key size. A hybrid
// address encodes only the first 128 bits, and both peers use this form.
func (p PresharedKey) ForHybrid() PresharedKey {
	clear(p[hybridPresharedKeyLen:])
	return p
}

// IsZero reports whether p is the zero value.
func (p PresharedKey) IsZero() bool {
	var zero PresharedKey
	return subtle.ConstantTimeCompare(p[:], zero[:]) == 1
}

// Equal reports whether p and q contain the same key.
func (p PresharedKey) Equal(q PresharedKey) bool {
	return subtle.ConstantTimeCompare(p[:], q[:]) == 1
}

// MarshalBinary implements encoding.BinaryMarshaler for CBOR serialization.
func (p PresharedKey) MarshalBinary() ([]byte, error) {
	return append([]byte(nil), p[:]...), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler for CBOR serialization.
func (p *PresharedKey) UnmarshalBinary(x []byte) error {
	if len(x) != presharedKeyLen {
		return fmt.Errorf("invalid WireGuard pre-shared key length %d, want %d", len(x), presharedKeyLen)
	}
	copy(p[:], x)
	return nil
}

// MarshalText implements encoding.TextMarshaler for JSON serialization.
func (p PresharedKey) MarshalText() ([]byte, error) {
	ret := make([]byte, len("psk:")+hex.EncodedLen(len(p)))
	copy(ret, "psk:")
	hex.Encode(ret[len("psk:"):], p[:])
	return ret, nil
}

// UnmarshalText implements encoding.TextUnmarshaler for JSON serialization.
func (p *PresharedKey) UnmarshalText(x []byte) error {
	const prefix = "psk:"
	if len(x) != len(prefix)+hex.EncodedLen(presharedKeyLen) || string(x[:len(prefix)]) != prefix {
		return fmt.Errorf("invalid WireGuard pre-shared key %q", x)
	}
	var ret PresharedKey
	if _, err := hex.Decode(ret[:], x[len(prefix):]); err != nil {
		return fmt.Errorf("invalid WireGuard pre-shared key: %w", err)
	}
	*p = ret
	return nil
}

// Equal reports whether a and b represent the same disco public key.
func (a DiscoPublic) Equal(b DiscoPublic) bool {
	return a.DiscoPublic == b.DiscoPublic
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (p DiscoPublic) MarshalBinary() ([]byte, error) {
	return p.DiscoPublic.AppendTo(nil), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (p *DiscoPublic) UnmarshalBinary(x []byte) error {
	if len(x) != key.DiscoPublicRawLen {
		return fmt.Errorf("invalid disco public key length %d, want %d", len(x), key.DiscoPublicRawLen)
	}
	p.DiscoPublic = key.DiscoPublicFromRaw32(go4mem.B(x))
	return nil
}

// MarshalBinary implements encoding.BinaryMarshaler for CBOR serialization,
// encoding the raw 32-byte key without the "nodekey:" text prefix.
func (p NodePublic) MarshalBinary() ([]byte, error) {
	return p.NodePublic.AppendTo(nil), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler for CBOR deserialization.
func (p *NodePublic) UnmarshalBinary(x []byte) error {
	if len(x) != key.NodePublicRawLen {
		return fmt.Errorf("invalid node public key length %d, want %d", len(x), key.NodePublicRawLen)
	}
	p.NodePublic = key.NodePublicFromRaw32(go4mem.B(x))
	return nil
}

// Equal reports whether a and b represent the same public key.
func (a NodePublic) Equal(b NodePublic) bool {
	return a == b
}

// PrivateKey is a node identity: a private key paired with the connection
// info needed to reach this node. Despite its historical name, Public contains
// the secret WireGuard pre-shared key and must be kept private. Its DERP region
// must be populated by the caller before the key is usable.
type PrivateKey struct {
	Private key.NodePrivate
	Public  ConnInfo
}

// NewPrivateKey returns a new PrivateKey, but without
// the DERP region populated. It's up to the caller to
// populate that.
func NewPrivateKey() *PrivateKey {
	ret := &PrivateKey{
		Private: key.NewNode(),
	}
	ret.Public.ServerPublic = NodePublic{ret.Private.Public()}
	ret.Public.ServerDiscoPublic = DiscoPublic{discoPrivateForNode(ret.Private).Public()}
	ret.Public.PresharedKey = NewPresharedKey()
	return ret
}

// locoBackend is like tailscaled's LocalBackend, but crazier.
// It serves a similar purpose (to be the hub of the world)
// but there's no controlclient involved, because there's
// no control plane.
type locoBackend struct {
	sys            tsd.System
	priv           key.NodePrivate
	pub            key.NodePublic
	addr           netip.Addr
	addrPrefix     netip.Prefix
	ns             *netstack.Impl
	dm             *tailcfg.DERPMap
	logf           logger.Logf
	serverPub      key.NodePublic  // non-zero if we're a client (server's public key)
	serverDiscoPub key.DiscoPublic // non-zero if we're a client (server's disco key)
	presharedKey   PresharedKey
	hybrid         bool // whether to use the hybrid post-quantum WireGuard handshake
	isServer       bool
	testNet        *testNetwork // or nil to use the OS network

	// testHookCallMeMaybe, if non-nil, is called with the peer of each
	// CallMeMaybe that advertiseEndpoints sends. Set before Start.
	testHookCallMeMaybe func(peer key.NodePublic)

	// discoPublic returns the node's disco public key, memoized to
	// avoid redoing the curve25519 derivation for every client that
	// joins.
	discoPublic func() key.DiscoPublic

	// onDERPRecv is called for non-disco DERP packets before the
	// peer map lookup. Set before createEngine.
	onDERPRecv func(regionID tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool

	// allowClient is the server's [Server.AllowClient] hook, or nil
	// to allow all clients. Set before Start.
	allowClient func(key.NodePublic) bool

	closed chan struct{} // closed by Close

	mu           sync.Mutex
	clients      map[key.NodePublic]*serverClient // for the server
	clientByAddr map[netip.Addr]key.NodePublic    // for the server; index of clients by tailcat address
	dormant      map[key.NodePublic]dormantClient // for the server; idle clients set aside by sweepIdleClients
	nextClientID tailcfg.NodeID                   // for the server; never reused after a removal
	pendingAllow map[key.NodePublic]bool          // client keys with an allowClient call in flight; false if disconnected since it began
	nm           *netmap.NetworkMap
	eps          []netip.AddrPort // our current local UDP endpoints, sorted
	closeOnce    sync.Once

	// clientInstance is, for the server, the meow instance ID last seen
	// from each client in clients. It has an entry exactly when clients
	// does, which is zero for a client too old to send one.
	clientInstance map[key.NodePublic]meowInstanceID

	// meowInstance is, for a client, the instance ID it sends in its
	// meow pings.
	meowInstance meowInstanceID
}

func (b *locoBackend) derpRegionID() tailcfg.DERPRegionID {
	if b.dm == nil {
		panic("no derp map")
	}
	for _, r := range b.dm.Regions {
		return r.RegionID
	}
	panic("no derp regions in derp map")
}

func (b *locoBackend) Close() error {
	b.closeOnce.Do(func() {
		close(b.closed)
		if b.ns != nil {
			b.ns.Close()
		}
		if e, ok := b.sys.Engine.GetOK(); ok {
			e.Close()
		}
		if m, ok := b.sys.NetMon.GetOK(); ok {
			m.Close()
		}
		if d, ok := b.sys.Dialer.GetOK(); ok {
			d.Close()
		}
		if bus, ok := b.sys.Bus.GetOK(); ok {
			bus.Close()
		}
	})
	return nil
}

// Server listens for clients over a WireGuard tunnel relayed through DERP.
// Incoming TCP connections and UDP flows are dispatched via the OnTCP/OnUDP
// callbacks (for traffic addressed to the server itself) and their Forward
// counterparts (for traffic the server relays to other addresses), or
// accepted from listeners created by [Server.Listen], which take precedence
// over the callbacks for their ports.
//
// The zero value is a usable server: optionally populate the
// configuration fields, then call [Server.Start], which picks
// defaults for anything unset. [Server.Listen] starts the server
// itself if needed, so callers using only listeners can skip Start.
// Fields documented as needing to be set before Start must likewise
// be set before the first Listen call.
type Server struct {
	// Key is the server's node identity.
	// If zero, Start generates a new ephemeral key.
	Key key.NodePrivate

	// PresharedKey is the WireGuard pre-shared key clients must know to
	// connect. If zero, Start generates a new ephemeral key and includes it in
	// [Server.TailcatAddr]. A persistent server must restore this value along
	// with Key so its address remains usable across restarts.
	PresharedKey PresharedKey

	// DisablePresharedKey disables the pre-shared-key layer and causes Start to
	// ignore PresharedKey. This is not recommended, but produces shorter
	// addresses compatible with tailcat clients v0.5.0 and earlier.
	DisablePresharedKey bool

	// Hybrid, if true, makes the server use the experimental hybrid
	// post-quantum (ML-KEM-768) WireGuard handshake with all clients.
	// Clients must support it too; older ones reject the server's
	// address. The server uses only the first 128 bits of PresharedKey
	// (see [PresharedKey.ForHybrid]), giving shorter addresses.
	//
	// It must be set before calling Start.
	Hybrid bool

	// Logf is the logger used for debug messages.
	// If nil, log.Printf is used.
	Logf logger.Logf

	// Region, if non-nil, is the DERP region to use as the bootstrap
	// relay, without fetching any DERP map.
	Region *tailcfg.DERPRegion

	// RegionID, if non-zero and Region is nil, is the ID of the DERP
	// map region to use. If zero, the nearest region is picked based
	// on latency at Start.
	RegionID tailcfg.DERPRegionID

	// DERPMapURL, if non-empty, is an alternate URL to fetch the DERP
	// map from when Region is nil. If empty, [DefaultDERPMapURL] is
	// used.
	DERPMapURL string

	// DERPMapCache, if non-nil, caches fetched DERP maps. If nil, a
	// process-wide in-memory cache is used.
	DERPMapCache DERPMapCache

	// AllowClient, if non-nil, reports whether the client with node
	// key k may connect. It is consulted when a client that is not
	// already connected announces itself. A client it rejects is
	// silently ignored and is asked about again if it retries, which
	// clients do about once a second while trying to connect. If nil,
	// all clients are allowed.
	//
	// It is called without any server lock held and may block, for
	// example on a lookup in another service, and may call other
	// Server methods. A slow answer delays only that client, and at
	// most one call per key is in flight at a time. Because a rejected
	// client keeps retrying, an expensive hook should remember its
	// negative answers itself.
	//
	// AllowClient decides admission only; it is not asked again about
	// a connected client. Use [Server.DisconnectClient] to drop one.
	// For a fixed or hand-maintained list of keys, use a [KeySet]:
	//
	//	var allow tailcat.KeySet
	//	allow.Add(k)
	//	s.AllowClient = allow.Contains
	//
	// It must be set before calling Start.
	AllowClient func(k key.NodePublic) bool

	lb *locoBackend // non-nil once Start has been called

	testNet *testNetwork // or nil to use the OS network; set by tests before Start

	testHookCallMeMaybe func(peer key.NodePublic) // or nil; set by tests before Start

	// startMu serializes Start and the implicit start in Listen.
	startMu sync.Mutex

	// listenerMu guards the listener maps below and serializes packet
	// filter rebuilds as the listener set changes.
	listenerMu   sync.Mutex
	tcpListeners map[uint16]*listener // keyed by port on the server's own address
	udpListeners map[uint16]*listener // keyed by port on the server's own address

	// AllowProxy, if non-nil, reports whether
	// a TCP or UDP proxy is allowed for that target.
	AllowProxy func(netip.AddrPort) bool

	// OnTCP, if non-nil, specifies a func that returns a handler to handle
	// incoming connections to the provided port. If nil or if it returns nil,
	// then a RST is sent.
	//
	// This only applies to connections directly to the server node and not
	// when being a subnet router. See OnTCPForward for relayed connections.
	// Connections to a port with an active [Server.Listen] listener go to
	// that listener and are never offered to OnTCP.
	//
	// It must be set before calling Start.
	OnTCP func(port uint16) (handler func(net.Conn))

	// OnTCPForward, if non-nil, specifies a func that returns a handler to handle
	// incoming connections to the provided IP:port. If nil or if it returns nil,
	// then a RST is sent.
	//
	// This only applies to connections relayed through the server and not to the server
	// itself. See OnTCP for direct connections to the server.
	//
	// It must be set before calling Start. Setting it also widens the
	// packet filter installed at Start to admit traffic to any
	// destination, not just the server's own address.
	OnTCPForward func(netip.AddrPort) (handler func(net.Conn))

	// OnUDP, if non-nil, specifies a func that returns a handler for an
	// incoming UDP flow to the provided port. Each handler receives a connected
	// packet connection for one client source IP:port. Datagram boundaries are
	// preserved, and LocalAddr and RemoteAddr report the destination and source
	// of the flow. If nil or if it returns nil, the flow is dropped.
	//
	// This only applies to packets addressed directly to the server node and not
	// when being a subnet router. See OnUDPForward for relayed packets.
	// Flows to a port with an active [Server.Listen] listener go to that
	// listener and are never offered to OnUDP.
	//
	// It must be set before calling Start.
	OnUDP func(port uint16) (handler func(ConnPacketConn))

	// OnUDPForward is like OnUDP for UDP flows addressed through the server to
	// another IP:port. Setting it also widens the packet filter installed at
	// Start to admit UDP traffic to any destination.
	//
	// It must be set before calling Start.
	OnUDPForward func(netip.AddrPort) (handler func(ConnPacketConn))

	// ServedTCPPorts, if non-nil, restricts which TCP ports on the
	// server's own address the packet filter admits new inbound
	// connections to. If nil, connections to all ports reach OnTCP,
	// which remains the per-port gate either way. Callers that know
	// their served ports statically (like the tailcat CLI) can set
	// this for defense in depth. Ports with an active [Server.Listen]
	// listener are always admitted, whether or not listed here.
	//
	// Unlike OnTCP's nil-handler response, packets dropped by the
	// filter get no RST; a client dialing a filtered port times out.
	//
	// It must be set before calling Start.
	ServedTCPPorts []filter.PortRange

	// ServedUDPPorts, if non-nil, restricts which UDP ports on the server's own
	// address the packet filter admits. If nil, packets to all ports reach
	// OnUDP, which remains the per-flow gate either way. Ports with an
	// active [Server.Listen] listener are always admitted, whether or
	// not listed here.
	//
	// It must be set before calling Start.
	ServedUDPPorts []filter.PortRange

	// UDPIdleTimeout is how long an inactive incoming UDP flow remains open.
	// A zero value uses [DefaultUDPIdleTimeout]. Successful reads and writes
	// reset the timeout. It must be set before calling Start.
	UDPIdleTimeout time.Duration
}

// ConnPacketConn is a connected datagram socket. Read and Write preserve UDP
// datagram boundaries, while the net.PacketConn methods are available to code
// that prefers packet-oriented APIs. LocalAddr and RemoteAddr identify the
// destination and source endpoints of an incoming server flow.
type ConnPacketConn interface {
	net.Conn
	net.PacketConn
}

// MaxUDPPayload is the largest UDP payload that fits the tunnel's 1280-byte
// IPv6 MTU without IP fragmentation (1280 minus 40 bytes of IPv6 header and 8
// bytes of UDP header). Applications should keep datagrams at or below this
// size; larger writes are not guaranteed to reach the peer.
const MaxUDPPayload = 1232

// clientIdleTimeout is how long a server's client can go without
// any connection before the server sets it aside; see
// [locoBackend.sweepIdleClients]. It's longer than the nine minutes
// after which WireGuard drops an idle peer's keys and the peer itself,
// so a client set aside has usually already lost that state.
const clientIdleTimeout = 15 * time.Minute

// DefaultUDPIdleTimeout is the amount of inactivity after which an incoming
// UDP flow is closed.
const DefaultUDPIdleTimeout = 2 * time.Minute

// Start connects to the DERP relay and begins accepting clients,
// first picking defaults for any unset configuration fields: a new
// ephemeral key, log.Printf for logging, and the nearest region of
// the default DERP map.
//
// It returns an error if the server was already started, including
// implicitly by [Server.Listen].
func (s *Server) Start() error {
	return s.StartContext(context.Background())
}

// StartContext is Start with a context bounding relay discovery and startup.
// Cancelling ctx after startup does not stop the server; use Close instead.
func (s *Server) StartContext(ctx context.Context) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	return s.startLocked(ctx)
}

// startLocked implements Start, with ctx bounding the startup network
// work (fetching the DERP map and picking a region).
// s.startMu must be held.
func (s *Server) startLocked(ctx context.Context) error {
	if s.lb != nil {
		return errors.New("tailcat: Server.Start called twice")
	}
	if s.UDPIdleTimeout < 0 {
		return errors.New("tailcat: Server.UDPIdleTimeout must not be negative")
	}
	logf := s.Logf
	if logf == nil {
		logf = log.Printf
	}
	priv := s.Key
	if priv.IsZero() {
		priv = key.NewNode()
	}
	psk := s.PresharedKey
	if s.DisablePresharedKey {
		psk = PresharedKey{}
	} else if psk.IsZero() {
		psk = NewPresharedKey()
	}
	if s.Hybrid {
		psk = psk.ForHybrid()
	}
	reg := s.Region
	if reg == nil {
		ci := &ConnInfo{RegionID: cmp.Or(s.RegionID, -1)}
		opts := []any{ExpandForServer}
		if s.DERPMapURL != "" {
			opts = append(opts, DERPMapURL(s.DERPMapURL))
		}
		if s.DERPMapCache != nil {
			opts = append(opts, s.DERPMapCache)
		}
		if err := ci.Expand(ctx, opts...); err != nil {
			return err
		}
		reg = ci.Region[0]
	}
	if reg.RegionID == 0 {
		return fmt.Errorf("missing RegionID in %v", logger.AsJSON(reg))
	}

	lb := newLocoBackend(priv, psk)
	lb.hybrid = s.Hybrid
	lb.logf = logf
	lb.dm = &tailcfg.DERPMap{}
	mak.Set(&lb.dm.Regions, reg.RegionID, reg)
	lb.allowClient = s.AllowClient
	lb.testNet = s.testNet
	lb.testHookCallMeMaybe = s.testHookCallMeMaybe

	sys := &lb.sys
	bus := eventbus.New()
	sys.Set(bus)
	sys.Set(health.NewTracker(bus))

	sys.Set(newNetMon(bus, logf, lb.testNet))

	dialer := &tsdial.Dialer{Logf: logf} // mutated below (before used)
	sys.Set(dialer)

	var store ipn.StateStore = new(mem.Store)
	sys.Set(store)

	lb.isServer = true
	lb.onDERPRecv = func(regionID tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool {
		if !IsMeowPacket(pkt) {
			if dc, ok := lb.takeDormant(src); ok {
				// A client set aside by sweepIdleClients is
				// sending again. Take it back as if it had
				// meowed, which also asks AllowClient again.
				// This packet is dropped, but WireGuard
				// retransmits.
				lb.logf("taking back idle client %v", src.ShortString())
				go lb.onMeow(src, dc.disco, dc.inst)
				return true
			}
			return false
		}
		if IsMeowedPacket(pkt) {
			return true // server ignores meowed
		}
		if _, discoPub, ok := ParseMeowPing(pkt); ok {
			inst := parseMeowInstance(pkt)
			mc := lb.sys.MagicSock.Get()
			go func() {
				// Only reply once the client is fully added as a peer:
				// "meowed" is the ack that tells the client it can
				// start dialing. Disallowed clients get no reply.
				if lb.onMeow(src, discoPub, inst) {
					mc.SendDERPPacketTo(src, regionID, EncodeMeowed())
				}
			}()
			return true
		}
		return false
	}

	if err := createEngine(logf, lb); err != nil {
		lb.Close()
		return fmt.Errorf("createEngine: %w", err)
	}
	ns, err := newNetstack(logf, sys)
	if err != nil {
		lb.Close()
		return fmt.Errorf("newNetstack: %w", err)
	}
	ns.ProcessLocalIPs = true
	ns.ProcessSubnets = true
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool) {
		if dst.Addr() == lb.addr {
			if ln := s.listenerForPort("tcp", dst.Port()); ln != nil {
				return ln.handle, true
			}
			if s.OnTCP == nil {
				return nil, true // send RST
			}
			return s.OnTCP(dst.Port()), true
		}
		if s.OnTCPForward == nil {
			return nil, true // send RST
		}
		if nat64Prefix.Contains(dst.Addr()) {
			var a4 [4]byte
			d6 := dst.Addr().As16()
			copy(a4[:], d6[12:16])
			dst = netip.AddrPortFrom(netip.AddrFrom4(a4), dst.Port())
		}
		return s.OnTCPForward(dst), true
	}
	ns.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (handler func(nettype.ConnPacketConn), intercept bool) {
		var h func(ConnPacketConn)
		if dst.Addr() == lb.addr {
			if ln := s.listenerForPort("udp", dst.Port()); ln != nil {
				h = func(c ConnPacketConn) { ln.handle(c) }
			} else if s.OnUDP != nil {
				h = s.OnUDP(dst.Port())
			}
		} else if s.OnUDPForward != nil {
			if nat64Prefix.Contains(dst.Addr()) {
				var a4 [4]byte
				d6 := dst.Addr().As16()
				copy(a4[:], d6[12:16])
				dst = netip.AddrPortFrom(netip.AddrFrom4(a4), dst.Port())
			}
			h = s.OnUDPForward(dst)
		}
		if h == nil {
			return nil, true
		}
		return func(c nettype.ConnPacketConn) { h(newIdlePacketConn(c, s.udpIdleTimeout())) }, true
	}
	lb.ns = ns
	sys.Set(ns)

	dialer.UseNetstackForIP = func(ip netip.Addr) bool {
		_, ok := lb.peerByIP(ip)
		return ok
	}
	dialer.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		return ns.DialContextTCP(ctx, dst)
	}
	dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		panic("unreachable from tailcat") // but required by Dialer currently
	}

	sys.Tun.Get().Start()

	s.lb = lb
	s.rebuildFilter()
	if err := lb.Start(); err != nil {
		s.lb = nil
		lb.Close()
		return err
	}
	go lb.sweepIdleClientsLoop()
	return nil
}

func (s *Server) udpIdleTimeout() time.Duration {
	if s.UDPIdleTimeout != 0 {
		return s.UDPIdleTimeout
	}
	return DefaultUDPIdleTimeout
}

var allPorts = filter.PortRange{First: 0, Last: 65535}

// rebuildFilter builds and installs the packet filter. It must be
// called after s.lb is set, and again whenever the set of active
// listeners changes.
func (s *Server) rebuildFilter() {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	s.installFilterLocked()
}

// installFilterLocked builds and installs the packet filter.
// s.listenerMu must be held.
func (s *Server) installFilterLocked() {
	s.lb.sys.Engine.Get().SetFilter(s.buildFilterLocked())
}

// appendListenerPorts appends one single-port range per port of m to
// ranges and returns the result.
func appendListenerPorts(ranges []filter.PortRange, m map[uint16]*listener) []filter.PortRange {
	for port := range m {
		ranges = append(ranges, filter.PortRange{First: port, Last: port})
	}
	return ranges
}

// buildFilterLocked returns the packet filter enforcing what the server is
// configured to serve: inbound TCP connections and UDP flows are admitted only
// to the server's own configured and listened-on ports, plus to any
// destination for protocols whose Forward callback is set (exit node mode).
// Everything else from the tunnel is dropped before reaching
// netstack; the OnTCP/OnTCPForward callbacks and the listener
// map remain the per-connection gates behind it.
// s.listenerMu must be held.
func (s *Server) buildFilterLocked() *filter.Filter {
	lb := s.lb

	selfPorts := []filter.PortRange{allPorts}
	if s.ServedTCPPorts != nil {
		selfPorts = appendListenerPorts(slices.Clone(s.ServedTCPPorts), s.tcpListeners)
	}
	var selfDsts []filter.NetPortRange
	for _, pr := range selfPorts {
		selfDsts = append(selfDsts, filter.NetPortRange{Net: lb.addrPrefix, Ports: pr})
	}
	matches := []filter.Match{{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
		Srcs:    []netip.Prefix{allIPv6},
		Dsts:    selfDsts,
	}}
	if s.OnUDP != nil || len(s.udpListeners) > 0 {
		var udpPorts []filter.PortRange
		switch {
		case s.OnUDP == nil:
			// Without OnUDP, only listener ports can be served.
			udpPorts = appendListenerPorts(nil, s.udpListeners)
		case s.ServedUDPPorts != nil:
			udpPorts = appendListenerPorts(slices.Clone(s.ServedUDPPorts), s.udpListeners)
		default:
			udpPorts = []filter.PortRange{allPorts}
		}
		udpDsts := make([]filter.NetPortRange, 0, len(udpPorts))
		for _, pr := range udpPorts {
			udpDsts = append(udpDsts, filter.NetPortRange{Net: lb.addrPrefix, Ports: pr})
		}
		matches = append(matches, filter.Match{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.UDP}),
			Srcs:    []netip.Prefix{allIPv6},
			Dsts:    udpDsts,
		})
	}

	var localNets netipx.IPSetBuilder
	localNets.AddPrefix(lb.addrPrefix)
	if s.OnTCPForward != nil || s.OnUDPForward != nil {
		localNets.AddPrefix(allIPv6)
	}
	if s.OnTCPForward != nil {
		matches = append(matches, filter.Match{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
			Srcs:    []netip.Prefix{allIPv6},
			Dsts:    []filter.NetPortRange{{Net: allIPv6, Ports: allPorts}},
		})
	}
	if s.OnUDPForward != nil {
		matches = append(matches, filter.Match{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.UDP}),
			Srcs:    []netip.Prefix{allIPv6},
			Dsts:    []filter.NetPortRange{{Net: allIPv6, Ports: allPorts}},
		})
	}
	local, _ := localNets.IPSet()
	// The logIPs set lets the filter log the packets it drops (the
	// engine's tstun wrapper asks for drop logging by default), so a
	// verbose server reports filtered connection attempts instead of
	// silently eating them. Both endpoints of a flow must be in the
	// set for it to be logged, so it spans the whole ULA range that
	// tcAddrForKey assigns from, not just our own address.
	return filter.New(matches, nil, local, tailcatULASet(), nil, lb.logf)
}

// Addr returns the server's IPv6 address derived from its public key.
// It must only be called after the server has started, via
// [Server.Start] or [Server.Listen].
func (s *Server) Addr() netip.Addr { return s.lb.addr }

// Close shuts down the server, closing any listeners created by
// [Server.Listen] along with the WireGuard engine and DERP connections.
func (s *Server) Close() error {
	if s.lb == nil {
		return nil // never started
	}
	s.listenerMu.Lock()
	for _, ln := range s.tcpListeners {
		ln.closeLocked(false)
	}
	for _, ln := range s.udpListeners {
		ln.closeLocked(false)
	}
	s.listenerMu.Unlock()
	return s.lb.Close()
}

// DrainTCP waits until every TCP connection in the server's netstack
// has fully closed, meaning the peer has acknowledged all sent data
// and the final FIN. It returns nil once drained, or ctx's error.
//
// The whole TCP stack runs inside this process, so exiting right
// after a [net.Conn] Close can lose the FIN before it is ever
// transmitted, leaving the peer waiting for an EOF that never comes.
// A process that closes a connection and then exits should first
// call DrainTCP with a timeout bounding ctx, in case the peer is
// gone and the FIN is never acknowledged.
//
// It is meant for the passive closer (the side that closes second),
// which goes straight to CLOSED once its FIN is acked. A connection
// this side closed first instead parks in TIME-WAIT and would block
// DrainTCP until the TIME-WAIT timer fires.
func (s *Server) DrainTCP(ctx context.Context) error {
	// Wait blocks until the endpoint is fully closed (EventHUp).
	// Non-TCP endpoints return immediately. A waiter goroutine may
	// outlive an early ctx cancellation; it exits with the process
	// or when its endpoint eventually closes.
	for _, ep := range tcpipStackOf(s.lb.ns).RegisteredEndpoints() {
		done := make(chan struct{})
		go func() {
			ep.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// DrainTCP waits until none of the client's TCP connections have
// segments left to send or retransmit. It returns nil once drained,
// or ctx's error.
//
// It is meant to be called after the last connection has been closed
// or has reached EOF. Like [Server.DrainTCP], it exists because the
// whole TCP stack runs inside this process: a client that reads the
// server's EOF and exits immediately can lose the final ACK of the
// server's FIN before it is ever transmitted, leaving the server
// retransmitting its FIN to a dead peer until it gives up.
func (c *Client) DrainTCP(ctx context.Context) error {
	for {
		busy := false
		for _, ep := range tcpipStackOf(c.lb.ns).RegisteredEndpoints() {
			se, ok := ep.(interface{ State() uint32 })
			if !ok {
				continue
			}
			switch tcp.EndpointState(se.State()) {
			case tcp.StateSynSent, tcp.StateSynRecv, tcp.StateEstablished,
				tcp.StateFinWait1, tcp.StateClosing, tcp.StateCloseWait, tcp.StateLastAck:
				busy = true
			}
		}
		if !busy {
			// Quiesced endpoint states confirm our FINs were acked,
			// but a final ACK we owe the peer (of its FIN, as an
			// endpoint enters TIME-WAIT) is emitted asynchronously by
			// the endpoint's protocol goroutine and isn't observable
			// here. Linger briefly so it can make it out through the
			// WireGuard pipeline before the caller exits the process;
			// losing it wouldn't lose the peer data, just leave the
			// peer retransmitting its FIN until it gives up.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

// tcpipStackOf returns ns's unexported gVisor *stack.Stack.
//
// TODO(bradfitz): add an exported accessor to wgengine/netstack.Impl
// upstream and delete this reflect+unsafe cheat.
func tcpipStackOf(ns *netstack.Impl) *stack.Stack {
	v := reflect.ValueOf(ns).Elem().FieldByName("ipstack")
	if !v.IsValid() {
		panic("netstack.Impl has no ipstack field; tailscale.com dep changed?")
	}
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem().Interface().(*stack.Stack)
}

// DisconnectClient drops the connected client with node key k, if
// any, and reports whether it was connected. The server forgets the
// client and stops routing its traffic in either direction. It does
// not reset the client's connections: they stall until they time
// out, and the client's packets are dropped.
//
// Nothing stops k from connecting again, so a caller revoking a
// client should first make [Server.AllowClient] reject it (report
// false for the key), before disconnecting the client.
func (s *Server) DisconnectClient(k key.NodePublic) bool {
	if s.lb == nil {
		return false // nothing is connected before Start
	}
	s.lb.mu.Lock()
	defer s.lb.mu.Unlock()
	return s.lb.removeClientLocked(k)
}

// TailcatAddr returns the tailcat address that clients use to connect to this
// server. It embeds the full DERP region, so clients don't need to
// fetch the DERP map from the network. It must only be called after
// the server has started, via [Server.Start] or [Server.Listen].
func (s *Server) TailcatAddr() Addr {
	return s.lb.tailcatAddr()
}

func newLocoBackend(priv key.NodePrivate, psk PresharedKey) *locoBackend {
	pub := priv.Public()
	addr := tcAddrForKey(pub)
	addrPrefix := netip.PrefixFrom(addr, addr.BitLen())
	lb := &locoBackend{
		logf:         log.Printf,
		priv:         priv,
		pub:          pub,
		addr:         addr,
		addrPrefix:   addrPrefix,
		presharedKey: psk,
		closed:       make(chan struct{}),
	}
	lb.discoPublic = sync.OnceValue(func() key.DiscoPublic { return discoPrivateForNode(lb.priv).Public() })
	return lb
}

var debugAddr = envknob.Bool("TS_DEBUG_ADDR")

func (lb *locoBackend) tailcatAddr() Addr {
	if lb.dm == nil {
		panic("no DERPMap set")
	}
	var ci ConnInfo
	ci.ServerPublic = NodePublic{lb.pub}
	ci.ServerDiscoPublic = DiscoPublic{lb.discoPublic()}
	ci.PresharedKey = lb.presharedKey
	ci.Hybrid = lb.hybrid
	for _, r := range lb.dm.Regions {
		ci.Region = append(ci.Region, r)
	}
	if len(lb.dm.Regions) == 0 {
		panic("no regions in derpmap")
	}
	if debugAddr {
		log.Printf("tailcat address: %v", logger.AsJSON(ci))
	}
	return ci.Addr()
}

// Addr serializes the ConnInfo into a compact [Addr] string.
// It is encoded via the wire types (see wire.go), which drop the
// DERP region fields tailcat doesn't use. Some other fields
// (RegionID, RegionCode, RegionName, node names that are redundant
// next to an explicit HostName) are zeroed before encoding to reduce
// size; [ParseAddr] restores them.
func (ci *ConnInfo) Addr() Addr {
	w := &wireConnInfo{
		ServerPublic: ci.ServerPublic,
		RegionID:     ci.RegionID.Int64(),
	}
	if !ci.ServerDiscoPublic.IsZero() {
		w.ServerDiscoPublic = &ci.ServerDiscoPublic
	}
	w.Hybrid = ci.Hybrid
	if !ci.PresharedKey.IsZero() {
		if ci.Hybrid {
			w.PresharedKey = ci.PresharedKey[:hybridPresharedKeyLen]
		} else {
			w.PresharedKey = ci.PresharedKey[:]
		}
	}
	for _, r := range ci.Region {
		wr := wireRegionOf(r)

		// Remove some fields before encoding to save space. The same
		// transforms are undone on the way back.
		wr.RegionID = 0
		wr.RegionCode = ""
		wr.RegionName = ""
		for _, n := range wr.Nodes {
			n.RegionID = 0
			if n.HostName != "" {
				n.Name = ""
			}
		}
		w.Region = append(w.Region, wr)
	}

	x, err := cbor.Marshal(w)
	if err != nil {
		panic(err)
	}
	if debugAddr {
		log.Printf("tailcat address: %q", x)
		log.Printf("tailcat address: %x", x)
	}
	return "tc" + Addr(base64.RawURLEncoding.EncodeToString(x))
}

// Resolve returns a self-contained equivalent of a with the DERP
// relay's details embedded, so that later use of the address requires
// no network access to fetch the DERP map. It is to an Addr
// roughly what a DNS lookup is to a hostname: the resolved form is
// longer, works offline, and pins the relay details as they were at
// resolution time. If a already embeds its relay details, it is
// returned unchanged. The opts are as documented on [ConnInfo.Expand].
func (a Addr) Resolve(ctx context.Context, opts ...any) (Addr, error) {
	ci, err := ParseAddr(a)
	if err != nil {
		return "", err
	}
	if len(ci.Region) > 0 {
		return a, nil
	}
	if err := ci.Expand(ctx, opts...); err != nil {
		return "", err
	}
	// Keep the address short: two relay nodes suffice. STUN-only nodes
	// are dropped by wireRegionOf when the address is encoded, so take
	// the first two usable nodes here rather than a raw prefix of the
	// region's node list, which STUN-only nodes may fill.
	for _, r := range ci.Region {
		var nodes []*tailcfg.DERPNode
		for _, n := range r.Nodes {
			if !n.STUNOnly {
				nodes = append(nodes, n)
				if len(nodes) == 2 {
					break
				}
			}
		}
		r.Nodes = nodes
	}
	ci.RegionID = 0
	return ci.Addr(), nil
}

// parseWire decodes an address into its wire form, without restoring the
// fields that [ConnInfo.Addr] elides.
func parseWire(addr Addr) (*wireConnInfo, error) {
	rest, ok := strings.CutPrefix(string(addr), "tc")
	if !ok {
		return nil, errors.New("tailcat address doesn't start with \"tc\"")
	}
	x, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	w := new(wireConnInfo)
	if err := cbor.Unmarshal(x, w); err != nil {
		return nil, fmt.Errorf("CBOR unmarshal: %v", err)
	}
	return w, nil
}

// ParseAddrRaw decodes an address into its wire form, without restoring
// the implicit fields that [ParseAddr] synthesizes (region and
// node IDs, region codes, node names). The returned value is only
// meant for JSON display, as by the CLI's "parse" subcommand: its
// JSON form shows just the fields the encoded address actually carries.
func ParseAddrRaw(addr Addr) (any, error) {
	return parseWire(addr)
}

// ParseAddr decodes an [Addr] back into a [ConnInfo], restoring
// fields that were stripped during encoding (RegionID, RegionCode,
// node names).
func ParseAddr(addr Addr) (ConnInfo, error) {
	var zero ConnInfo
	w, err := parseWire(addr)
	if err != nil {
		return zero, err
	}
	ci := ConnInfo{
		ServerPublic: w.ServerPublic,
		RegionID:     tailcfg.DERPRegionID(w.RegionID),
	}
	if w.ServerDiscoPublic != nil {
		ci.ServerDiscoPublic = *w.ServerDiscoPublic
	}
	ci.Hybrid = w.Hybrid
	wantPSKLen := presharedKeyLen
	if w.Hybrid {
		wantPSKLen = hybridPresharedKeyLen
	}
	if w.PresharedKey != nil {
		if len(w.PresharedKey) != wantPSKLen {
			return zero, fmt.Errorf("invalid tailcat address: WireGuard pre-shared key length %d, want %d", len(w.PresharedKey), wantPSKLen)
		}
		copy(ci.PresharedKey[:], w.PresharedKey)
	}
	for i, wr := range w.Region {
		// CBOR nulls decode to nil pointers, and addresses come from
		// untrusted places (a pasted address, a "tailcat=" TXT record),
		// so reject them rather than dereferencing them below.
		if wr == nil {
			return zero, fmt.Errorf("invalid tailcat address: region %d is null", i)
		}
		for j, n := range wr.Nodes {
			if n == nil {
				return zero, fmt.Errorf("invalid tailcat address: region %d node %d is null", i, j)
			}
		}
		ci.Region = append(ci.Region, wr.derpRegion())
	}
	for ri, r := range ci.Region {
		if r.RegionID == 0 {
			r.RegionID = tailcfg.DERPRegionID(ri + 1)
		}
		if r.RegionCode == "" {
			r.RegionCode = fmt.Sprint(r.RegionID)
		}
		for _, n := range r.Nodes {
			if n.Name == "" {
				// Netcheck identifies nodes by Name, so give each a
				// unique one.
				n.Name = n.HostName
			}
			if n.RegionID == 0 {
				n.RegionID = r.RegionID
			}
		}
	}
	return ci, nil
}

// FetchDERPMap fetches and decodes the JSON DERP map. The opts may
// contain any of the following types:
//   - [DERPMapURL]: fetch from an alternate URL instead of
//     [DefaultDERPMapURL].
//   - [ExpandForServer]: mark the fetch as being on behalf of a
//     tailcat server rather than a client.
//   - [DERPMapCache]: cache fetched DERP maps (defaults to a
//     process-wide in-memory cache).
func FetchDERPMap(ctx context.Context, opts ...any) (*tailcfg.DERPMap, error) {
	fetchURL := DefaultDERPMapURL
	mode := "client"
	var cache DERPMapCache
	for _, opt := range opts {
		switch v := opt.(type) {
		case DERPMapURL:
			fetchURL = string(v)
		case expandForServer:
			mode = "server"
		case DERPMapCache:
			cache = v
		default:
			return nil, fmt.Errorf("unknown FetchDERPMap option type %T", opt)
		}
	}
	return fetchDERPMap(ctx, fetchURL, mode, cache)
}

// memDERPMapCache is a process-wide in-memory [DERPMapCache], the
// default when no cache option is provided.
type memDERPMapCache struct {
	mu sync.Mutex
	m  map[string]memDERPMapEntry
}

type memDERPMapEntry struct {
	data     []byte
	etag     string
	storedAt time.Time
}

var defaultDERPMapCache = &memDERPMapCache{}

func (c *memDERPMapCache) Get(url string) (data []byte, etag string, storedAt time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[url]
	return e.data, e.etag, e.storedAt, ok
}

func (c *memDERPMapCache) Put(url string, data []byte, etag string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	mak.Set(&c.m, url, memDERPMapEntry{data, etag, time.Now()})
	return nil
}

// fetchDERPMap fetches and decodes the JSON DERP map from fetchURL,
// sending mode ("client" or "server") as the Tailcat-Mode hint
// header. If cache is nil, a process-wide in-memory cache is used;
// either way, it's used per the freshness policy documented on
// [DERPMapCache].
//
// TODO: do a fresh fetch (ignoring cache freshness) if we ever fail
// to connect to any DERP region afterwards, e.g. if the cached map is
// so stale that no region answers or the region an address references no
// longer exists. For now staleness is only bounded by the max age.
func fetchDERPMap(ctx context.Context, fetchURL, mode string, cache DERPMapCache) (*tailcfg.DERPMap, error) {
	if cache == nil {
		cache = defaultDERPMapCache
	}
	var cachedData []byte
	var cachedETag string
	if data, etag, storedAt, ok := cache.Get(fetchURL); ok {
		if dm := decodeDERPMap(data); dm != nil {
			if time.Since(storedAt) < derpMapCacheMaxAge {
				return dm, nil
			}
			cachedData, cachedETag = data, etag
		}
	}

	// The timeout matters most when we hold a stale copy: better to
	// serve that than to hang on a slow or unreachable map server.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	staleOr := func(err error) (*tailcfg.DERPMap, error) {
		if dm := decodeDERPMap(cachedData); dm != nil {
			return dm, nil
		}
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "GET", fetchURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Tailcat-Mode", mode)
	if cachedETag != "" {
		req.Header.Set("If-None-Match", cachedETag)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return staleOr(err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified && cachedData != nil {
		// Still valid; re-store it to restart the freshness window.
		cache.Put(fetchURL, cachedData, cachedETag)
		return decodeDERPMap(cachedData), nil
	}
	if res.StatusCode != 200 {
		return staleOr(fmt.Errorf("fetching %v: %v", fetchURL, res.Status))
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return staleOr(err)
	}
	dm := decodeDERPMap(body)
	if dm == nil {
		return staleOr(fmt.Errorf("invalid DERP map JSON from %v", fetchURL))
	}
	cache.Put(fetchURL, body, res.Header.Get("Etag"))
	return dm, nil
}

// decodeDERPMap decodes a JSON DERP map, returning nil if data is
// empty or invalid.
func decodeDERPMap(data []byte) *tailcfg.DERPMap {
	if len(data) == 0 {
		return nil
	}
	dm := new(tailcfg.DERPMap)
	if err := json.Unmarshal(data, dm); err != nil {
		return nil
	}
	return dm
}

// Expand populates ci.Region from a DERP map if only ci.RegionID was set.
// If ci.Region is already populated, Expand is a no-op. When RegionID is -1,
// the best region is selected automatically via netcheck latency probes.
//
// The opts may contain any of the following types:
//   - [DERPMapURL]: fetch the DERP map from an alternate URL instead
//     of [DefaultDERPMapURL].
//   - [*tailcfg.DERPMap]: expand from the provided DERP map instead
//     of fetching one over the network.
//   - [ExpandForServer]: mark the DERP map fetch as being on behalf
//     of a tailcat server rather than a client.
//   - [DERPMapCache]: cache fetched DERP maps (defaults to a
//     process-wide in-memory cache).
func (ci *ConnInfo) Expand(ctx context.Context, opts ...any) error {
	fetchURL := DefaultDERPMapURL
	mode := "client"
	var dm *tailcfg.DERPMap
	var cache DERPMapCache
	for _, opt := range opts {
		switch v := opt.(type) {
		case DERPMapURL:
			fetchURL = string(v)
		case *tailcfg.DERPMap:
			dm = v
		case expandForServer:
			mode = "server"
		case DERPMapCache:
			cache = v
		default:
			return fmt.Errorf("unknown Expand option type %T", opt)
		}
	}
	for _, r := range ci.Region {
		if r.RegionID == 0 {
			r.RegionID = 1
		}
		for _, n := range r.Nodes {
			if n.RegionID == 0 {
				n.RegionID = r.RegionID
			}
		}
	}

	if len(ci.Region) > 0 || ci.RegionID == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	dmSrc := "provided DERP map"
	if dm == nil {
		dmSrc = fetchURL
		var err error
		dm, err = fetchDERPMap(ctx, fetchURL, mode, cache)
		if err != nil {
			return fmt.Errorf("fetching DERPMap for region %v: %w", ci.RegionID, err)
		}
	}
	// A DERP map may come from an untrusted source (a provided map or a
	// fetched URL). JSON nulls decode to nil pointers, which the region
	// lookups and shuffles below dereference. Work on a copy that drops
	// them, leaving the caller's map untouched.
	cleaned := make(map[tailcfg.DERPRegionID]*tailcfg.DERPRegion, len(dm.Regions))
	for rid, r := range dm.Regions {
		if r == nil {
			continue
		}
		c := *r
		c.Nodes = nil
		for _, n := range r.Nodes {
			if n != nil {
				c.Nodes = append(c.Nodes, n)
			}
		}
		cleaned[rid] = &c
	}
	dm = &tailcfg.DERPMap{Regions: cleaned}
	if ci.RegionID == -1 {
		// Shuffle each DERP region's nodes.
		for _, r := range dm.Regions {
			rand.Shuffle(len(r.Nodes), reflect.Swapper(r.Nodes))
		}

		regionID, err := PickBestRegion(ctx, dm)
		if err != nil {
			return err
		}
		if regionID != 0 {
			ci.RegionID = 0
			ci.Region = []*tailcfg.DERPRegion{dm.Regions[regionID]}
			return nil
		}

		// Netcheck failed? Just pick a random region from the map,
		// ignoring what's close to the user. Assume the server
		// filtered the map based on our IP when the Tailcat-Mode
		// header was "server".
		regIDs := slices.Sorted(maps.Keys(dm.Regions))
		if len(regIDs) == 0 {
			return errors.New("failed to auto-detect any regions")
		}
		regID := regIDs[rand.Intn(len(regIDs))]
		ci.RegionID = 0
		ci.Region = append(ci.Region, dm.Regions[regID])
		return nil
	}
	r, ok := dm.Regions[ci.RegionID]
	if !ok {
		return fmt.Errorf("tailcat address specified DERP RegionID %v but no such region exists in %v", ci.RegionID, dmSrc)
	}
	ci.Region = append(ci.Region, r)
	return nil
}

var allIPv6 = netip.MustParsePrefix("::/0")

// peerConfig returns the WireGuard config for the peer with public key k.
// It is the engine's per-peer
// WireGuard config source (see [wgengine.Engine.SetPeerConfigFunc]).
func (b *locoBackend) peerConfig(k key.NodePublic) (_ wgcfg.PeerConfig, ok bool) {
	withPSK := func(allowedIPs []netip.Prefix) wgcfg.PeerConfig {
		return wgcfg.PeerConfig{
			AllowedIPs:   allowedIPs,
			PresharedKey: device.NoisePresharedKey(b.presharedKey),
			Hybrid:       b.hybrid,
		}
	}
	if !b.serverPub.IsZero() {
		// We're the client; the server is our only peer and may send
		// from any address (it can act as an exit node).
		if k == b.serverPub {
			return withPSK([]netip.Prefix{pfxOf(tcAddrForKey(k)), allIPv6}), true
		}
		return wgcfg.PeerConfig{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.clients[k]
	if !ok {
		return wgcfg.PeerConfig{}, false
	}
	return withPSK(c.node.AllowedIPs), true
}

// PeerKey returns the node public key of the peer at remote, the
// remote address of a connection or flow accepted by this server: the
// net.Conn passed to [Server.OnTCP] or [Server.OnTCPForward], the
// [ConnPacketConn] passed to [Server.OnUDP] or [Server.OnUDPForward],
// or a connection from a [Server.Listen] listener.
//
// The tunnel has already authenticated the peer by this key, so a
// caller can tell which peer it is serving: it is the key that
// [Server.AllowClient] admitted. It reports ok=false if remote is
// not a known peer's address.
//
// [Server.PeerEnv] reports the same key to served subprocesses as
// TAILCAT_PEER_KEY.
func (s *Server) PeerKey(remote net.Addr) (_ key.NodePublic, ok bool) {
	var ap netip.AddrPort
	switch a := remote.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		return key.NodePublic{}, false
	}
	return s.lb.peerByIP(ap.Addr().Unmap())
}

// peerByIP returns the public key of the peer that outbound packets
// addressed to dst should be sent to (see
// [wgengine.Engine.SetPeerByIPPacketFunc]).
func (b *locoBackend) peerByIP(dst netip.Addr) (_ key.NodePublic, ok bool) {
	if !b.serverPub.IsZero() {
		// We're the client; all traffic goes to the server.
		return b.serverPub, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	k, ok := b.clientByAddr[dst]
	return k, ok
}

// peerForIP is the [wgengine.Engine.SetPeerForIPFunc] callback,
// mapping a tailcat IPv6 address to its node in the network map. The
// engine uses it to find the peer for [wgengine.Engine.Ping].
func (b *locoBackend) peerForIP(ip netip.Addr) (_ wgengine.PeerForIP, ok bool) {
	var zero wgengine.PeerForIP
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nm == nil {
		return zero, false
	}
	if nodeHasAddr(b.nm.SelfNode, ip) {
		return wgengine.PeerForIP{Node: b.nm.SelfNode, IsSelf: true}, true
	}
	for _, p := range b.nm.Peers {
		if nodeHasAddr(p, ip) {
			return wgengine.PeerForIP{Node: p}, true
		}
	}
	return zero, false
}

// onEngineStatus is the wgengine status callback. It watches for
// changes to our magicsock UDP endpoints (learned via STUN and from
// local interfaces) and advertises them to all current peers. Tailcat
// has no control plane distributing endpoints, and magicsock never
// attempts a direct path to a peer with no known endpoints, so these
// advertisements are what make direct connections possible at all.
func (b *locoBackend) onEngineStatus(st *wgengine.Status, err error) {
	if err != nil || st == nil {
		return
	}
	var eps []netip.AddrPort
	for _, ep := range st.LocalAddrs {
		eps = append(eps, ep.Addr)
	}
	slices.SortFunc(eps, func(a, b netip.AddrPort) int { return a.Compare(b) })
	eps = slices.Compact(eps)
	b.mu.Lock()
	changed := !slices.Equal(eps, b.eps)
	if changed {
		b.eps = eps
	}
	b.mu.Unlock()
	if changed && len(eps) > 0 {
		go b.advertiseEndpoints(key.NodePublic{})
	}
}

// advertiseEndpoints sends our current UDP endpoints to peer only, or
// to every known peer if only is zero, in a disco CallMeMaybe message
// over DERP, the same message the control plane flow uses in regular
// Tailscale. The peer's magicsock reacts by disco-pinging those
// endpoints, which both teaches it a direct path to us and teaches us
// its address from the pings we receive back. It's called for all
// peers whenever our endpoints change and for one peer when it first
// completes the meow handshake, and is idempotent.
func (b *locoBackend) advertiseEndpoints(only key.NodePublic) {
	if runtime.GOOS == "js" {
		// In browsers this does nothing: js/wasm has no UDP, so
		// peers disco-pinging whatever endpoints magicsock reports
		// could never reach us. Direct browser connections would
		// need WebRTC; see
		// https://github.com/tailscale/tailcat/issues/4.
		return
	}
	b.mu.Lock()
	eps := slices.Clone(b.eps)
	var peers []tailcfg.NodeView
	if b.nm != nil {
		peers = b.nm.Peers
	}
	b.mu.Unlock()
	if len(eps) == 0 || len(peers) == 0 {
		return
	}
	payload := (&disco.CallMeMaybe{MyNumber: eps}).AppendMarshal(nil)
	discoPriv := discoPrivateForNode(b.priv)
	mc := b.sys.MagicSock.Get()
	regionID := b.derpRegionID()
	for _, p := range peers {
		if !only.IsZero() && p.Key() != only {
			continue
		}
		// Frame and seal the message the same way magicsock's
		// sendDiscoMessage does, so the peer's stock magicsock
		// processes it natively.
		pkt := make([]byte, 0, 512)
		pkt = append(pkt, disco.Magic...)
		pkt = b.discoPublic().AppendTo(pkt)
		pkt = append(pkt, discoPriv.Shared(p.DiscoKey()).Seal(payload)...)
		if _, err := mc.SendDERPPacketTo(p.Key(), regionID, pkt); err != nil {
			b.logf("advertiseEndpoints to %v: %v", p.Key().ShortString(), err)
		} else if b.testHookCallMeMaybe != nil {
			b.testHookCallMeMaybe(p.Key())
		}
	}
}

// nodeHasAddr reports whether ip is one of n's tailcat addresses.
func nodeHasAddr(n tailcfg.NodeView, ip netip.Addr) bool {
	if !n.Valid() {
		return false
	}
	for _, pfx := range n.Addresses().All() {
		if pfx.Addr() == ip {
			return true
		}
	}
	return false
}

func (lb *locoBackend) Start() error {
	if err := lb.ns.Start(nil /* no LocalBackend */); err != nil {
		return fmt.Errorf("failed to start netstack: %w", err)
	}

	e := lb.sys.Engine.Get()
	mc := lb.sys.MagicSock.Get()
	lb.logf("disco pub key: %v", mc.DiscoPublicKey())

	// Mark the network up before SetPrivateKey and SetDERPMap, which
	// start endpoint updates in the background. With no non-loopback
	// interface (as in the Nix build sandbox) magicsock starts with
	// the network down, and an endpoint update that runs while it is
	// still down skips netcheck and never picks a home DERP. A server
	// then isn't reachable through DERP until the periodic re-STUN
	// 20-26s later, long after clients give up.
	mc.SetNetworkUp(true)
	mc.SetPrivateKey(lb.priv)
	mc.SetDERPMap(lb.dm)

	derpRegion := lb.derpRegionID()

	nm := &netmap.NetworkMap{
		NodeKey: lb.pub,
	}
	if lb.serverPub.IsZero() {
		// We're the server. (hence the serverPub is zero)
		nm.SelfNode = (&tailcfg.Node{
			ID:         1,
			StableID:   "1",
			Name:       "server.tailcat.",
			User:       100,
			Key:        lb.pub,
			DiscoKey:   mc.DiscoPublicKey(),
			Addresses:  []netip.Prefix{lb.addrPrefix},
			AllowedIPs: []netip.Prefix{lb.addrPrefix, allIPv6},
			HomeDERP:   derpRegion,
		}).View()
	} else {
		// We're the client.
		serverAddr := tcAddrForKey(lb.serverPub)
		serverAddrPrefix := netip.PrefixFrom(serverAddr, serverAddr.BitLen())

		nm.SelfNode = (&tailcfg.Node{
			ID:        2,
			StableID:  "2",
			Name:      "client.tailcat.",
			User:      100,
			Key:       lb.pub,
			DiscoKey:  mc.DiscoPublicKey(),
			Addresses: []netip.Prefix{lb.addrPrefix},
			HomeDERP:  derpRegion,
		}).View()
		nm.Peers = append(nm.Peers, (&tailcfg.Node{
			ID:         1,
			StableID:   "1",
			Name:       "server.tailcat.",
			User:       100,
			Key:        lb.serverPub,
			DiscoKey:   lb.serverDiscoPub,
			Addresses:  []netip.Prefix{serverAddrPrefix},
			AllowedIPs: []netip.Prefix{serverAddrPrefix, allIPv6},
			HomeDERP:   derpRegion,
		}).View())
	}
	lb.mu.Lock()
	lb.nm = nm
	lb.mu.Unlock()

	mc.SetNetworkMap(nm.SelfNode, nm.Peers)
	e.SetSelfNode(nm.SelfNode)
	lb.sys.Netstack.Get().UpdateNetstackIPs(nm)
	lb.logf("NetworkMap: %v", logger.AsJSON(nm))

	// Install the live per-peer config sources. WireGuard peers are
	// created lazily from these as traffic arrives; there is no
	// peer list in wgcfg.Config anymore.
	e.SetPeerConfigFunc(lb.peerConfig)
	e.SetPeerByIPPacketFunc(lb.peerByIP)
	e.SetPeerForIPFunc(lb.peerForIP)
	e.SetStatusCallback(lb.onEngineStatus)

	wgConf := &wgcfg.Config{
		PrivateKey: lb.priv,
		Addresses:  []netip.Prefix{lb.addrPrefix},
	}
	if lb.serverPub.IsZero() {
		// We're the server.
		wgConf.Addresses = append(wgConf.Addresses, allIPv6)
	}
	routerConf := &router.Config{
		LocalAddrs: []netip.Prefix{lb.addrPrefix},
	}
	dnsConf := &dns.Config{}
	if err := e.Reconfig(wgConf, routerConf, dnsConf); err != nil {
		return fmt.Errorf("e.Reconfig: %w", err)
	}
	lb.sys.NetMon.Get().Start()

	return nil
}

// onMeow handles a MeowPing from the client with node key src, disco
// key discoPub, and instance ID inst, adding it as a WireGuard peer. It
// reports whether the client is allowed and configured, meaning a
// "meowed" acknowledgment may be sent.
//
// A meow from a known client with a different instance ID comes from a
// new process using the same node key, such as a restarted client. The
// server then stops trusting the old process's direct path (see
// resetClientPathLocked).
func (b *locoBackend) onMeow(src key.NodePublic, discoPub key.DiscoPublic, inst meowInstanceID) bool {
	b.logf("got meow from %v", src.String())
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.clients[src]; ok {
		if b.clientInstance[src] != inst {
			b.logf("client %v restarted; resetting its path", src.ShortString())
			b.clientInstance[src] = inst
			b.resetClientPathLocked(src)
			go b.advertiseEndpoints(src)
		}
		return true
	}
	if b.allowClient != nil {
		if _, ok := b.pendingAllow[src]; ok {
			// An earlier meow from src is still waiting on the
			// hook. Drop this one; src retries once a second.
			return false
		}
		// Ask the hook with b.mu released: it may block, and it may
		// call Server methods that take b.mu. pendingAllow keeps a
		// second meow from src from racing us to add the client.
		mak.Set(&b.pendingAllow, src, true)
		b.mu.Unlock()
		allowed := b.allowClient(src)
		b.mu.Lock()
		current := b.pendingAllow[src]
		delete(b.pendingAllow, src)
		if !allowed {
			b.logf("ignoring meow from %v: rejected by AllowClient", src.String())
			return false
		}
		if !current {
			// The hook may have answered before the caller revoked
			// src. Drop this meow; src's next one asks again.
			b.logf("ignoring meow from %v: disconnected while AllowClient was pending", src.String())
			return false
		}
	}

	// The server is ID 1 and clients are IDs 2, 3, and so on. IDs
	// are never reused: after a removal, len(b.clients)+2 could
	// collide with a live peer.
	if b.nextClientID < 2 {
		b.nextClientID = 2
	}
	id := b.nextClientID
	b.nextClientID++
	mak.Set(&b.clients, src, &serverClient{
		node: &tailcfg.Node{
			ID:         id,
			StableID:   tailcfg.StableNodeID(fmt.Sprint(id)),
			Name:       fmt.Sprintf("client%d.tailcat.", id),
			User:       100,
			Key:        src,
			DiscoKey:   discoPub,
			Addresses:  []netip.Prefix{pfxOf(tcAddrForKey(src))},
			AllowedIPs: []netip.Prefix{pfxOf(tcAddrForKey(src))},
			HomeDERP:   b.derpRegionID(),
		},
		lastBusy: time.Now(),
	})
	mak.Set(&b.clientInstance, src, inst)
	mak.Set(&b.clientByAddr, tcAddrForKey(src), src)
	delete(b.dormant, src) // in case it restarted while set aside
	b.setNetworkMapLocked()

	// No engine reconfig needed: the WireGuard device learns about the
	// new peer lazily via the config source installed with
	// SetPeerConfigFunc when the client's handshake arrives.

	// Tell the new client our UDP endpoints so both sides can attempt
	// a direct path. Only the new client needs them; the others
	// already have them. Async because advertiseEndpoints takes b.mu.
	go b.advertiseEndpoints(src)
	return true
}

// setNetworkMapLocked rebuilds the server's network map from
// b.clients and pushes it to magicsock and netstack. b.mu must be
// held.
func (b *locoBackend) setNetworkMapLocked() {
	derpRegion := b.derpRegionID()
	nm := &netmap.NetworkMap{
		NodeKey: b.pub,
		SelfNode: (&tailcfg.Node{
			ID:         1,
			StableID:   "1",
			Name:       "server.tailcat.",
			User:       100,
			Key:        b.pub,
			DiscoKey:   b.discoPublic(),
			Addresses:  []netip.Prefix{b.addrPrefix},
			AllowedIPs: []netip.Prefix{b.addrPrefix, allIPv6},
			HomeDERP:   derpRegion,
		}).View(),
	}
	for _, c := range b.clients {
		nm.Peers = append(nm.Peers, c.node.View())
	}
	slices.SortFunc(nm.Peers, func(a, b tailcfg.NodeView) int {
		return cmp.Compare(a.ID(), b.ID())
	})
	b.nm = nm

	b.sys.MagicSock.Get().SetNetworkMap(nm.SelfNode, nm.Peers)
	b.sys.Netstack.Get().UpdateNetstackIPs(nm)
}

// removeClientLocked forgets the connected client k, if any, dropping
// it from the network map so magicsock and netstack no longer know
// it. It reports whether k was connected, counting a client set aside
// by sweepIdleClients. If an allowClient call for k is in flight, onMeow
// won't admit k on its answer. b.mu must be held.
func (b *locoBackend) removeClientLocked(k key.NodePublic) bool {
	if _, ok := b.pendingAllow[k]; ok {
		b.pendingAllow[k] = false
	}
	if _, ok := b.dormant[k]; ok {
		delete(b.dormant, k)
		return true
	}
	if _, ok := b.clients[k]; !ok {
		return false
	}
	delete(b.clients, k)
	delete(b.clientInstance, k)
	delete(b.clientByAddr, tcAddrForKey(k))
	b.setNetworkMapLocked()
	return true
}

// resetClientPathLocked makes magicsock stop trusting the direct UDP
// path it has for the connected client k, which may lead to an earlier
// process using k. Otherwise the server would keep sending only to that
// path, including its WireGuard handshake response to the new process,
// which would then wait about 5 s for the handshake retry (see issue
// #199). Until a new direct path is confirmed, magicsock also sends
// over DERP.
//
// Magicsock does this when a peer's disco key changes, but that can't
// signal a restarted client: its disco key is derived from its node key,
// so it's the same in every process. Instead, this briefly gives
// magicsock a throwaway disco key for k and then the real one again.
// Each change resets the path in place. Removing and re-adding k
// wouldn't work, because the WireGuard peer would keep sending through
// the removed magicsock endpoint. b.mu must be held.
func (b *locoBackend) resetClientPathLocked(k key.NodePublic) {
	n := b.clients[k].node
	mc := b.sys.MagicSock.Get()
	tmp := n.Clone()
	tmp.DiscoKey = key.NewDisco().Public()
	mc.UpsertPeer(tmp.View())
	mc.UpsertPeer(n.View())
}

// serverClient is a server's record of a connected client.
type serverClient struct {
	node     *tailcfg.Node // its entry in the server's network map
	lastBusy time.Time     // when it was added or last seen with a netstack connection
}

// sweepIdleClientsLoop calls sweepIdleClients periodically until b is
// closed.
func (b *locoBackend) sweepIdleClientsLoop() {
	t := time.NewTicker(clientIdleTimeout / 4)
	defer t.Stop()
	for {
		select {
		case <-b.closed:
			return
		case now := <-t.C:
			b.sweepIdleClients(now)
		}
	}
}

// sweepIdleClients sets aside every client that, as of now, has gone
// clientIdleTimeout without any netstack connection (TCP or UDP, in
// any state), moving it from b.clients to b.dormant.
//
// Without this, the server would keep every client it ever added,
// each with a network map entry and magicsock state, and "tailcat ssh"
// uses a new key for every run. But the server can't tell a client
// that's gone from one that's only quiet, and a client meows just
// once, when it first dials. So instead of forgetting an idle client,
// the server keeps only its keys, and onDERPRecv takes it back when it
// sends again. A client quiet for that long has no trusted direct path
// left, so its first packets come over DERP.
func (b *locoBackend) sweepIdleClients(now time.Time) {
	busy := set.Set[netip.Addr]{}
	for _, ep := range tcpipStackOf(b.ns).RegisteredEndpoints() {
		ie, ok := ep.(interface{ Info() tcpip.EndpointInfo })
		if !ok {
			continue
		}
		info, ok := ie.Info().(*stack.TransportEndpointInfo)
		if !ok || info.ID.RemoteAddress.Len() != 16 {
			continue
		}
		busy.Add(netip.AddrFrom16(info.ID.RemoteAddress.As16()))
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for k, c := range b.clients {
		addr := tcAddrForKey(k)
		if busy.Contains(addr) {
			c.lastBusy = now
			continue
		}
		if now.Sub(c.lastBusy) < clientIdleTimeout {
			continue
		}
		mak.Set(&b.dormant, k, dormantClient{disco: c.node.DiscoKey, inst: b.clientInstance[k]})
		delete(b.clients, k)
		delete(b.clientByAddr, addr)
		delete(b.clientInstance, k)
		n++
	}
	if n > 0 {
		b.logf("set aside %d idle clients", n)
		b.setNetworkMapLocked()
	}
}

// dormantClient is what a server keeps of a client set aside by
// sweepIdleClients, to take it back with onMeow.
type dormantClient struct {
	disco key.DiscoPublic
	inst  meowInstanceID // from its last meow, so taking it back isn't mistaken for a restart
}

// takeDormant reports whether k is a client set aside by
// sweepIdleClients and, if so, removes it from the set and returns
// what was kept of it.
func (b *locoBackend) takeDormant(k key.NodePublic) (_ dormantClient, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.dormant[k]
	if ok {
		delete(b.dormant, k)
	}
	return d, ok
}

func (b *locoBackend) Status() *ipnstate.Status {
	mc := b.sys.MagicSock.Get()
	eng := b.sys.Engine.Get()
	// Without WantPeers, magicsock and wgengine skip their peer loops and Peer is empty.
	sb := ipnstate.StatusBuilder{WantPeers: true}
	mc.UpdateStatus(&sb)
	eng.UpdateStatus(&sb)
	return sb.Status()
}

// tailcatULASet returns the IP set of Tailscale's ULA range that
// tcAddrForKey assigns tailcat addresses from, for use as a packet
// filter's logIPs set.
var tailcatULASet = sync.OnceValue(func() *netipx.IPSet {
	var b netipx.IPSetBuilder
	b.AddPrefix(tsaddr.TailscaleULARange())
	s, err := b.IPSet()
	if err != nil {
		panic(err)
	}
	return s
})

func tcAddrForKey(k key.NodePublic) netip.Addr {
	var a [16]byte
	r := k.Raw32()
	// Use Tailscale's ULA range fd7a:115c:a1e0::/48, filling the
	// remaining 80 bits from the node key.
	a[0] = 0xfd
	a[1] = 0x7a
	a[2] = 0x11
	a[3] = 0x5c
	a[4] = 0xa1
	a[5] = 0xe0
	copy(a[6:], r[:10])
	return netip.AddrFrom16(a)
}

// tcpTimeWaitTimeout is how long a closed TCP connection in the
// netstack stays in TIME-WAIT, replacing gVisor's 60 second default.
//
// Each netstack carries only its own WireGuard tunnel to a single
// peer, so a delayed duplicate segment arriving long after a close is
// very unlikely. Meanwhile, TIME-WAIT endpoints cost memory, and while
// one exists, gVisor's TCP forwarder drops a new SYN for the same
// 4-tuple (gvisor/gvisor#15013), stalling dials that reuse a recent
// ephemeral port. Five seconds still covers a few retransmissions of
// the peer's FIN if our final ACK is lost.
const tcpTimeWaitTimeout = 5 * time.Second

func newNetstack(logf logger.Logf, sys *tsd.System) (*netstack.Impl, error) {
	ns, err := netstack.Create(logf,
		sys.Tun.Get(),
		sys.Engine.Get(),
		sys.MagicSock.Get(),
		sys.Dialer.Get(),
		sys.DNSManager.Get(),
		sys.ProxyMapper(),
	)
	if err != nil {
		return nil, err
	}
	opt := tcpip.TCPTimeWaitTimeoutOption(tcpTimeWaitTimeout)
	if err := ns.SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
		ns.Close()
		return nil, fmt.Errorf("setting TCP TIME-WAIT timeout: %v", err)
	}
	return ns, nil
}

// netmonNew is netmon.New, replaced in tests.
var netmonNew = netmon.New

// testNetwork replaces the OS network for a [Server] or [Client] in tests,
// such as with an in-memory network in a [testing/synctest] bubble.
type testNetwork struct {
	packetListener nettype.PacketListener // creates magicsock's UDP sockets
	derpDialer     netx.DialFunc          // dials TCP connections to DERP servers
}

// newNetMon returns a network monitor for bus. If the OS network state
// can't be monitored, such as in sandboxes without netlink access, it
// returns a static monitor instead. Tailcat's userspace network stack
// works without one; it just can't react to network changes.
//
// With a non-nil tn, it always returns a static monitor, as the OS's
// network changes don't apply to the test network.
func newNetMon(bus *eventbus.Bus, logf logger.Logf, tn *testNetwork) *netmon.Monitor {
	if tn != nil {
		return netmon.NewStatic()
	}
	netMon, err := netmonNew(bus, logf)
	if err != nil {
		logf("can't monitor network changes, continuing without: %v", err)
		return netmon.NewStatic()
	}
	return netMon
}

// createEngine creates the wgengine.Engine with userspace networking.
func createEngine(logf logger.Logf, lb *locoBackend) (err error) {
	sys := &lb.sys
	conf := wgengine.Config{
		ListenPort:    0,
		NetMon:        sys.NetMon.Get(),
		Dialer:        sys.Dialer.Get(),
		SetSubsystem:  sys.Set,
		Metrics:       sys.UserMetricsRegistry(),
		HealthTracker: sys.HealthTracker.Get(),
		EventBus:      sys.Bus.Get(),
		OnDERPRecv:    lb.onDERPRecv,
		DERPAppName:   "tailcat-client",
	}
	if lb.isServer {
		conf.DERPAppName = "tailcat-server"
	}
	// Both sides deterministically derive a separate disco key from their
	// node private key. The public disco key, unlike the node key, is safe to
	// expose in direct-path disco frames. Knowing our own disco private key
	// is what lets either side seal the
	// call-me-maybe messages that advertise our UDP endpoints (see
	// locoBackend.advertiseEndpoints).
	conf.ForceDiscoKey = discoPrivateForNode(lb.priv)
	if tn := lb.testNet; tn != nil {
		conf.TestOnlyPacketListener = tn.packetListener
		conf.TestOnlyDERPDialer = tn.derpDialer
	}
	netns.SetEnabled(false)
	e, err := wgengine.NewUserspaceEngine(logf, conf)
	if err != nil {
		logf("wgengine.NewUserspaceEngine(tun %q) error: %v", "userspace-networking", err)
		return err
	}
	sys.Set(e)
	sys.NetstackRouter.Set(true)
	return nil
}

// Client connects to a [Server] over a WireGuard tunnel relayed through DERP.
// Populate Server (the only required field, or use the [NewClient]
// shorthand), then just dial: [Client.Dial], the DialTCP methods, and the
// DialUDP methods lazily establish the tunnel on first use,
// picking defaults for any unset fields. [Client.Ping] does the same
// and is useful to test connectivity first or to measure the relay
// round-trip time.
type Client struct {
	// Server is the tailcat address identifying the server to connect to.
	// It is required and must be set before the client's first use.
	Server Addr

	// Key is the client's node identity, which servers can allowlist.
	// If zero, a new ephemeral key is generated at first use.
	// If set, it must be set before the client's first use.
	Key key.NodePrivate

	// Logf is the logger used for debug messages. If nil, log.Printf
	// is used. If set, it must be set before the client's first use.
	Logf logger.Logf

	// DERPMapURL, if non-empty, is an alternate URL to fetch the DERP
	// map from when the address doesn't embed the relay details.
	// If empty, [DefaultDERPMapURL] is used. If set, it must be set
	// before the client's first use.
	DERPMapURL string

	// DERPMapCache, if non-nil, caches fetched DERP maps. If nil, a
	// process-wide in-memory cache is used. If set, it must be set
	// before the client's first use.
	DERPMapCache DERPMapCache

	lb       *locoBackend
	testNet  *testNetwork  // or nil to use the OS network; set by tests before first use
	ci       ConnInfo      // of server
	meowWait chan struct{} // closed on first meowed message from server

	serverAddr netip.Addr

	startMu sync.Mutex      // guards key, started, and the one-time startup work
	key     key.NodePrivate // the effective node identity; Key or generated
	started bool

	upDone atomic.Bool // whether the server has meowed us at least once
}

// nodeKeyLocked returns the client's effective node private key,
// resolving it from the Key field (or generating a fresh one) on
// first use. c.startMu must be held.
func (c *Client) nodeKeyLocked() key.NodePrivate {
	if c.key.IsZero() {
		if !c.Key.IsZero() {
			c.key = c.Key
		} else {
			c.key = key.NewNode()
		}
	}
	return c.key
}

// NewClient returns a client that will connect to the server
// identified by the given tailcat address. It is shorthand for
// &Client{Server: server}; see [Client] for the optional fields that
// may also be set before the client's first use.
func NewClient(server Addr) *Client {
	return &Client{Server: server}
}

// initLocked builds the client's network stack (WireGuard engine and
// netstack) on first use, with defaults for unset config fields. It
// does no network access; that happens in ensureStarted, its caller.
// c.startMu must be held.
func (c *Client) initLocked() error {
	if c.lb != nil {
		return nil
	}
	logf := c.Logf
	if logf == nil {
		logf = log.Printf
	}
	ci, err := ParseAddr(c.Server)
	if err != nil {
		return err
	}
	if ci.ServerDiscoPublic.IsZero() {
		return errors.New("legacy tailcat address lacks a separate disco key; generate a new address with an updated tailcat server")
	}
	lb := newLocoBackend(c.nodeKeyLocked(), ci.PresharedKey)
	cryptorand.Read(lb.meowInstance[:])
	lb.logf = logf
	lb.dm = &tailcfg.DERPMap{}
	lb.serverPub = ci.ServerPublic.NodePublic
	lb.serverDiscoPub = ci.ServerDiscoPublic.DiscoPublic
	lb.hybrid = ci.Hybrid
	lb.testNet = c.testNet

	sys := &lb.sys
	bus := eventbus.New()
	sys.Set(bus)
	sys.Set(health.NewTracker(bus))

	sys.Set(newNetMon(bus, logf, lb.testNet))

	dialer := &tsdial.Dialer{Logf: logf} // mutated below (before used)
	sys.Set(dialer)

	var store ipn.StateStore = new(mem.Store)
	sys.Set(store)

	meowWait := make(chan struct{})
	onMeowed := sync.OnceFunc(func() {
		close(meowWait)
		// The server just learned who we are; tell it our UDP
		// endpoints so both sides can attempt a direct path.
		lb.advertiseEndpoints(key.NodePublic{})
	})
	lb.onDERPRecv = func(regionID tailcfg.DERPRegionID, src key.NodePublic, pkt []byte) bool {
		if !IsMeowPacket(pkt) {
			return false
		}
		if IsMeowedPacket(pkt) {
			go onMeowed()
			return true
		}
		return true // client ignores MeowPing
	}

	if err := createEngine(logf, lb); err != nil {
		lb.Close()
		return fmt.Errorf("createEngine: %w", err)
	}
	ns, err := newNetstack(logf, sys)
	if err != nil {
		lb.Close()
		return fmt.Errorf("newNetstack: %w", err)
	}
	ns.ProcessLocalIPs = true // required to even reply to TCP SYNs client sends out
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool) {
		return nil, true // don't accept any incoming connections to client
	}
	lb.ns = ns
	sys.Set(ns)

	e := sys.Engine.Get()
	// The client accepts no new inbound connections at all: the filter
	// admits only continuations of client-initiated TCP flows (the
	// filter always passes non-SYN TCP segments to addresses in its
	// local set, and outbound traffic is never filtered).
	localNets := new(netipx.IPSetBuilder)
	localNets.AddPrefix(lb.addrPrefix)
	local, _ := localNets.IPSet()
	e.SetFilter(filter.New(nil, nil, local, tailcatULASet(), nil, logf))
	dialer.UseNetstackForIP = func(ip netip.Addr) bool {
		_, ok := lb.peerByIP(ip)
		return ok
	}
	dialer.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		return ns.DialContextTCP(ctx, dst)
	}
	dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		udpConn, err := ns.DialContextUDPWithBind(ctx, lb.addr, dst)
		if err != nil {
			return nil, err
		}
		return udpConn, nil
	}
	sys.Tun.Get().Start()

	c.ci = ci
	c.lb = lb
	c.serverAddr = tcAddrForKey(ci.ServerPublic.NodePublic)
	c.meowWait = meowWait
	return nil
}

// PublicKey returns the client's node public key, generating the key
// first if the Key field is zero and the client hasn't yet been used.
func (c *Client) PublicKey() key.NodePublic {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	return c.nodeKeyLocked().Public()
}

// DERPRegion returns the DERP region the client uses to reach the
// server, once the client has started (see [Client.Dial] for what
// starts it). Before then, or if the client failed to start, it
// returns nil.
func (c *Client) DERPRegion() *tailcfg.DERPRegion {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if !c.started || len(c.ci.Region) == 0 {
		return nil
	}
	return c.ci.Region[0]
}

// Status returns the current WireGuard and DERP connection status. The server's
// Peer entry reports its direct or relayed path, as in [Server.Status].
// It returns nil before the client has started or after it has closed.
func (c *Client) Status() *ipnstate.Status {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if !c.started {
		return nil
	}
	select {
	case <-c.lb.sys.Engine.Get().Done():
		return nil
	default:
		return c.lb.Status()
	}
}

// Close shuts down the client, closing the WireGuard engine and DERP connections.
func (c *Client) Close() error {
	// Don't hold startMu while closing the backend, so a slow
	// netstack shutdown can't block other uses of c. The backend's
	// Close is idempotent and safe to call concurrently.
	c.startMu.Lock()
	lb := c.lb
	c.startMu.Unlock()
	if lb == nil {
		return nil // never used
	}
	return lb.Close()
}

// PingResult is the result of a successful [Client.Ping] call.
type PingResult struct {
	// Latency is the round-trip time for the meow/meowed handshake
	// through the DERP relay.
	Latency time.Duration
}

// ensureStarted brings up the client's network stack on first use:
// it resolves the server's DERP region if the Addr didn't embed
// it (possibly fetching the DERP map over the network, bounded by
// ctx; see [Addr.Resolve] to do that step earlier), connects to
// the DERP relay, and configures WireGuard. Failed attempts are
// retried on the next call.
func (c *Client) ensureStarted(ctx context.Context) error {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.started {
		return nil
	}
	if err := c.initLocked(); err != nil {
		return err
	}
	var opts []any
	if c.DERPMapURL != "" {
		opts = append(opts, DERPMapURL(c.DERPMapURL))
	}
	if c.DERPMapCache != nil {
		opts = append(opts, c.DERPMapCache)
	}
	if err := c.ci.Expand(ctx, opts...); err != nil {
		return err
	}
	if len(c.ci.Region) == 0 {
		return errors.New("no DERP regions in tailcat address")
	}
	for _, r := range c.ci.Region {
		mak.Set(&c.lb.dm.Regions, r.RegionID, r)
	}
	if err := c.lb.Start(); err != nil {
		return err
	}
	c.started = true
	return nil
}

// up ensures the client is started and the server has acknowledged
// us as a peer, performing the meow handshake on first use. Dial
// methods call it so that a fresh Client can dial directly with no
// setup calls. A concurrent first use may ping twice; the handshake
// is idempotent.
func (c *Client) up(ctx context.Context) error {
	if c.upDone.Load() {
		return nil
	}
	_, err := c.Ping(ctx)
	return err
}

// Ping starts the client if needed (see [Client.Dial] for the lazy
// startup behavior), sends a meow ping to the server via DERP
// (resending periodically in case of packet loss), and waits for the
// meowed acknowledgment, which also tells the server to add us as a
// WireGuard peer. Calling it is optional (Dial does
// it implicitly) but useful to test connectivity or measure the
// relay round-trip time. The internal timeout is 10 seconds
// regardless of ctx.
func (c *Client) Ping(ctx context.Context) (PingResult, error) {
	var zero PingResult
	if err := c.ensureStarted(ctx); err != nil {
		return zero, err
	}
	res, err := c.ping(ctx)
	if err == nil {
		c.upDone.Store(true)
	}
	return res, err
}

// ping sends a meow ping and waits for the meowed ack. The client
// must be started.
func (c *Client) ping(ctx context.Context) (PingResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var zero PingResult
	t0 := time.Now()
	mc := c.lb.sys.MagicSock.Get()

	dstNode := c.ci.ServerPublic.NodePublic
	derpRegion := c.lb.derpRegionID()
	pkt := appendMeowInstance(EncodeMeowPing(c.lb.pub, mc.DiscoPublicKey()), c.lb.meowInstance)

	// DERP delivery is best effort: the relay drops packets sent to a
	// key that isn't connected yet, so the ping (or its ack) is lost
	// if either side's relay connection is still coming up. Resend
	// periodically rather than betting the whole timeout on one
	// packet. Send failures are retryable for the same reason: a full
	// relay write queue drops the packet, which is just packet loss
	// happening early. The server acks every ping, so duplicates are
	// harmless.
	send := func() error {
		sent, err := mc.SendDERPPacketTo(dstNode, derpRegion, pkt)
		if err != nil {
			return fmt.Errorf("sending meow: %w", err)
		}
		if !sent {
			return errors.New("meow not sent")
		}
		return nil
	}
	lastSendErr := send()
	resend := time.NewTicker(time.Second)
	defer resend.Stop()
	for {
		select {
		case <-c.meowWait:
			return PingResult{time.Since(t0)}, nil
		case <-ctx.Done():
			if lastSendErr != nil {
				return zero, fmt.Errorf("%w (last send error: %v)", ctx.Err(), lastSendErr)
			}
			return zero, ctx.Err()
		case <-resend.C:
			lastSendErr = send()
		}
	}
}

// DiscoPing sends a disco ping to the server and reports how the pong
// came back: the result's Endpoint field is set if it arrived over a
// direct path, else DERPRegionID (and DERPRegionCode) say which relay
// carried it. Unlike [Client.Ping], which always measures the DERP
// path, a disco ping also actively triggers direct path discovery, so
// pinging repeatedly upgrades the connection when NAT traversal is
// possible. It starts the client and registers with the server first
// if needed.
func (c *Client) DiscoPing(ctx context.Context) (*ipnstate.PingResult, error) {
	if err := c.up(ctx); err != nil {
		return nil, err
	}
	c.lb.mu.Lock()
	nm := c.lb.nm
	c.lb.mu.Unlock()
	if nm == nil || len(nm.Peers) == 0 {
		return nil, errors.New("client network map has no server peer")
	}
	peer := nm.Peers[0]
	if peer.Addresses().Len() > 0 {
		// Disco pings by themselves ride DERP and never trigger the
		// call-me-maybe endpoint exchange that tunnel traffic does
		// (tailcat has no control plane distributing endpoints), so a
		// pure ping loop would stay on DERP forever. Send a TSMP ping
		// through the tunnel to nudge direct path discovery along;
		// its reply doesn't matter.
		c.lb.sys.Engine.Get().Ping(peer.Addresses().At(0).Addr(), tailcfg.PingTSMP, 0, func(*ipnstate.PingResult) {})
	}
	ch := make(chan *ipnstate.PingResult, 1)
	res := new(ipnstate.PingResult)
	c.lb.sys.MagicSock.Get().Ping(peer, res, 0, func(r *ipnstate.PingResult) {
		select {
		case ch <- r:
		default:
		}
	})
	select {
	case r := <-ch:
		if r.Err != "" {
			return nil, errors.New(r.Err)
		}
		return r, nil
	case <-ctx.Done():
		// Magicsock never calls the callback if all its pings time
		// out, so the context is the only bound on waiting here.
		return nil, ctx.Err()
	}
}

// Dial opens a connection to the given network/address through the server's
// WireGuard tunnel. The address is resolved relative to the server.
//
// On a Client's first use (any Dial method or [Client.Ping]), the
// client lazily brings up its network stack, resolving the server's
// DERP region over the network if the Addr didn't embed it, and
// registers itself with the server.
func (c *Client) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := c.up(ctx); err != nil {
		return nil, err
	}
	return c.lb.sys.Dialer.Get().UserDial(ctx, network, addr)
}

// DialTCPPort opens a TCP connection to the given port on the server.
// See [Client.Dial] for the lazy startup behavior.
func (c *Client) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	if err := c.up(ctx); err != nil {
		return nil, err
	}
	return c.lb.sys.Dialer.Get().UserDial(ctx, "tcp", net.JoinHostPort(c.serverAddr.String(), fmt.Sprint(port)))
}

var (
	nat64Prefix      = netip.MustParsePrefix("64:ff9b::/96")
	nat64PrefixBytes = nat64Prefix.Addr().As16()
)

// DialTCP opens a TCP connection to an arbitrary IP:port through the server,
// which must be configured as an exit node (see [Server.OnTCPForward]).
// IPv4 addresses are mapped into the NAT64 prefix (64:ff9b::/96) for
// transport over the IPv6-only WireGuard tunnel.
// See [Client.Dial] for the lazy startup behavior.
func (c *Client) DialTCP(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	if err := c.up(ctx); err != nil {
		return nil, err
	}
	if ap.Addr().Is4() {
		a := nat64PrefixBytes
		a4 := ap.Addr().As4()
		copy(a[12:], a4[:])
		ap = netip.AddrPortFrom(netip.AddrFrom16(a), ap.Port())
	}
	return c.lb.ns.DialContextTCP(ctx, ap)
}

// DialUDPPort opens a connected UDP packet connection to the given port on the
// server. Each Write sends one datagram and each Read receives one datagram.
// See [Client.Dial] for the lazy startup behavior.
func (c *Client) DialUDPPort(ctx context.Context, port uint16) (ConnPacketConn, error) {
	if err := c.up(ctx); err != nil {
		return nil, err
	}
	return c.dialUDP(ctx, netip.AddrPortFrom(c.serverAddr, port))
}

// DialUDP opens a connected UDP packet connection to an arbitrary IP:port
// through the server, which must be configured to forward UDP (see
// [Server.OnUDPForward]). IPv4 addresses are mapped into the NAT64 prefix for
// transport over the IPv6-only WireGuard tunnel.
// See [Client.Dial] for the lazy startup behavior.
func (c *Client) DialUDP(ctx context.Context, ap netip.AddrPort) (ConnPacketConn, error) {
	if err := c.up(ctx); err != nil {
		return nil, err
	}
	if ap.Addr().Is4() {
		a := nat64PrefixBytes
		a4 := ap.Addr().As4()
		copy(a[12:], a4[:])
		ap = netip.AddrPortFrom(netip.AddrFrom16(a), ap.Port())
	}
	return c.dialUDP(ctx, ap)
}

func (c *Client) dialUDP(ctx context.Context, ap netip.AddrPort) (ConnPacketConn, error) {
	udpConn, err := c.lb.ns.DialContextUDPWithBind(ctx, c.lb.addr, ap)
	if err != nil {
		return nil, err
	}
	return udpConn, nil
}

func pfxOf(a netip.Addr) netip.Prefix {
	return netip.PrefixFrom(a, a.BitLen())
}

// closeWriter is implemented by TCP-like connections (such as
// [net.TCPConn] and gVisor's gonet.TCPConn) that can shut down just
// their writing side.
type closeWriter interface {
	CloseWrite() error
}

// ProxyConns copies data between a and b in both directions until
// both sides have finished, then closes both connections.
//
// When one direction's copy finishes (its source reached EOF), the
// destination gets a write shutdown via CloseWrite if supported,
// propagating the TCP half-close instead of tearing down the whole
// connection. This lets protocols where one side signals
// end-of-request with a FIN and then reads the response (netcat
// style) work through the proxy.
func ProxyConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	wg.Add(2)
	go func() {
		defer wg.Done()
		closeProxyConn(a)
	}()
	go func() {
		defer wg.Done()
		closeProxyConn(b)
	}()
	wg.Wait()
}

const proxyConnDrainTimeout = 5 * time.Second

// closeProxyConn waits up to proxyConnDrainTimeout for a gVisor TCP connection
// whose peer has already closed to acknowledge our FIN, then closes it.
// Calling Close immediately after CloseWrite can race gVisor's protocol
// teardown and lose the FIN if its first transmission is dropped. Other
// connections can be closed immediately.
func closeProxyConn(c net.Conn) {
	closeProxyConnTimeout(c, proxyConnDrainTimeout)
}

func closeProxyConnTimeout(c net.Conn, timeout time.Duration) {
	if c, ok := c.(*gonet.TCPConn); ok {
		ep, wq := gonetTCPConnInternals(c)
		e, ch := waiter.NewChannelEntry(waiter.EventHUp)
		wq.EventRegister(&e)
		// Check after registering so a concurrent state transition cannot be
		// missed between observing the state and subscribing to its event.
		timer := time.NewTimer(timeout)
		for {
			switch tcp.EndpointState(ep.State()) {
			case tcp.StateClosing, tcp.StateLastAck:
			default:
				timer.Stop()
				wq.EventUnregister(&e)
				c.Close()
				return
			}
			select {
			case <-ch:
			case <-timer.C:
				wq.EventUnregister(&e)
				c.Close()
				return
			}
		}
	}
	c.Close()
}

type tcpStateEndpoint interface {
	State() uint32
}

// gonetTCPConnInternals returns c's unexported gVisor TCP endpoint and waiter
// queue.
//
// TODO(bradfitz): add an exported accessor upstream and delete this
// reflect+unsafe cheat.
func gonetTCPConnInternals(c *gonet.TCPConn) (ep tcpStateEndpoint, wq *waiter.Queue) {
	cv := reflect.ValueOf(c).Elem()
	epv := cv.FieldByName("ep")
	wqv := cv.FieldByName("wq")
	if !epv.IsValid() || !wqv.IsValid() {
		panic("gonet.TCPConn internals changed in gVisor dependency")
	}
	ep = reflect.NewAt(epv.Type(), unsafe.Pointer(epv.UnsafeAddr())).Elem().Interface().(tcpStateEndpoint)
	wq = reflect.NewAt(wqv.Type(), unsafe.Pointer(wqv.UnsafeAddr())).Elem().Interface().(*waiter.Queue)
	return ep, wq
}

// ProxyPacketConns copies whole datagrams between a and b until either socket
// fails or is closed, then closes both sockets. The maximum-size UDP buffer
// avoids turning a large datagram into multiple writes or truncating it.
func ProxyPacketConns(a, b ConnPacketConn) {
	done := make(chan struct{}, 2)
	pump := func(dst, src ConnPacketConn) {
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil {
				break
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go pump(a, b)
	go pump(b, a)
	<-done
	a.Close()
	b.Close()
	<-done
}

// idlePacketConn closes c after timeout without a successful read or write.
// It is used for server-side UDP flows, which do not otherwise have a natural
// close signal from the peer.
type idlePacketConn struct {
	ConnPacketConn
	timeout  time.Duration
	timer    *time.Timer
	deadline time.Time

	mu     sync.Mutex
	closed bool
}

func newIdlePacketConn(c ConnPacketConn, timeout time.Duration) *idlePacketConn {
	ic := &idlePacketConn{ConnPacketConn: c, timeout: timeout, deadline: time.Now().Add(timeout)}
	ic.timer = time.AfterFunc(timeout, ic.checkIdle)
	return ic
}

// checkIdle closes the flow if the deadline has passed. If activity extended
// the deadline while the timer was firing, it reschedules instead of closing,
// so a concurrent touch cannot be followed by a spurious close.
func (c *idlePacketConn) checkIdle() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if remaining := time.Until(c.deadline); remaining > 0 {
		c.timer.Reset(remaining)
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	c.ConnPacketConn.Close()
}

func (c *idlePacketConn) touch() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.deadline = time.Now().Add(c.timeout)
	c.timer.Reset(c.timeout)
}

func (c *idlePacketConn) Read(b []byte) (int, error) {
	n, err := c.ConnPacketConn.Read(b)
	if err == nil {
		c.touch()
	}
	return n, err
}

func (c *idlePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.ConnPacketConn.ReadFrom(b)
	if err == nil {
		c.touch()
	}
	return n, addr, err
}

func (c *idlePacketConn) Write(b []byte) (int, error) {
	n, err := c.ConnPacketConn.Write(b)
	if err == nil {
		c.touch()
	}
	return n, err
}

func (c *idlePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.ConnPacketConn.WriteTo(b, addr)
	if err == nil {
		c.touch()
	}
	return n, err
}

func (c *idlePacketConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.closed = true
	c.timer.Stop()
	c.mu.Unlock()
	return c.ConnPacketConn.Close()
}

// Status returns the current WireGuard and DERP connection status. Each connected
// client has a Peer entry; its CurAddr and Relay show a direct or DERP-relayed path.
func (s *Server) Status() *ipnstate.Status {
	return s.lb.Status()
}

// discoPrivateForNode deterministically derives a path-discovery key from a
// node private key. Keeping the two public keys unlinkable is a security
// boundary: disco frames expose the disco public key on the local network,
// while knowledge of the node public key grants access to an open server.
func discoPrivateForNode(k key.NodePrivate) key.DiscoPrivate {
	raw := k.Raw32()
	mac := hmac.New(sha256.New, raw[:])
	mac.Write([]byte("github.com/tailscale/tailcat disco key v1"))
	discoRaw := mac.Sum(nil)
	// Canonicalize the Curve25519 scalar, as key.NewDisco does.
	discoRaw[0] &= 248
	discoRaw[31] &= 127
	discoRaw[31] |= 64
	return key.DiscoPrivateFromRaw32(go4mem.B(discoRaw))
}

// DiscoPublicForNode returns the path-discovery public key derived from a
// node private key. Code constructing a [ConnInfo] directly must include it
// as ConnInfo.ServerDiscoPublic.
func DiscoPublicForNode(k key.NodePrivate) DiscoPublic {
	return DiscoPublic{discoPrivateForNode(k).Public()}
}
