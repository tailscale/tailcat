// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/memnet"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// memNetForTest is an in-memory network with a DERP server and a STUN
// server on it, for tests that run Servers and Clients without real
// sockets, such as inside [testing/synctest] bubbles.
type memNetForTest struct {
	nw memnet.Network

	// region is the DERP region of the network's DERP and STUN servers.
	region *tailcfg.DERPRegion
}

// newMemNetForTest returns a new in-memory network with DERP and STUN
// servers running on it, which t's cleanup stops.
func newMemNetForTest(t testing.TB) *memNetForTest {
	t.Helper()
	m := new(memNetForTest)
	logf := mkLogger(t, "derpstun")

	d := derpserver.New(key.NewNode(), logf)
	ln, err := m.nw.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	derpAddr, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{
		Handler:  derpserver.Handler(d),
		ErrorLog: logger.StdLogger(logf),
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		err := hs.Serve(tls.NewListener(ln, selfSignedTLSConfigForTest(t)))
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("DERP server: %v", err)
		}
	}()

	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, &m.nw)

	t.Cleanup(func() {
		hs.Close()
		<-srvDone
		d.Close()
		stunCleanup()
	})

	m.region = &tailcfg.DERPRegion{
		RegionID:   1,
		RegionCode: "test",
		Nodes: []*tailcfg.DERPNode{{
			Name:             "t1",
			RegionID:         1,
			HostName:         "127.0.0.1",
			IPv4:             "127.0.0.1",
			IPv6:             "none",
			STUNPort:         stunAddr.Port,
			DERPPort:         int(derpAddr.Port()),
			InsecureForTests: true,
			STUNTestIP:       "127.0.0.1",
		}},
	}
	return m
}

// testNetwork returns the hooks that put a Server or Client on m.
func (m *memNetForTest) testNetwork() *testNetwork {
	return &testNetwork{
		packetListener: &m.nw,
		derpDialer:     m.nw.Dial,
	}
}

// newServer returns a new Server on m in m's DERP region, not yet started.
func (m *memNetForTest) newServer(t testing.TB, name string) *Server {
	s := &Server{
		Key:     key.NewNode(),
		Logf:    mkLogger(t, name),
		Region:  m.region,
		testNet: m.testNetwork(),
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// newClient returns a new Client on m for s with node key k.
func (m *memNetForTest) newClient(t testing.TB, s *Server, k key.NodePrivate, name string) *Client {
	c := &Client{
		Server:  s.TailcatAddr(),
		Key:     k,
		Logf:    mkLogger(t, name),
		testNet: m.testNetwork(),
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// selfSignedTLSConfigForTest returns a TLS server config with a new
// self-signed certificate. DERP clients don't check it, as the test DERP
// node sets InsecureForTests.
func selfSignedTLSConfigForTest(t testing.TB) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}
