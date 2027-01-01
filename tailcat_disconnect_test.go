// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"
)

// TestDisconnectClientThenAllowAgain checks that a client dropped with
// DisconnectClient gets a direct path again when AllowClient admits its
// key again, whether it reuses the same Client or reconnects with a new
// one.
func TestDisconnectClientThenAllowAgain(t *testing.T) {
	for _, tc := range []string{"same Client", "new Client with the same key", "control: no DisconnectClient"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { testDisconnectClientThenAllowAgain(t, tc) })
		})
	}
}

func testDisconnectClientThenAllowAgain(t *testing.T, name string) {
	mn := newMemNetForTest(t)
	s := mn.newServer(t, "server")
	var allow KeySet
	s.AllowClient = allow.Contains
	s.OnTCP = func(port uint16) func(net.Conn) {
		return func(c net.Conn) {
			io.WriteString(c, "hello\n")
			c.Close()
		}
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	k := key.NewNode()
	allow.Add(k.Public())
	dial := func(c *Client) error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		conn, err := c.DialTCPPort(ctx, 80)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = io.ReadAll(conn)
		return err
	}
	path := func() (string, time.Time) {
		ps := s.Status().Peer[k.Public()]
		if ps == nil {
			return "not a peer", time.Time{}
		}
		return ps.CurAddr, ps.LastWrite
	}
	direct := func(c *Client, within time.Duration) bool {
		for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if err := dial(c); err != nil {
				t.Logf("dial: %v", err)
			}
			if p, _ := path(); p != "" && p != "not a peer" {
				return true
			}
		}
		return false
	}
	c := mn.newClient(t, s, k, "first")
	PingForTest(t, s, c)
	if !direct(c, 30*time.Second) {
		t.Fatal("no direct path to begin with")
	}
	if name != "control: no DisconnectClient" {
		allow.Remove(k.Public())
		if !s.DisconnectClient(k.Public()) {
			t.Fatal("not connected")
		}
		time.Sleep(5 * time.Second)
		allow.Add(k.Public())
	}
	if name != "same Client" {
		c.Close()
		time.Sleep(50 * time.Millisecond)
		c = mn.newClient(t, s, k, "again")
	}
	PingForTest(t, s, c)
	ok := direct(c, 2*time.Minute)
	p, w := path()
	t.Logf("direct=%v CurAddr=%q LastWrite zero=%v", ok, p, w.IsZero())
	if !ok {
		t.Error("no direct path within two minutes of being let in again")
	}
}
