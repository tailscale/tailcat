// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestParseForwardSpec(t *testing.T) {
	for _, tt := range []struct {
		spec, wantAddr string
		wantPort       uint16
		wantTarget     string
		wantErr        bool
	}{
		{"8080", "127.0.0.1:8080", 8080, "", false},
		{"18080:8080", "127.0.0.1:18080", 8080, "", false},
		{"1:65535", "127.0.0.1:1", 65535, "", false},
		{"8080:127.0.0.1:0", "", 0, "", true},
		{"0", "", 0, "", true},
		{"0:8080", "127.0.0.1:0", 8080, "", false},
		{"13306:192.168.1.10:3306", "127.0.0.1:13306", 0, "192.168.1.10:3306", false},
		{"13306:[2001:db8::10]:3306", "127.0.0.1:13306", 0, "[2001:db8::10]:3306", false},
		{"8080:0", "", 0, "", true},
		{"8080:bad", "", 0, "", true},
		{"8080:192.168.1.10:bad", "", 0, "", true},
	} {
		t.Run(tt.spec, func(t *testing.T) {
			got, err := parseForwardSpec("127.0.0.1", tt.spec)
			if tt.wantErr {
				if err == nil {
					t.Fatal("parseForwardSpec succeeded; want error")
				}
				return
			}
			wantTarget := ""
			if got.target.IsValid() {
				wantTarget = got.target.String()
			}
			if err != nil || got.listenAddr != tt.wantAddr || got.port != tt.wantPort || wantTarget != tt.wantTarget {
				t.Fatalf("parseForwardSpec(%q) = %#v, %v; want address %q, port %d, target %q", tt.spec, got, err, tt.wantAddr, tt.wantPort, tt.wantTarget)
			}
		})
	}
}

func TestForwardEndToEnd(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	remotePort := startEchoListener(t)

	_, tailcatAddr, serverStderr := e.startServer("--verbose", "serve", strconv.Itoa(int(remotePort)))
	forward := e.cmd("--verbose", "--key=new", "--derpmap-url="+e.derpMapURL, "forward", tailcatAddr, fmt.Sprintf("0:%d", remotePort))
	stderrPath := filepath.Join(t.TempDir(), "forward.stderr")
	stderrFile, err := os.Create(stderrPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stderrFile.Close()
	forward.Stderr = stderrFile
	if err := forward.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = forward.Process.Kill()
		_ = forward.Wait()
	})
	forwardStderr := func() string {
		b, _ := os.ReadFile(stderrPath)
		return string(b)
	}

	addrRx := regexp.MustCompile(`forwarding (\S+) ->`)
	var addr string
	deadline := time.Now().Add(30 * time.Second)
	for addr == "" {
		if time.Now().After(deadline) {
			t.Fatalf("forward never listened; stderr:\n%s", forwardStderr())
		}
		if m := addrRx.FindStringSubmatch(forwardStderr()); m != nil {
			addr = m[1]
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("forwarding from %s", addr)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const payload = "forwarded over tailcat"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := conn.Read(got); err != nil {
		t.Fatalf("read: %v\nforward stderr:\n%s\nserver stderr:\n%s", err, forwardStderr(), serverStderr)
	}
	if string(got) != payload {
		t.Errorf("got %q; want %q", got, payload)
	}
}

func TestForwardToExitNodeTarget(t *testing.T) {
	skipIfNixSandbox(t) // flaked in the flake sandbox (connection reset mid-tunnel)
	t.Parallel()
	e := newTestEnv(t)
	remotePort := startEchoListener(t)
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), remotePort)

	_, tailcatAddr, serverStderr := e.startServer("--verbose", "serve", "exit-node")
	forward := e.cmd("--verbose", "--key=new", "--derpmap-url="+e.derpMapURL, "forward", tailcatAddr, fmt.Sprintf("0:%s", dst))
	stderrPath := filepath.Join(t.TempDir(), "forward-exit-node.stderr")
	stderrFile, err := os.Create(stderrPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stderrFile.Close()
	forward.Stderr = stderrFile
	if err := forward.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = forward.Process.Kill()
		_ = forward.Wait()
	})
	forwardStderr := func() string {
		b, _ := os.ReadFile(stderrPath)
		return string(b)
	}

	addrRx := regexp.MustCompile(`forwarding (\S+) ->`)
	var addr string
	deadline := time.Now().Add(30 * time.Second)
	for addr == "" {
		if time.Now().After(deadline) {
			t.Fatalf("forward never listened; stderr:\n%s\nserver stderr:\n%s", forwardStderr(), serverStderr)
		}
		if m := addrRx.FindStringSubmatch(forwardStderr()); m != nil {
			addr = m[1]
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const payload = "forwarded to an exit-node target"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := conn.Read(got); err != nil {
		t.Fatalf("read: %v\nforward stderr:\n%s\nserver stderr:\n%s", err, forwardStderr(), serverStderr)
	}
	if string(got) != payload {
		t.Errorf("got %q; want %q", got, payload)
	}
}

func TestForwardCancelsDialOnCallerDisconnect(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	dialing := make(chan struct{}, 1)
	s := &tailcat.Server{
		Logf:   logger.Discard,
		Region: reg,
		AllowClient: func(key.NodePublic) bool {
			select {
			case dialing <- struct{}{}:
			default:
			}
			return false
		},
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	cl := &tailcat.Client{Server: s.TailcatAddr(), Logf: logger.Discard}
	t.Cleanup(func() { cl.Close() })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var listenersWG, connectionsWG sync.WaitGroup
	var active sync.Map
	listenersWG.Add(1)
	go forwardListener(ctx, logger.Discard, cl, ln, forwardSpec{port: 80}, &listenersWG, &connectionsWG, &active)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-dialing:
	case <-time.After(10 * time.Second):
		conn.Close()
		t.Fatal("client never started dialing server")
	}

	conn.Close()
	ln.Close()
	listenersWG.Wait()

	done := make(chan struct{})
	go func() {
		connectionsWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatal("dial continued after local caller disconnected")
	}
}

func tcpPair(t *testing.T) (client, accepted *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ln.AcceptTCP()
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		a.Close()
	})
	return c, a
}

func TestWatchCallerPreservesEarlyDataAndHalfClose(t *testing.T) {
	t.Run("early_bytes_and_close_write", func(t *testing.T) {
		client, accepted := tcpPair(t)
		c := watchCaller(accepted, func() { t.Error("called onGone for active caller") })
		if _, err := io.WriteString(client, "early"); err != nil {
			t.Fatal(err)
		}
		<-c.done
		local, gone := c.stop()
		if gone {
			t.Fatal("stop reported gone for active caller")
		}
		if _, err := io.WriteString(client, "-later"); err != nil {
			t.Fatal(err)
		}
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(local)
		if err != nil || string(got) != "early-later" {
			t.Fatalf("read %q, %v; want %q", got, err, "early-later")
		}
		if err := local.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("client read after CloseWrite = %v; want io.EOF", err)
		}
	})

	t.Run("half_closed_single_byte", func(t *testing.T) {
		client, accepted := tcpPair(t)
		c := watchCaller(accepted, func() { t.Error("called onGone for half-closed caller") })
		if _, err := io.WriteString(client, "x"); err != nil {
			t.Fatal(err)
		}
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		<-c.done
		local, gone := c.stop()
		if gone {
			t.Fatal("stop reported gone for half-closed caller")
		}
		got, err := io.ReadAll(local)
		if err != nil || string(got) != "x" {
			t.Fatalf("read %q, %v; want %q", got, err, "x")
		}
	})
}
