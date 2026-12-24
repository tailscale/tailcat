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
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tstest/integration"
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

func TestForwardShutdownWithSilentRemote(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	silent := make(chan struct{})
	t.Cleanup(func() { close(silent) })

	s := &tailcat.Server{Logf: logger.Discard, Region: reg}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) func(net.Conn) {
		if port != 80 {
			return nil
		}
		return func(c net.Conn) {
			defer c.Close()
			_, _ = c.Write([]byte("ok"))
			<-silent
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	addrStr := string(s.TailcatAddr())
	if _, err := parseCLI(t, "--key=new", "forward", addrStr, "0:80"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	listenAddr := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- runForward(ctx, logger.Discard, "127.0.0.1", []string{addrStr, "0:80"}, func(ln net.Listener) {
			listenAddr <- ln.Addr().String()
		})
	}()

	conn, err := net.Dial("tcp", <-listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
		t.Fatalf("read from silent remote: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runForward: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runForward hung waiting on silent remote peer")
	}
}
