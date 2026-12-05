// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux || darwin) && !ts_omit_ssh

package tailcat_test

import (
	"bufio"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// TestSSHPTYHangupOnDisconnect checks that a PTY session's process is
// hung up when the client's connection goes away, as with OpenSSH,
// rather than being left running with nobody attached to its terminal.
func TestSSHPTYHangupOnDisconnect(t *testing.T) {
	t.Parallel()
	env := setupSSHEnv(t)

	c := env.sshClient(t)
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// The process prints its pid and then waits for input that never
	// comes, like an idle interactive program.
	if err := sess.Start("echo pid=$$; exec cat"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("reading pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid=")))
	if err != nil {
		t.Fatalf("parsing pid from %q: %v", line, err)
	}
	t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })

	c.Close() // the client goes away without ending the session

	deadline := time.Now().Add(10 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("pid %d still running 10s after the client disconnected", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
