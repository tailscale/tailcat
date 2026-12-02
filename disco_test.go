// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"bytes"
	"testing"

	"tailscale.com/types/key"
)

func TestMeowPingRoundTrip(t *testing.T) {
	nodeKey := key.NewNode().Public()
	discoKey := key.NewDisco().Public()

	pkt := EncodeMeowPing(nodeKey, discoKey)
	if !IsMeowPacket(pkt) {
		t.Fatal("EncodeMeowPing output is not a meow packet")
	}
	if IsMeowedPacket(pkt) {
		t.Error("a ping was reported as a meowed packet")
	}
	gotNode, gotDisco, ok := ParseMeowPing(pkt)
	if !ok {
		t.Fatal("ParseMeowPing failed on its own output")
	}
	if gotNode != nodeKey {
		t.Errorf("node key = %v; want %v", gotNode, nodeKey)
	}
	if gotDisco != discoKey {
		t.Errorf("disco key = %v; want %v", gotDisco, discoKey)
	}
}

func TestMeowedRoundTrip(t *testing.T) {
	pkt := EncodeMeowed()
	if !IsMeowPacket(pkt) {
		t.Fatal("EncodeMeowed output is not a meow packet")
	}
	if !IsMeowedPacket(pkt) {
		t.Fatal("EncodeMeowed output is not a meowed packet")
	}
	// A meowed packet must never parse as a ping: the receive paths in
	// tailcat.go check IsMeowedPacket first, but ParseMeowPing has to
	// reject it on its own too.
	if _, _, ok := ParseMeowPing(pkt); ok {
		t.Error("ParseMeowPing accepted a meowed packet")
	}
}

func TestIsMeowPacket(t *testing.T) {
	ping := EncodeMeowPing(key.NewNode().Public(), key.NewDisco().Public())
	tests := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"short", []byte("meo"), false},
		{"magic_only", []byte("meow"), true},
		{"wrong_magic", []byte("woem\x01"), false},
		{"wireguard_type1", []byte{1, 0, 0, 0}, false},
		{"disco_magic", []byte("TS\xf0\x9f\x92\xac"), false},
		{"ping", ping, true},
		{"meowed", EncodeMeowed(), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsMeowPacket(tt.pkt); got != tt.want {
				t.Errorf("IsMeowPacket(%q) = %v; want %v", tt.pkt, got, tt.want)
			}
		})
	}
}

func TestIsMeowedPacket(t *testing.T) {
	tests := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"nil", nil, false},
		{"magic_only", []byte("meow"), false},
		{"meowed", EncodeMeowed(), true},
		{"ping_type", []byte("meow\x01"), false},
		{"unknown_type", []byte("meow\x03"), false},
		{"wrong_magic", []byte("woem\x02"), false},
		{"meowed_with_trailer", append(EncodeMeowed(), 0xff), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsMeowedPacket(tt.pkt); got != tt.want {
				t.Errorf("IsMeowedPacket(%q) = %v; want %v", tt.pkt, got, tt.want)
			}
		})
	}
}

// TestParseMeowPingMalformed checks that ParseMeowPing rejects short and
// malformed packets rather than panicking or returning partial keys. These
// packets arrive over DERP from unauthenticated senders.
func TestParseMeowPingMalformed(t *testing.T) {
	full := EncodeMeowPing(key.NewNode().Public(), key.NewDisco().Public())
	zeroDisco := EncodeMeowPing(key.NewNode().Public(), key.DiscoPublic{})
	if len(zeroDisco) != 69 {
		t.Fatalf("zero-disco meow is %d bytes; want 69", len(zeroDisco))
	}

	tests := []struct {
		name string
		pkt  []byte
	}{
		{"nil", nil},
		{"magic_only", []byte("meow")},
		{"type_only", []byte("meow\x01")},
		{"meowed", EncodeMeowed()},
		{"unknown_type", append([]byte("meow\x7f"), full[5:]...)},
		{"truncated_node_key", full[:5+key.NodePublicRawLen-1]},
		{"truncated_disco_key", full[:len(full)-1]},
		{"zero_disco_key", zeroDisco},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodeKey, discoKey, ok := ParseMeowPing(tt.pkt)
			if ok {
				t.Fatalf("ParseMeowPing(%q) = ok; want !ok", tt.pkt)
			}
			var zeroNode key.NodePublic
			var zeroDisco key.DiscoPublic
			if nodeKey != zeroNode || discoKey != zeroDisco {
				t.Errorf("rejected packet returned non-zero keys: node=%v disco=%v", nodeKey, discoKey)
			}
		})
	}

	// Every truncation of a valid ping must be rejected.
	for n := range full {
		if _, _, ok := ParseMeowPing(full[:n]); ok {
			t.Errorf("ParseMeowPing accepted a %d-byte prefix of a %d-byte ping", n, len(full))
		}
	}
}

// TestParseMeowPingTrailingBytes documents that extra trailing bytes are
// ignored: the keys are read from fixed offsets.
func TestParseMeowPingTrailingBytes(t *testing.T) {
	nodeKey := key.NewNode().Public()
	discoKey := key.NewDisco().Public()
	pkt := append(EncodeMeowPing(nodeKey, discoKey), 'x', 'y', 'z')

	gotNode, gotDisco, ok := ParseMeowPing(pkt)
	if !ok {
		t.Fatal("ParseMeowPing rejected a ping with trailing bytes")
	}
	if gotNode != nodeKey || gotDisco != discoKey {
		t.Error("trailing bytes changed the parsed keys")
	}
}

// TestMeowMagicDistinct guards the comment in disco.go: the meow magic must
// not collide with WireGuard message types or disco's magic, since all three
// share the DERP packet path.
func TestMeowMagicDistinct(t *testing.T) {
	magic := EncodeMeowed()[:4]
	for typ := byte(1); typ <= 4; typ++ {
		// WireGuard messages start with a type byte then three zero bytes.
		if bytes.Equal(magic, []byte{typ, 0, 0, 0}) {
			t.Errorf("meow magic collides with WireGuard message type %d", typ)
		}
	}
	if bytes.HasPrefix(magic, []byte("TS")) {
		t.Error("meow magic collides with disco magic")
	}
}

// TestMeowInstance checks the optional instance ID after the keys in a
// meow ping, including that a ping without one, from a client older than
// v0.9.0, reads as the zero ID.
func TestMeowInstance(t *testing.T) {
	nodeKey := key.NewNode().Public()
	discoKey := key.NewDisco().Public()
	old := EncodeMeowPing(nodeKey, discoKey)
	if got := parseMeowInstance(old); got != (meowInstanceID{}) {
		t.Errorf("instance ID of a ping without one = %x; want zero", got)
	}

	id := meowInstanceID{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := appendMeowInstance(EncodeMeowPing(nodeKey, discoKey), id)
	if got := parseMeowInstance(pkt); got != id {
		t.Errorf("instance ID = %x; want %x", got, id)
	}
	// ParseMeowPing, as in servers older than v0.9.0, must still accept
	// the longer ping.
	gotNode, gotDisco, ok := ParseMeowPing(pkt)
	if !ok || gotNode != nodeKey || gotDisco != discoKey {
		t.Errorf("ParseMeowPing of a ping with an instance ID = %v, %v, %v", gotNode, gotDisco, ok)
	}
	// A truncated instance ID reads as none.
	if got := parseMeowInstance(pkt[:len(pkt)-1]); got != (meowInstanceID{}) {
		t.Errorf("instance ID of a truncated ping = %x; want zero", got)
	}
}
