// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/go-cmp/cmp"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

// wireFieldNames maps the short CBOR field names used by the wire
// types in wire.go to their Go field names. Every short name is
// globally unique across all wire types, and every Go field name has
// exactly one short name.
//
// Do not change or reuse existing entries: the short names are the
// Addr wire format.
var wireFieldNames = map[string]string{
	"p": "ServerPublic",
	"k": "ServerDiscoPublic",
	"q": "PresharedKey",
	"y": "Hybrid",
	"r": "Region",
	"i": "RegionID",
	"c": "RegionCode",
	"m": "RegionName",
	"N": "Nodes",
	"n": "Name",
	"h": "HostName",
	"t": "CertName",
	"4": "IPv4",
	"6": "IPv6",
	"s": "STUNPort",
	"d": "DERPPort",
	"x": "InsecureForTests",
	"o": "STUNOnly",
}

// TestWireFieldNames verifies that every field of every wire type
// has a CBOR field name matching wireFieldNames, so that the same Go
// field name always gets the same short name (and no short name ever
// means two different things).
func TestWireFieldNames(t *testing.T) {
	longToShort := make(map[string]string)
	for short, long := range wireFieldNames {
		if prev, ok := longToShort[long]; ok {
			t.Fatalf("wireFieldNames maps both %q and %q to %q", prev, short, long)
		}
		longToShort[long] = short
	}

	seen := make(map[string]bool)
	for _, typ := range []reflect.Type{
		reflect.TypeFor[wireConnInfo](),
		reflect.TypeFor[wireRegion](),
		reflect.TypeFor[wireNode](),
	} {
		for i := range typ.NumField() {
			f := typ.Field(i)
			short, _, _ := strings.Cut(f.Tag.Get("cbor"), ",")
			if short == "" {
				t.Errorf("%v.%s: missing cbor field name", typ, f.Name)
				continue
			}
			if want, ok := longToShort[f.Name]; !ok {
				t.Errorf("%v.%s: field not in wireFieldNames", typ, f.Name)
			} else if short != want {
				t.Errorf("%v.%s: cbor field name %q; want %q", typ, f.Name, short, want)
			}
			seen[short] = true
		}
	}
	for short, long := range wireFieldNames {
		if !seen[short] {
			t.Errorf("wireFieldNames entry %q => %q matches no wire type field", short, long)
		}
	}
}

// TestWireRegionRoundTrip tests the mapping between the upstream
// tailcfg DERP types (as fetched from the control plane's DERP map)
// and tailcat's wire types: fields tailcat uses survive the round
// trip, unused fields are dropped, and STUN-only nodes keep their flag.
func TestWireRegionRoundTrip(t *testing.T) {
	in := &tailcfg.DERPRegion{
		RegionID:   10,
		RegionCode: "sea",
		RegionName: "Seattle",
		Latitude:   47.609722,   // dropped
		Longitude:  -122.333056, // dropped
		Avoid:      true,        // dropped
		Nodes: []*tailcfg.DERPNode{
			{
				Name:      "10b",
				RegionID:  10,
				HostName:  "derp10b.tailscale.com",
				CertName:  "cert.example.com", // differs from HostName; must survive
				IPv4:      "192.73.240.161",
				IPv6:      "2607:f740:f::a01",
				STUNPort:  3478,
				DERPPort:  8443,
				CanPort80: true, // dropped
			},
			{
				Name:     "10s",
				RegionID: 10,
				HostName: "stun-only.tailscale.com",
				STUNOnly: true, // must survive
			},
			{
				Name:             "custom",
				HostName:         "my-derp.example.com",
				IPv6:             "none",
				STUNPort:         -1,
				InsecureForTests: true,
			},
		},
	}

	want := &tailcfg.DERPRegion{
		RegionID:   10,
		RegionCode: "sea",
		RegionName: "Seattle",
		Nodes: []*tailcfg.DERPNode{
			{
				Name:     "10b",
				RegionID: 10,
				HostName: "derp10b.tailscale.com",
				CertName: "cert.example.com",
				IPv4:     "192.73.240.161",
				IPv6:     "2607:f740:f::a01",
				STUNPort: 3478,
				DERPPort: 8443,
			},
			{
				Name:     "10s",
				RegionID: 10,
				HostName: "stun-only.tailscale.com",
				STUNOnly: true,
			},
			{
				Name:             "custom",
				HostName:         "my-derp.example.com",
				IPv6:             "none",
				STUNPort:         -1,
				InsecureForTests: true,
			},
		},
	}

	got := wireRegionOf(in).derpRegion()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("round trip diff (-want +got):\n%s", diff)
	}
}

// oldRelayOnlyAddr was made by tailcat v0.8.0, which dropped STUN-only
// nodes, from a region with one relay node (relay.example.com, STUN
// off) and one STUN-only node (stun.example.com:3478).
const oldRelayOnlyAddr = Addr("tcomFwWCABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGFygaFhToGiYWhxcmVsYXkuZXhhbXBsZS5jb21hcyA")

// TestWireSTUNOnlyCompat checks that the STUNOnly field leaves older
// addresses alone: they still parse, and a region with no STUN-only
// nodes encodes to the same bytes as before.
func TestWireSTUNOnlyCompat(t *testing.T) {
	ci, err := ParseAddr(oldRelayOnlyAddr)
	if err != nil {
		t.Fatalf("ParseAddr(old address): %v", err)
	}
	if len(ci.Region) != 1 || len(ci.Region[0].Nodes) != 1 {
		t.Fatalf("old address regions = %v; want one region with one node", logger.AsJSON(ci.Region))
	}
	if n := ci.Region[0].Nodes[0]; n.HostName != "relay.example.com" || n.STUNOnly {
		t.Fatalf("old address node = %v; want relay.example.com, not STUN-only", logger.AsJSON(n))
	}

	relayOnly := ConnInfo{
		ServerPublic: ci.ServerPublic,
		Region: []*tailcfg.DERPRegion{{
			Nodes: []*tailcfg.DERPNode{{HostName: "relay.example.com", STUNPort: -1}},
		}},
	}
	if got := relayOnly.Addr(); got != oldRelayOnlyAddr {
		t.Errorf("relay-only region encodes to %s; want the old bytes %s", got, oldRelayOnlyAddr)
	}

	withSTUN := relayOnly
	withSTUN.Region = []*tailcfg.DERPRegion{{
		Nodes: []*tailcfg.DERPNode{
			{HostName: "relay.example.com", STUNPort: -1},
			{HostName: "stun.example.com", STUNPort: 3478, STUNOnly: true},
		},
	}}
	back, err := ParseAddr(withSTUN.Addr())
	if err != nil {
		t.Fatalf("ParseAddr(new address): %v", err)
	}
	nodes := back.Region[0].Nodes
	if len(nodes) != 2 || nodes[0].STUNOnly || !nodes[1].STUNOnly || nodes[1].STUNPort != 3478 {
		t.Errorf("new address nodes = %v; want the relay then the STUN-only node", logger.AsJSON(nodes))
	}
}

// TestOldClientsIgnoreSTUNOnly verifies that tailcat clients from before
// the STUNOnly field, whose wire node type has no "o" key, still decode
// a node that carries it, and so see it as a plain node.
func TestOldClientsIgnoreSTUNOnly(t *testing.T) {
	type oldWireNode struct {
		HostName string `cbor:"h,omitempty"`
		STUNPort int    `cbor:"s,omitempty"`
	}
	x, err := cbor.Marshal(&wireNode{HostName: "stun.example.com", STUNPort: 3478, STUNOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var old oldWireNode
	if err := cbor.Unmarshal(x, &old); err != nil {
		t.Fatalf("old decoder rejected a STUN-only node: %v", err)
	}
	if old.HostName != "stun.example.com" || old.STUNPort != 3478 {
		t.Errorf("old decoder got %+v; want the node's host and STUN port", old)
	}
}
