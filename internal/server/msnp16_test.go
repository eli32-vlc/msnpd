package server

import (
	"strings"
	"testing"
)

func TestNormalizeMachineGUID(t *testing.T) {
	guid, ok := normalizeMachineGUID("{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	if !ok || guid != "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}" {
		t.Fatalf("unexpected normalized GUID %q %v", guid, ok)
	}
	if _, ok := normalizeMachineGUID("{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}"); !ok {
		t.Fatal("lowercase GUID rejected")
	}
	for _, invalid := range []string{"", "not-a-guid", "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}", "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaaz}"} {
		if _, ok := normalizeMachineGUID(invalid); ok {
			t.Fatalf("invalid GUID %q accepted", invalid)
		}
	}
}

func TestCapabilitiesForDialect(t *testing.T) {
	if got := capabilitiesForDialect("2522660900", 16); got != "2522660900:0" {
		t.Fatalf("unexpected MSNP16 capabilities %q", got)
	}
	if got := capabilitiesForDialect("2522660900:16", 15); got != "2522660900" {
		t.Fatalf("unexpected MSNP15 capabilities %q", got)
	}
	if !validCapabilities("2522660900:16") || validCapabilities("2522660900:16:1") || validCapabilities(":16") {
		t.Fatal("unexpected extended capability validation")
	}
}

func TestBaseOnlyPresenceReplacesEndpointCapabilities(t *testing.T) {
	n := &notificationSession{}
	n.setEndpointCapabilities("2522660900:16")
	n.setPresence("NLN", "42", "")
	if got := n.endpointSnapshot().capabilities; got != "42" {
		t.Fatalf("stale endpoint capabilities %q", got)
	}
}

func TestMergeUserDataPayloadFieldsBounded(t *testing.T) {
	existing := renderUserDataPayload(map[string]string{
		"PSM":   "base",
		"Scene": strings.Repeat("x", maxUUXPayloadBytes/2),
	})
	merged, ok := mergeUserDataPayloadFields(existing, map[string]string{"RUM": "small update"})
	if !ok {
		t.Fatal("small presence merge rejected")
	}
	fields := userDataPayloadFields(merged)
	if fields["PSM"] != "base" || fields["RUM"] != "small update" || len(fields["Scene"]) != maxUUXPayloadBytes/2 {
		t.Fatalf("unexpected merged fields %#v", fields)
	}
	if _, ok := mergeUserDataPayloadFields(existing, map[string]string{"SignatureSound": strings.Repeat("y", maxUUXPayloadBytes)}); ok {
		t.Fatal("oversized cumulative presence payload accepted")
	}
}
