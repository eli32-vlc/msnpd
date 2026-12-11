package server

import "testing"

func TestCIDAndPUIDFormatsMatchEscargot(t *testing.T) {
	uuidValue := "00112233-4455-6677-8899-aabbccddeeff"
	if got := cidFromUUID(uuidValue); got != "-4822678189205112" {
		t.Fatalf("CID %s", got)
	}
	if got := puidFromUUID(uuidValue); got != "00112233CCDDEEFF" {
		t.Fatalf("PUID %s", got)
	}
}
