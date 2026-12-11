package server

import (
	"strings"
	"testing"
)

func TestCIDAndPUIDFormatsMatchEscargot(t *testing.T) {
	uuidValue := "00112233-4455-6677-8899-aabbccddeeff"
	if got := cidFromUUID(uuidValue); got != "-4822678189205112" {
		t.Fatalf("CID %s", got)
	}
	if got := puidFromUUID(uuidValue); got != "00112233CCDDEEFF" {
		t.Fatalf("PUID %s", got)
	}
}

func TestRenderABContactIncludesTelephoneNumber(t *testing.T) {
	var out strings.Builder
	renderABContact(&out, "alice@example.com", Contact{Email: "tel:+15551234567", DisplayName: "Mobile"}, nil, "2026-01-01T00:00:00Z")
	text := out.String()
	for _, want := range []string{
		"<contactPhoneType>ContactPhoneMobile</contactPhoneType>",
		"<number>+15551234567</number>",
		"<isMessengerEnabled>true</isMessengerEnabled>",
		"<isMobileIMEnabled>true</isMobileIMEnabled>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("telephone contact missing %q in %s", want, text)
		}
	}
	if strings.Contains(text, "<passportName>tel:+15551234567</passportName>") {
		t.Fatalf("telephone contact uses telephone address as passport: %s", text)
	}
}
