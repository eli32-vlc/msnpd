package server

import (
	"crypto/cipher"
	"crypto/des"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

func rst2TestRegexp(t *testing.T, pattern, input string) []string {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(input)
	if len(match) == 0 {
		t.Fatalf("missing pattern %s", pattern)
	}
	return match
}

func TestSignedRST2ResponseUsesEncryptedRenewalBody(t *testing.T) {
	user := &User{Email: "alice@hotmail.com", DisplayName: "Alice"}
	material := rstTokenMaterial{
		tokens:       map[string]string{tokenDomainMessengerClear: "service-token"},
		binarySecret: base64.StdEncoding.EncodeToString(make([]byte, 24)),
	}
	rendered := renderRST2Response(user, material, []string{tokenDomainMessengerClear}, "2026-01-02T03:04:05Z", "2026-01-03T03:04:05Z", false, base64.StdEncoding.EncodeToString([]byte("012345678901234567890123")))
	for _, required := range []string{
		`<psf:pp `,
		`<psf:EncryptedPP `,
		`<wssc:DerivedKeyToken xmlns:wssc="http://schemas.xmlsoap.org/ws/2005/02/sc" wsu:Id="SignKey">`,
		`<wssc:DerivedKeyToken xmlns:wssc="http://schemas.xmlsoap.org/ws/2005/02/sc" wsu:Id="EncKey">`,
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">`,
		`<Reference URI="#Timestamp">`,
		`<Reference URI="#EncryptedPP">`,
		`<Reference URI="#RSTR">`,
	} {
		if !strings.Contains(rendered, required) {
			t.Fatalf("signed response missing %s", required)
		}
	}
	if strings.Contains(rst2XMLFragment(rendered, "<S:Body", "</S:Body>"), "<wst:RequestSecurityTokenResponse") {
		t.Fatalf("renewal body remained plaintext")
	}
	publicPP := rst2XMLFragment(rendered, "<psf:pp", "</psf:pp>")
	for _, privateSection := range []string{"<psf:browserCookies>", "<psf:credProperties>", "<psf:extProperties>"} {
		if strings.Contains(publicPP, privateSection) {
			t.Fatalf("plaintext renewal header contains %s", privateSection)
		}
	}

	body := rst2XMLFragment(rendered, "<S:Body", "</S:Body>")
	cipherText := rst2TestRegexp(t, `<xenc:CipherValue>([^<]+)</xenc:CipherValue>`, body)[1]
	encNonce := rst2TestRegexp(t, `wsu:Id="EncKey">.*?<wssc:Nonce>([^<]+)</wssc:Nonce>`, rendered)[1]
	key, err := rst2ResponseKey(encNonce)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := base64.StdEncoding.DecodeString(cipherText)
	if err != nil {
		t.Fatal(err)
	}
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(encrypted) == 0 || len(encrypted)%block.BlockSize() != 0 {
		t.Fatalf("invalid encrypted length %d", len(encrypted))
	}
	plain := make([]byte, len(encrypted))
	cipher.NewCBCDecrypter(block, make([]byte, block.BlockSize())).CryptBlocks(plain, encrypted)
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > block.BlockSize() {
		t.Fatalf("invalid padding %d", padding)
	}
	plain = plain[:len(plain)-padding]
	if len(plain) < 8 || !strings.HasPrefix(string(plain[8:]), "<wst:RequestSecurityTokenResponse") {
		t.Fatalf("decrypted body has invalid plaintext prefix or XML")
	}
}
