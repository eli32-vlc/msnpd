package server

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"regexp"
	"strings"
)

var rst2ReferencePattern = regexp.MustCompile(`<Reference URI="#([^"]+)">.*?</Reference>`)
var rst2DigestPattern = regexp.MustCompile(`<DigestValue>([^<]+)</DigestValue>`)

func rst2DeriveKey(secret, seed []byte) []byte {
	first := hmac.New(sha1.New, secret)
	_, _ = first.Write(seed)
	a1 := first.Sum(nil)
	second := hmac.New(sha1.New, secret)
	_, _ = second.Write(append(append([]byte{}, a1...), seed...))
	h2 := second.Sum(nil)
	third := hmac.New(sha1.New, secret)
	_, _ = third.Write(a1)
	a2 := third.Sum(nil)
	fourth := hmac.New(sha1.New, secret)
	_, _ = fourth.Write(append(append([]byte{}, a2...), seed...))
	h4 := fourth.Sum(nil)
	return append(h2, h4[:4]...)
}

func rst2XMLFragment(document, startPrefix, endTag string) string {
	start := strings.Index(document, startPrefix)
	for start >= 0 {
		// The prefix must end at a tag boundary so that, for example,
		// RequestSecurityTokenResponse never matches the Collection element.
		after := start + len(startPrefix)
		if strings.HasSuffix(startPrefix, ">") || after >= len(document) || document[after] == '>' || document[after] == ' ' || document[after] == '\t' || document[after] == '\n' {
			break
		}
		next := strings.Index(document[after:], startPrefix)
		if next < 0 {
			return ""
		}
		start = after + next
	}
	if start < 0 {
		return ""
	}
	end := strings.Index(document[start:], endTag)
	if end < 0 {
		return ""
	}
	return document[start : start+end+len(endTag)]
}

func rst2InjectNamespace(fragment, elementName, attribute string) string {
	if strings.Contains(fragment, strings.SplitN(attribute, "=", 2)[0]+"=") {
		return fragment
	}
	prefix := "<" + elementName
	if !strings.HasPrefix(fragment, prefix) {
		return ""
	}
	insertAt := len(prefix)
	return fragment[:insertAt] + " " + attribute + fragment[insertAt:]
}

func rst2CanonicalReference(document, id string) string {
	switch id {
	case "RST0":
		return rst2XMLFragment(document, "<wst:RequestSecurityToken", "</wst:RequestSecurityToken>")
	case "Timestamp":
		fragment := rst2XMLFragment(document, "<wsu:Timestamp", "</wsu:Timestamp>")
		return rst2InjectNamespace(fragment, "wsu:Timestamp", `xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"`)
	case "PPAuthInfo":
		fragment := rst2XMLFragment(document, "<ps:AuthInfo", "</ps:AuthInfo>")
		return rst2InjectNamespace(fragment, "ps:AuthInfo", `xmlns:ps="http://schemas.microsoft.com/Passport/SoapServices/PPCRL"`)
	default:
		return ""
	}
}

func rst2DigestBase64(fragment string) string {
	sum := sha1.Sum([]byte(fragment))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func validateRST2SignedRequest(body []byte, details rstRequestDetails) bool {
	if details.tbCipher == "" || details.nonce == "" || len(details.nonce) > 256 {
		return false
	}
	nonce, err := base64.StdEncoding.DecodeString(details.nonce)
	if err != nil || len(nonce) < 16 || len(nonce) > 64 {
		return false
	}
	secret, err := base64.StdEncoding.DecodeString(rst2LegacyBinarySecret)
	if err != nil {
		return false
	}
	document := string(body)
	signedInfo := rst2XMLFragment(document, "<SignedInfo>", "</SignedInfo>")
	signatureValue := rst2XMLFragment(document, "<SignatureValue>", "</SignatureValue>")
	if signedInfo == "" || signatureValue == "" {
		return false
	}
	signatureValue = strings.TrimSuffix(strings.TrimPrefix(signatureValue, "<SignatureValue>"), "</SignatureValue>")
	references := rst2ReferencePattern.FindAllString(signedInfo, -1)
	if len(references) == 0 {
		return false
	}
	for _, reference := range references {
		uriMatch := rst2ReferencePattern.FindStringSubmatch(reference)
		digestMatch := rst2DigestPattern.FindStringSubmatch(reference)
		if len(uriMatch) != 2 || len(digestMatch) != 2 {
			return false
		}
		fragment := rst2CanonicalReference(document, uriMatch[1])
		if fragment == "" || rst2DigestBase64(fragment) != digestMatch[1] {
			return false
		}
	}
	canonicalSignedInfo := strings.Replace(signedInfo, "<SignedInfo>", `<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`, 1)
	key := rst2DeriveKey(secret, append([]byte("WS-SecureConversationWS-SecureConversation"), nonce...))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write([]byte(canonicalSignedInfo))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signatureValue))
}

func rst2NewNonce() (string, error) {
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(nonce), nil
}

func rst2EncryptTripleDES(key, plaintext []byte) (string, error) {
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return "", err
	}
	padding := block.BlockSize() - len(plaintext)%block.BlockSize()
	padded := make([]byte, len(plaintext)+padding)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	iv := make([]byte, block.BlockSize())
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

func rst2ResponseKey(serverNonce string) ([]byte, error) {
	secret, err := base64.StdEncoding.DecodeString(rst2LegacyBinarySecret)
	if err != nil {
		return nil, err
	}
	serverBytes, err := base64.StdEncoding.DecodeString(serverNonce)
	if err != nil {
		return nil, err
	}
	seed := append([]byte("WS-SecureConversationWS-SecureConversation"), serverBytes...)
	return rst2DeriveKey(secret, seed), nil
}

func rst2RemoveXMLSection(fragment, startPrefix, endTag string) string {
	start := strings.Index(fragment, startPrefix)
	if start < 0 {
		return fragment
	}
	end := strings.Index(fragment[start:], endTag)
	if end < 0 {
		return fragment
	}
	return fragment[:start] + fragment[start+end+len(endTag):]
}

func rst2PublicPP(pp string) string {
	pp = rst2RemoveXMLSection(pp, "<psf:browserCookies>", "</psf:browserCookies>")
	pp = rst2RemoveXMLSection(pp, "<psf:credProperties>", "</psf:credProperties>")
	return rst2RemoveXMLSection(pp, "<psf:extProperties>", "</psf:extProperties>")
}

func rst2EncryptedDataXML(id, cipherValue string) string {
	return `<xenc:EncryptedData xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Id="` + id + `" Type="http://www.w3.org/2001/04/xmlenc#Element" wsu:Id="` + id + `"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc"></xenc:EncryptionMethod><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><wsse:SecurityTokenReference xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:Reference URI="#EncKey"></wsse:Reference></wsse:SecurityTokenReference></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>` + cipherValue + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>`
}

func rst2SignatureReference(id, digest string) string {
	return `<Reference URI="#` + id + `"><Transforms><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod><DigestValue>` + digest + `</DigestValue></Reference>`
}

func rst2DerivedKeyTokenXML(id, nonce string) string {
	return `<wssc:DerivedKeyToken xmlns:wssc="http://schemas.xmlsoap.org/ws/2005/02/sc" wsu:Id="` + id + `"><wsse:RequestedTokenReference><wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/2004/XX/oasis-2004XX-wss-saml-token-profile-1.0#SAMLAssertionID"/><wsse:Reference URI=""/></wsse:RequestedTokenReference><wssc:Nonce>` + nonce + `</wssc:Nonce></wssc:DerivedKeyToken>`
}

func signRST2Response(document string) string {
	signNonce, err := rst2NewNonce()
	if err != nil {
		return document
	}
	encNonce, err := rst2NewNonce()
	if err != nil {
		return document
	}
	signKey, err := rst2ResponseKey(signNonce)
	if err != nil {
		return document
	}
	encKey, err := rst2ResponseKey(encNonce)
	if err != nil {
		return document
	}
	document = strings.Replace(document, ` wsu:Id="TS"`, ` wsu:Id="Timestamp"`, 1)
	document = strings.Replace(document, `<S:Body>`, `<S:Body xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="RSTR">`, 1)

	ppPlaintext := rst2XMLFragment(document, "<psf:pp", "</psf:pp>")
	bodyPlaintext := rst2XMLFragment(document, "<wst:RequestSecurityTokenResponse", "</wst:RequestSecurityTokenResponse>")
	if ppPlaintext == "" || bodyPlaintext == "" {
		return document
	}
	// Original IdentityCRL strips eight leading bytes after CBC decryption.
	ppPrefix := make([]byte, 8)
	bodyPrefix := make([]byte, 8)
	if _, err := rand.Read(ppPrefix); err != nil {
		return document
	}
	if _, err := rand.Read(bodyPrefix); err != nil {
		return document
	}
	ppCipherValue, err := rst2EncryptTripleDES(encKey, append(ppPrefix, []byte(ppPlaintext)...))
	if err != nil {
		return document
	}
	bodyCipherValue, err := rst2EncryptTripleDES(encKey, append(bodyPrefix, []byte(bodyPlaintext)...))
	if err != nil {
		return document
	}
	encryptedPP := rst2EncryptedDataXML("EncryptedPP", ppCipherValue)
	encryptedBody := rst2EncryptedDataXML("RSTR", bodyCipherValue)
	// IdentityCRL parses the plaintext status header and validates the encrypted copy.
	// Keep account properties confined to the encrypted copy.
	document = strings.Replace(document, ppPlaintext, rst2PublicPP(ppPlaintext)+`<psf:EncryptedPP xmlns:psf="http://schemas.microsoft.com/Passport/SoapServices/SOAPFault" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="EncryptedPP">`+encryptedPP+`</psf:EncryptedPP>`, 1)
	document = strings.Replace(document, bodyPlaintext, encryptedBody, 1)

	timestamp := rst2CanonicalReference(document, "Timestamp")
	if timestamp == "" {
		return document
	}
	canonicalBody := `<S:Body xmlns:S="http://www.w3.org/2003/05/soap-envelope" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="RSTR">` + encryptedBody + `</S:Body>`
	signedInfo := `<SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod><SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"></SignatureMethod>` +
		rst2SignatureReference("Timestamp", rst2DigestBase64(timestamp)) +
		rst2SignatureReference("EncryptedPP", rst2DigestBase64(encryptedPP)) +
		rst2SignatureReference("RSTR", rst2DigestBase64(canonicalBody)) +
		`</SignedInfo>`
	canonicalSignedInfo := strings.Replace(signedInfo, `<SignedInfo>`, `<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">`, 1)
	mac := hmac.New(sha1.New, signKey)
	_, _ = mac.Write([]byte(canonicalSignedInfo))
	signatureValue := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	signature := `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` + signedInfo + `<SignatureValue>` + signatureValue + `</SignatureValue><KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#SignKey"/></wsse:SecurityTokenReference></KeyInfo></Signature>`
	derivedKeys := rst2DerivedKeyTokenXML("SignKey", signNonce) + rst2DerivedKeyTokenXML("EncKey", encNonce)
	document = strings.Replace(document, `<wsu:Timestamp`, derivedKeys+`<wsu:Timestamp`, 1)
	document = strings.Replace(document, `</wsse:Security>`, signature+`</wsse:Security>`, 1)
	return document
}

func rst2SingleResponseForm(document string) string {
	openStart := strings.Index(document, "<wst:RequestSecurityTokenResponseCollection")
	if openStart < 0 {
		return document
	}
	openEnd := strings.Index(document[openStart:], ">")
	if openEnd < 0 {
		return document
	}
	document = document[:openStart] + document[openStart+openEnd+1:]
	document = strings.Replace(document, "</wst:RequestSecurityTokenResponseCollection>", "", 1)
	return strings.Replace(document, "<wst:RequestSecurityTokenResponse>", `<wst:RequestSecurityTokenResponse xmlns:wst="http://schemas.xmlsoap.org/ws/2005/02/trust" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`, 1)
}
