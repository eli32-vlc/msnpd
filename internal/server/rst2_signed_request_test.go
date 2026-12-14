package server

import (
	"strings"
	"testing"
)

const capturedRST2RenewalRequest = `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wssc="http://schemas.xmlsoap.org/ws/2005/02/sc" xmlns:wst="http://schemas.xmlsoap.org/ws/2005/02/trust"><s:Header><wsa:Action s:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/02/trust/RST/Issue</wsa:Action><wsa:To s:mustUnderstand="1">HTTP://login.live.com:80//RST2.srf</wsa:To><wsa:MessageID>1797116796</wsa:MessageID><ps:AuthInfo xmlns:ps="http://schemas.microsoft.com/Passport/SoapServices/PPCRL" Id="PPAuthInfo"><ps:HostingApp>{7108E71A-9926-4FCB-BCC9-9A9D3F32E423}</ps:HostingApp><ps:BinaryVersion>5</ps:BinaryVersion><ps:UIVersion>1</ps:UIVersion><ps:Cookies></ps:Cookies><ps:RequestParams>AQAAAAIAAABsYwQAAAAxMDMz</ps:RequestParams></ps:AuthInfo><wsse:Security><EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" Id="BinaryDAToken0" Type="http://www.w3.org/2001/04/xmlenc#Element"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc"></EncryptionMethod><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyName>http://Passport.NET/STS</ds:KeyName></ds:KeyInfo><CipherData><CipherValue>renewal-token</CipherValue></CipherData></EncryptedData><wssc:DerivedKeyToken wsu:Id="SignKey"><wsse:RequestedTokenReference><wsse:KeyIdentifier ValueType="http://docs.oasis-open.org/wss/2004/XX/oasis-2004XX-wss-saml-token-profile-1.0#SAMLAssertionID"/><wsse:Reference URI=""/></wsse:RequestedTokenReference><wssc:Nonce>f5qao867c7/DftogJ7d7tS1sr/Yj/P+1</wssc:Nonce></wssc:DerivedKeyToken><wsu:Timestamp wsu:Id="Timestamp"><wsu:Created>2026-12-12T23:06:35Z</wsu:Created><wsu:Expires>2026-12-12T23:11:35Z</wsu:Expires></wsu:Timestamp><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod><SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"></SignatureMethod><Reference URI="#RST0"><Transforms><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod><DigestValue>dlFCYEoUDgZrkG8N0Ssv6l006Rk=</DigestValue></Reference><Reference URI="#Timestamp"><Transforms><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod><DigestValue>28TEYdET6T/vG0AlVv2aDUS6hDg=</DigestValue></Reference><Reference URI="#PPAuthInfo"><Transforms><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod><DigestValue>z4Bb1HjgLH2oy9HUUnTl7lv9qSQ=</DigestValue></Reference></SignedInfo><SignatureValue>VZ7QufhnDkDPITffTOOA+oaTqNY=</SignatureValue><KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#SignKey"/></wsse:SecurityTokenReference></KeyInfo></Signature></wsse:Security></s:Header><s:Body><wst:RequestSecurityToken Id="RST0"><wst:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</wst:RequestType><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>messengerclear.live.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wsp:PolicyReference URI="MBI_KEY_OLD"></wsp:PolicyReference></wst:RequestSecurityToken></s:Body></s:Envelope>`

func TestCapturedRST2SignatureValidation(t *testing.T) {
	details, ok := parseRSTRequestDetails([]byte(capturedRST2RenewalRequest))
	if !ok {
		t.Fatalf("parse failed")
	}
	t.Logf("details cipher=%q nonce=%q domains=%v", details.tbCipher, details.nonce, details.domains)
	if !validateRST2SignedRequest([]byte(capturedRST2RenewalRequest), details) {
		t.Fatalf("signature validation failed")
	}
}

func TestRST2FragmentDoesNotMatchCollection(t *testing.T) {
	doc := `<S:Body><wst:RequestSecurityTokenResponseCollection xmlns:wst="x"><wst:RequestSecurityTokenResponse><a/></wst:RequestSecurityTokenResponse><wst:RequestSecurityTokenResponse><b/></wst:RequestSecurityTokenResponse></wst:RequestSecurityTokenResponseCollection></S:Body>`
	frag := rst2XMLFragment(doc, "<wst:RequestSecurityTokenResponse", "</wst:RequestSecurityTokenResponse>")
	if frag != `<wst:RequestSecurityTokenResponse><a/></wst:RequestSecurityTokenResponse>` {
		t.Fatalf("unexpected fragment: %q", frag)
	}
	if strings.Contains(doc, "<wst:RequestSecurityTokenResponseCollection") && frag == "" {
		t.Fatal("collection document yielded no per-ticket fragment")
	}
}
