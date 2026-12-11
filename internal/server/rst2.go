package server

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleRST2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	email, password, domains, ok := parseRSTRequest(body)
	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	if !ok {
		writeRST2AuthFailure(w, now)
		return
	}
	user, err := s.store.AuthenticatePassword(email, password)
	if err != nil {
		writeRST2AuthFailure(w, now)
		return
	}
	material, err := s.createRSTTokenMaterial(user.Email, domains)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	expiry := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(renderRST2Response(user, material, domains, now, expiry)))
}

func rst2Reference(token, domain string) string {
	sum := sha256.Sum256([]byte(token + "\x00" + domain))
	return base64.StdEncoding.EncodeToString(sum[:20])
}

func renderRST2TokenResponse(token, domain, created, expires, binarySecret string, index int, legacy bool) string {
	var securityToken strings.Builder
	if legacy {
		fmt.Fprintf(&securityToken, `<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" Id="BinaryDAToken0" Type="http://www.w3.org/2001/04/xmlenc#Element"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc"></EncryptionMethod><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyName>http://Passport.NET/STS</ds:KeyName></ds:KeyInfo><CipherData><CipherValue>%s</CipherValue></CipherData></EncryptedData>`, xmlEscape(token))
	} else {
		fmt.Fprintf(&securityToken, `<wsse:BinarySecurityToken Id="Compact%d">t=%s&amp;p=</wsse:BinarySecurityToken>`, index, xmlEscape(token))
	}
	reference := rst2Reference(token, domain)
	tokenType := "compact"
	if legacy {
		tokenType = "legacy"
	}
	var out strings.Builder
	fmt.Fprintf(&out, `<wst:RequestSecurityTokenResponse><wst:TokenType>urn:passport:%s</wst:TokenType><wsp:AppliesTo xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wst:Lifetime><wsu:Created>%s</wsu:Created><wsu:Expires>%s</wsu:Expires></wst:Lifetime><wst:RequestedSecurityToken>%s</wst:RequestedSecurityToken><wst:RequestedAttachedReference><wsse:SecurityTokenReference><wsse:Reference URI="%s"></wsse:Reference></wsse:SecurityTokenReference></wst:RequestedAttachedReference><wst:RequestedUnattachedReference><wsse:SecurityTokenReference><wsse:Reference URI="%s"></wsse:Reference></wsse:SecurityTokenReference></wst:RequestedUnattachedReference>`, tokenType, xmlEscape(domain), xmlEscape(created), xmlEscape(expires), securityToken.String(), reference, reference)
	if legacy || strings.EqualFold(domain, tokenDomainMessengerClear) {
		fmt.Fprintf(&out, `<wst:RequestedProofToken><wst:BinarySecret>%s</wst:BinarySecret></wst:RequestedProofToken>`, xmlEscape(binarySecret))
	}
	out.WriteString(`</wst:RequestSecurityTokenResponse>`)
	return out.String()
}

func renderRST2Response(user *User, material rstTokenMaterial, domains []string, created, expires string) string {
	var responses strings.Builder
	compactIndex := 1
	for _, domain := range domains {
		if strings.EqualFold(domain, tokenDomainPassportTB) {
			responses.WriteString(renderRST2TokenResponse(material.cipherValue, domain, created, expires, material.binarySecret, 0, true))
			continue
		}
		token := material.tokens[domain]
		if token == "" {
			continue
		}
		responses.WriteString(renderRST2TokenResponse(token, domain, created, expires, material.binarySecret, compactIndex, false))
		compactIndex++
	}
	puid := puidFromUUID(userUUID(user.Email))
	cid := deterministicCID(user.Email)
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<S:Envelope xmlns:S="http://www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wsa="http://www.w3.org/2005/08/addressing"><S:Header><wsa:Action xmlns:S="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="Action" S:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/02/trust/RSTR/Issue</wsa:Action><wsa:To xmlns:S="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="To" S:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To><wsse:Security S:mustUnderstand="1"><wsu:Timestamp xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="TS"><wsu:Created>%s</wsu:Created><wsu:Expires>%s</wsu:Expires></wsu:Timestamp></wsse:Security><psf:pp xmlns:psf="http://schemas.microsoft.com/Passport/SoapServices/SOAPFault"><psf:serverVersion>1</psf:serverVersion><psf:PUID>%s</psf:PUID><psf:configVersion>3.0.869.0</psf:configVersion><psf:uiVersion>3.0.869.0</psf:uiVersion><psf:mobileConfigVersion>3.0.869.0</psf:mobileConfigVersion><psf:appDataVersion>1</psf:appDataVersion><psf:authstate>0x48803</psf:authstate><psf:reqstatus>0x0</psf:reqstatus><psf:serverInfo LocVersion="0" ServerTime="%s" BuildVersion="msnpd">msnpd</psf:serverInfo><psf:cookies/><psf:browserCookies/><psf:credProperties><psf:credProperty Name="CID">%s</psf:credProperty></psf:credProperties><psf:extProperties><psf:extProperty Name="CID">%s</psf:extProperty></psf:extProperties><psf:response/></psf:pp></S:Header><S:Body><wst:RequestSecurityTokenResponseCollection xmlns:S="http://www.w3.org/2003/05/soap-envelope" xmlns:wst="http://schemas.xmlsoap.org/ws/2005/02/trust" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" xmlns:psf="http://schemas.microsoft.com/Passport/SoapServices/SOAPFault">%s</wst:RequestSecurityTokenResponseCollection></S:Body></S:Envelope>`, xmlEscape(created), xmlEscape(expires), xmlEscape(puid), xmlEscape(created), xmlEscape(cid), xmlEscape(cid), responses.String())
}

func writeRST2AuthFailure(w http.ResponseWriter, serverTime string) {
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><S:Envelope xmlns:S="http://www.w3.org/2003/05/soap-envelope" xmlns:wst="http://schemas.xmlsoap.org/ws/2005/02/trust" xmlns:psf="http://schemas.microsoft.com/Passport/SoapServices/SOAPFault"><S:Header><psf:pp><psf:serverVersion>1</psf:serverVersion><psf:authstate>0x80048800</psf:authstate><psf:reqstatus>0x80048821</psf:reqstatus><psf:serverInfo LocVersion="0" ServerTime="%s" BuildVersion="msnpd">msnpd</psf:serverInfo><psf:cookies/><psf:response/></psf:pp></S:Header><S:Body><S:Fault><S:Code><S:Value>S:Sender</S:Value><S:Subcode><S:Value>wst:FailedAuthentication</S:Value></S:Subcode></S:Code><S:Reason><S:Text xml:lang="en-US">Authentication Failure</S:Text></S:Reason><S:Detail><psf:error><psf:value>0x80048821</psf:value><psf:internalerror><psf:code>0x80041012</psf:code><psf:text>The entered and stored passwords do not match.&#x000D;&#x000A;</psf:text></psf:internalerror></psf:error></S:Detail></S:Fault></S:Body></S:Envelope>`, xmlEscape(serverTime))
}
