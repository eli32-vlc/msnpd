package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const signedCircleTicketFormat = `<?xml version="1.0" encoding="utf-16"?><SignedTicket xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" ver="1" keyVer="1"><Data>%s</Data><Sig>%s</Sig></SignedTicket>`

func (s *Server) circleTicketKey() (*rsa.PrivateKey, error) {
	s.circleKeyMu.Lock()
	defer s.circleKeyMu.Unlock()
	if s.circleKey != nil {
		return s.circleKey, nil
	}
	if encoded, err := s.store.ServerSettingValue("circle_ticket_rsa_key"); err == nil && encoded != "" {
		if der, err := hex.DecodeString(encoded); err == nil {
			if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
				s.circleKey = key
				return key, nil
			}
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetServerSetting("circle_ticket_rsa_key", hex.EncodeToString(x509.MarshalPKCS1PrivateKey(key))); err != nil {
		return nil, err
	}
	s.circleKey = key
	return key, nil
}

// The legacy ticket format declares UTF-16 even though MSNP18 clients carry it as UTF-8 XML text.
func circleTicketData(email string, circleIDs []string) []byte {
	var ticket strings.Builder
	ticket.WriteString(`<?xml version="1.0" encoding="utf-16"?>
<Ticket xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">`)
	for _, circleID := range circleIDs {
		ticket.WriteString(`
  <Circle Id="`)
		ticket.WriteString(circleGUID(circleID))
		ticket.WriteString(`" HostedDomain="live.com" />`)
	}
	ticket.WriteString(`
  <TS>0000-01-01T00:00:00</TS>
  <CID>`)
	ticket.WriteString(deterministicCID(email))
	ticket.WriteString(`</CID>
</Ticket>`)
	return []byte(strings.ReplaceAll(ticket.String(), "\n", "\r\n"))
}

// MSNP18 CircleTickets use the legacy RSA-SHA1 signature format.
func (s *Server) signedCircleTicket(email string) (string, error) {
	key, err := s.circleTicketKey()
	if err != nil {
		return "", err
	}
	userCircles, err := s.store.CirclesForUser(email)
	if err != nil {
		return "", err
	}
	circleIDs := make([]string, 0, len(userCircles))
	for _, userCircle := range userCircles {
		if userCircle.Membership.State == circleStateAccepted || userCircle.Membership.State == circleStateWaitingResponse {
			circleIDs = append(circleIDs, userCircle.Circle.ID)
		}
	}
	data := circleTicketData(email, circleIDs)
	digest := sha1.Sum(data)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, digest[:])
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(signedCircleTicketFormat, base64.StdEncoding.EncodeToString(data), base64.StdEncoding.EncodeToString(signature)), nil
}

// Validation normalizes the legacy declaration to the encoding clients actually use.
func normalizeDeclaredUTF16XML(data []byte) []byte {
	data = bytes.Replace(data, []byte(`encoding="utf-16"`), []byte(`encoding="utf-8"`), 1)
	return bytes.Replace(data, []byte(`encoding='utf-16'`), []byte(`encoding='utf-8'`), 1)
}

func parseUTF16DeclaredXML(data []byte) (*xmlNode, error) {
	return parseXMLTree(normalizeDeclaredUTF16XML(data))
}

func validateSignedCircleTicket(encodedTicket, email string, key *rsa.PublicKey) bool {
	signedXML, err := base64.StdEncoding.DecodeString(encodedTicket)
	if err != nil || len(signedXML) == 0 || len(signedXML) > 16*1024 {
		return false
	}
	signed, err := parseUTF16DeclaredXML(signedXML)
	if err != nil || signed.name != "SignedTicket" || signed.attrs["ver"] != "1" || signed.attrs["keyVer"] != "1" {
		return false
	}
	dataNode := xmlChild(signed, "Data")
	sigNode := xmlChild(signed, "Sig")
	if dataNode == nil || sigNode == nil {
		return false
	}
	data, err := base64.StdEncoding.DecodeString(xmlText(dataNode))
	if err != nil || len(data) == 0 || len(data) > 16*1024 {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(xmlText(sigNode))
	if err != nil || len(signature) == 0 {
		return false
	}
	digest := sha1.Sum(data)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA1, digest[:], signature); err != nil {
		return false
	}
	ticket, err := parseUTF16DeclaredXML(data)
	if err != nil || ticket.name != "Ticket" {
		return false
	}
	cid := xmlText(xmlChild(ticket, "CID"))
	return cid != "" && cid == deterministicCID(email)
}
