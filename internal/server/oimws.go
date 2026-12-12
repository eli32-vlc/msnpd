package server

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	oimNamespace2004         = "http://messenger.msn.com/ws/2004/09/oim/"
	oimNamespace2006         = "http://messenger.live.com/ws/2006/09/oim/"
	oimChallengeLifetime     = 5 * time.Minute
	oimChallengeLimit        = 4096
	oimAccountChallengeLimit = 16
)

type oimLockKeyChallenge struct {
	account string
	appid   string
	expires time.Time
}

func (s *Server) oimLockKeyChallenge(userEmail, appid string) (string, error) {
	now := time.Now()
	s.oimChallengeMu.Lock()
	defer s.oimChallengeMu.Unlock()
	accountChallenges := 0
	for key, challenge := range s.oimChallenges {
		if now.After(challenge.expires) {
			delete(s.oimChallenges, key)
			continue
		}
		if challenge.account == userEmail {
			accountChallenges++
		}
	}
	if len(s.oimChallenges) >= oimChallengeLimit || accountChallenges >= oimAccountChallengeLimit {
		return "", errors.New("too many offline-message challenges")
	}
	challenge, err := randomChallenge()
	if err != nil {
		return "", err
	}
	for {
		if _, exists := s.oimChallenges[challenge]; !exists {
			break
		}
		challenge, err = randomChallenge()
		if err != nil {
			return "", err
		}
	}
	s.oimChallenges[challenge] = oimLockKeyChallenge{account: userEmail, appid: appid, expires: now.Add(oimChallengeLifetime)}
	return challenge, nil
}

func (s *Server) validateOIMLockKey(userEmail, appid, response string) bool {
	privateKey, keyOK := msnp6ChallengeKeys[appid]
	if !keyOK || response == "" {
		return false
	}
	provided := strings.ToLower(response)
	s.oimChallengeMu.Lock()
	defer s.oimChallengeMu.Unlock()
	now := time.Now()
	for challenge, entry := range s.oimChallenges {
		if now.After(entry.expires) {
			delete(s.oimChallenges, challenge)
			continue
		}
		if entry.account != userEmail || entry.appid != appid {
			continue
		}
		expected := solveMSNP11Challenge(appid, privateKey, challenge)
		if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1 {
			delete(s.oimChallenges, challenge)
			return true
		}
	}
	return false
}

func oimNamespace(soapAction string) string {
	action := strings.Trim(soapAction, `"`)
	action = strings.TrimPrefix(action, "http://")
	action = strings.TrimPrefix(action, "https://")
	if strings.HasPrefix(action, "messenger.msn.com/ws/2004/09/oim/") {
		return oimNamespace2004
	}
	return oimNamespace2006
}

func writeOIMFault(w http.ResponseWriter, namespace, faultCode, lockKeyChallenge string) {
	var detail strings.Builder
	if faultCode == "AuthenticationFailed" {
		detail.WriteString(`<TweenerChallenge xmlns="` + namespace + `">ct=1,rver=1,wp=FS_40SEC_0_COMPACT,lc=1,id=1</TweenerChallenge>`)
		if lockKeyChallenge != "" {
			detail.WriteString(`<LockKeyChallenge xmlns="` + namespace + `">` + xmlEscape(lockKeyChallenge) + `</LockKeyChallenge>`)
		}
	}
	faultActor := ""
	if faultCode == "AuthenticationFailed" {
		faultActor = `<faultactor>https://ows.messenger.msn.com/OimWS/oim.asmx</faultactor>`
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><soap:Fault><faultcode xmlns:q0="%s">q0:%s</faultcode><faultstring>Exception of type 'System.Web.Services.Protocols.SoapException' was thrown.</faultstring>%s<detail>%s</detail></soap:Fault></soap:Body></soap:Envelope>`, namespace, faultCode, faultActor, detail.String())
}

func validOIMSequence(value string) bool {
	if value == "" {
		return false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func forbiddenOIMHeader(headers mail.Header) bool {
	for name := range headers {
		for _, forbidden := range []string{"X-Message-Info", "Received", "From", "To", "Subject", "X-OIM-originatingSource", "X-OIMProxy", "Message-ID", "X-OriginalArrivalTime", "Date", "Return-Path"} {
			if strings.EqualFold(name, forbidden) {
				return true
			}
		}
	}
	return false
}

func decodeOfflineBase64(body []byte) (string, bool) {
	for _, line := range strings.Split(string(body), "\n") {
		if len(strings.TrimRight(line, "\r")) > 76 {
			return "", false
		}
	}
	compact := strings.Join(strings.Fields(string(body)), "")
	decoded, err := base64.StdEncoding.DecodeString(compact)
	if err != nil || !utf8.Valid(decoded) {
		return "", false
	}
	return string(decoded), true
}

func validOIMMIME(headers mail.Header, sequenceNumber string) (string, bool) {
	if forbiddenOIMHeader(headers) {
		return "", false
	}
	if strings.TrimSpace(headers.Get("MIME-Version")) != "1.0" {
		return "", false
	}
	mediaType := strings.TrimSpace(strings.Split(headers.Get("Content-Type"), ";")[0])
	if !strings.EqualFold(mediaType, "text/plain") {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(headers.Get("Content-Transfer-Encoding")), "base64") {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(headers.Get("X-OIM-Message-Type")), "OfflineMessage") {
		return "", false
	}
	if strings.TrimSpace(headers.Get("X-OIM-Sequence-Num")) != sequenceNumber {
		return "", false
	}
	runID, ok := normalizeMachineGUID(headers.Get("X-OIM-Run-Id"))
	return runID, ok
}

func writeOIMStoreResponse(w http.ResponseWriter, namespace, identifier, sequenceNumber string) {
	if identifier == "" {
		identifier = "http://messenger.msn.com"
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header><SequenceAcknowledgment xmlns="http://schemas.xmlsoap.org/ws/2003/03/rm"><Identifier xmlns="http://schemas.xmlsoap.org/ws/2002/07/utility">%s</Identifier><AcknowledgmentRange Upper="%s" Lower="%s" /></SequenceAcknowledgment></soap:Header><soap:Body><StoreResponse xmlns="%s"><PointsConsumed>0</PointsConsumed></StoreResponse></soap:Body></soap:Envelope>`, xmlEscape(identifier), sequenceNumber, sequenceNumber, namespace)
}

func (s *Server) handleOIMWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "text/xml") {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	namespace := oimNamespace(r.Header.Get("SOAPAction"))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	root, err := parseXMLTree(body)
	if err != nil {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}
	header := xmlChild(root, "Header")
	bodyXML := xmlChild(root, "Body")
	from := xmlChild(header, "From")
	to := xmlChild(header, "To")
	ticket := xmlChild(header, "Ticket")
	sequence := xmlChild(header, "Sequence")
	contentNode := xmlChild(bodyXML, "Content")
	if from == nil || to == nil || ticket == nil || sequence == nil || contentNode == nil || strings.TrimSpace(xmlText(xmlChild(bodyXML, "MessageType"))) != "text" {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}

	token := passportTicket(ticket.attrs["passport"])
	user, err := s.store.AuthenticateTokenIdentity(token, tokenDomainMessenger, tokenDomainWebProfile)
	if err != nil {
		writeOIMFault(w, namespace, "AuthenticationFailed", "")
		return
	}
	appid := ticket.attrs["appid"]
	if !s.validateOIMLockKey(user.Email, appid, ticket.attrs["lockkey"]) {
		challenge, challengeErr := s.oimLockKeyChallenge(user.Email, appid)
		if challengeErr != nil {
			writeOIMFault(w, namespace, "SystemUnavailable", "")
			return
		}
		writeOIMFault(w, namespace, "AuthenticationFailed", challenge)
		return
	}

	if !strings.EqualFold(NormalizeEmail(from.attrs["memberName"]), user.Email) {
		writeOIMFault(w, namespace, "SystemUnavailable", "")
		return
	}
	recipient, err := s.store.GetUser(to.attrs["memberName"])
	if err != nil {
		writeOIMFault(w, namespace, "SystemUnavailable", "")
		return
	}
	allowed, err := s.store.AllowsContact(recipient.Email, user.Email)
	if err != nil || !allowed {
		writeOIMFault(w, namespace, "SystemUnavailable", "")
		return
	}

	sequenceNumber := strings.TrimSpace(xmlText(xmlChild(sequence, "MessageNumber")))
	if !validOIMSequence(sequenceNumber) {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}
	friendlyName := user.DisplayName
	if encodedName := from.attrs["friendlyName"]; encodedName != "" {
		if len(encodedName) > 48 {
			writeOIMFault(w, namespace, "InvalidContent", "")
			return
		}
		decodedName, decodeErr := new(mime.WordDecoder).DecodeHeader(encodedName)
		if decodeErr != nil {
			writeOIMFault(w, namespace, "InvalidContent", "")
			return
		}
		if decodedName != "" {
			friendlyName = decodedName
		}
	}

	headers, encodedBody, ok := splitMIMEHeaders([]byte(xmlText(contentNode)))
	if !ok {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}
	runID, ok := validOIMMIME(headers, sequenceNumber)
	if !ok {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}
	decodedBody, ok := decodeOfflineBase64(encodedBody)
	if !ok {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}

	sequenceValue, err := strconv.Atoi(sequenceNumber)
	if err != nil || sequenceValue < 1 {
		writeOIMFault(w, namespace, "InvalidContent", "")
		return
	}
	if _, err := s.store.SaveOfflineMessage(user.Email, friendlyName, recipient.Email, decodedBody, runID, sequenceValue); err != nil {
		if errors.Is(err, ErrOfflineMailboxFull) {
			writeOIMFault(w, namespace, "SenderThrottleLimitExceeded", "")
		} else {
			writeOIMFault(w, namespace, "SystemUnavailable", "")
		}
		return
	}
	writeOIMStoreResponse(w, namespace, strings.TrimSpace(xmlText(xmlChild(sequence, "Identifier"))), sequenceNumber)
}
