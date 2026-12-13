package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

type msnp24Header struct {
	name  string
	value string
}

func msnp24Payload(headers []msnp24Header, body string) []byte {
	var out strings.Builder
	for _, header := range headers {
		out.WriteString(header.name)
		out.WriteString(": ")
		out.WriteString(header.value)
		out.WriteString("\r\n")
	}
	out.WriteString("\r\n")
	out.WriteString(body)
	return []byte(out.String())
}

func msnp24SplitPayload(payload []byte) (map[string]string, []byte) {
	headers := make(map[string]string)
	if bytes.HasPrefix(payload, []byte("\r\n")) {
		return headers, payload[2:]
	}
	if bytes.HasPrefix(payload, []byte("\n")) {
		return headers, payload[1:]
	}
	separator := bytes.Index(payload, []byte("\r\n\r\n"))
	separatorLength := 4
	lineEnding := "\r\n"
	if separator < 0 {
		separator = bytes.Index(payload, []byte("\n\n"))
		separatorLength = 2
		lineEnding = "\n"
	}
	if separator < 0 {
		return headers, payload
	}
	for _, line := range strings.Split(string(payload[:separator]), lineEnding) {
		name, value, ok := strings.Cut(line, ":")
		if ok {
			headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	return headers, payload[separator+separatorLength:]
}

func msnp24XMLBody(payload []byte) []byte {
	_, body := msnp24SplitPayload(payload)
	return body
}

func msnp24XMLRoot(payload []byte) (*xmlNode, bool) {
	root, err := parseXMLTree(msnp24XMLBody(payload))
	return root, err == nil && root != nil
}

func (n *notificationSession) handleCNT(trid string, args []string, payload []byte) bool {
	if n.dialect != 0 || n.user != nil || len(args) != 1 || args[0] != "CON" {
		return false
	}
	root, ok := msnp24XMLRoot(payload)
	if !ok || root.name != "connect" || xmlText(xmlChild(root, "ver")) == "" || xmlChild(root, "agent") == nil {
		return false
	}
	version := xmlText(xmlChild(root, "ver"))
	versionNumber, err := strconv.Atoi(version)
	if err != nil || versionNumber < 1 {
		return false
	}
	n.dialect = 24
	n.msnp24Version = versionNumber
	response := `<connect-response><ver>` + xmlEscape(version) + `</ver><qostest>false</qostest>`
	if version != "1" {
		response += `<nonce>` + randomUUID() + `</nonce>`
	}
	response += `</connect-response>`
	return n.sendPayload("CNT", []string{trid, "CON"}, msnp24Payload(nil, response)) == nil
}

func (n *notificationSession) handleATH(trid string, args []string, payload []byte) bool {
	if n.dialect != 24 || len(args) != 1 || args[0] != `CON\USER` {
		return false
	}
	var root *xmlNode
	if len(payload) == 0 {
		if n.msnp24Version != 1 {
			return false
		}
	} else {
		var ok bool
		root, ok = msnp24XMLRoot(payload)
		if !ok || root.name != "user" {
			return false
		}
	}
	var user *User
	var token string
	var err error
	if len(payload) == 0 || xmlChild(root, "web-compact-ticket") != nil {
		user, token, err = n.authenticateGatewayWeb()
	} else if compactTicket := xmlText(xmlChild(root, "ssl-compact-ticket")); compactTicket != "" {
		token = passportTicket(compactTicket)
		user, err = n.server.store.AuthenticateTokenIdentity(token, tokenDomainChatService, tokenDomainLiveSSL)
	} else {
		err = errors.New("missing MSNP24 credentials")
	}
	if err != nil {
		_ = n.sendPayload("911", []string{trid, "CON", "23"}, msnp24Payload(nil, "Authentication failed"))
		return false
	}
	if n.user != nil && NormalizeEmail(n.user.Email) != NormalizeEmail(user.Email) {
		return false
	}
	if n.user == nil {
		n.pendingEmail = user.Email
	}
	n.authToken = token
	response := `<auth-response><new-thread-allowed>false</new-thread-allowed><p2p-migration-allowed>false</p2p-migration-allowed></auth-response>`
	return n.sendPayload("ATH", []string{trid, "CON"}, msnp24Payload(nil, response)) == nil
}

func (n *notificationSession) handleBND(trid string, args []string, payload []byte) bool {
	if n.dialect != 24 || n.registered || n.pendingEmail == "" || len(args) != 1 || args[0] != `CON\MSGR` {
		return false
	}
	root, ok := msnp24XMLRoot(payload)
	if !ok || root.name != "msgr" || xmlText(xmlChild(root, "ver")) == "" {
		return false
	}
	machineGUID, ok := normalizeMachineGUID(xmlText(xmlFind(root, "epid")))
	if !ok {
		return false
	}
	challenge, err := randomChallenge()
	if err != nil {
		return false
	}
	n.machineGUID = machineGUID
	n.challenge = challenge
	now := time.Now().UTC().Unix()
	expiry := time.Now().UTC().Add(24 * time.Hour).Unix()
	registration, err := randomTokenBytes(32)
	if err != nil {
		return false
	}
	rawRegistration, err := hex.DecodeString(registration)
	if err != nil {
		return false
	}
	registration = base64.StdEncoding.EncodeToString(rawRegistration)
	contextValue, err := randomTokenBytes(8)
	if err != nil {
		return false
	}
	n.msnp24Registration = registration
	n.msnp24Context = strings.ToUpper(contextValue)
	nowText := strconv.FormatInt(now, 10)
	headers := []msnp24Header{
		{name: "UtcTime", value: nowText},
		{name: "Set-Registration", value: registration},
		{name: "Registration-Token-Expiry", value: strconv.FormatInt(expiry, 10)},
		{name: "Context", value: n.msnp24Context},
	}
	body := `<msgr-response><ver>2</ver><utctime>` + nowText + `</utctime><nonce>` + challenge + `</nonce><sample-window>0</sample-window></msgr-response>`
	return n.sendPayload("BND", []string{trid, "CON"}, msnp24Payload(headers, body)) == nil
}

func (n *notificationSession) validMSNP24Registration(headers map[string]string) bool {
	if n.msnp24Registration == "" {
		return true
	}
	provided := headers["registration"]
	return provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(n.msnp24Registration)) == 1
}

func msnp24LiveID(email string) string {
	localPart, _, _ := strings.Cut(NormalizeEmail(email), "@")
	return "live:" + localPart
}

func (n *notificationSession) resolveMSNP24Entity(entity string) (string, bool) {
	entity = strings.TrimSpace(entity)
	if !strings.HasPrefix(strings.ToLower(entity), "live:") {
		return "", false
	}
	entity = entity[len("live:"):]
	if strings.Contains(entity, "@") {
		email := NormalizeEmail(entity)
		return email, ValidEmail(email)
	}
	if n.user != nil {
		selfLocalPart, _, _ := strings.Cut(NormalizeEmail(n.user.Email), "@")
		if strings.EqualFold(entity, selfLocalPart) {
			return NormalizeEmail(n.user.Email), true
		}
		for _, list := range []string{"FL", "AL", "BL"} {
			contacts, err := n.server.store.Contacts(n.user.Email, list)
			if err != nil {
				continue
			}
			for _, contact := range contacts {
				localPart, _, _ := strings.Cut(NormalizeEmail(contact.Email), "@")
				if strings.EqualFold(entity, localPart) {
					return NormalizeEmail(contact.Email), true
				}
			}
		}
	}
	emails, err := n.server.store.EmailsByLocalPart(entity, 2)
	if err == nil && len(emails) == 1 {
		return emails[0], true
	}
	return "", false
}

func (n *notificationSession) msnp24AddressToMSNP21(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "1:") {
		return value, true
	}
	if !strings.HasPrefix(strings.ToLower(value), "8:") {
		return "", false
	}
	address := value[2:]
	entity, parameters, hasParameters := strings.Cut(address, ";")
	email, ok := n.resolveMSNP24Entity(entity)
	if !ok {
		return "", false
	}
	if hasParameters {
		return "1:" + email + ";" + parameters, true
	}
	return "1:" + email, true
}

func msnp24AddressFromMSNP21(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "8:") {
		return value, true
	}
	if !strings.HasPrefix(strings.ToLower(value), "1:") {
		return "", false
	}
	address := value[2:]
	emailPart, parameters, hasParameters := strings.Cut(address, ";")
	email := NormalizeEmail(emailPart)
	if !ValidEmail(email) {
		return "", false
	}
	converted := "8:" + msnp24LiveID(email)
	if hasParameters {
		converted += ";" + parameters
	}
	return converted, true
}

func rewriteMSNP24Routing(payload []byte, convert func(string) (string, bool)) ([]byte, bool) {
	separator := bytes.Index(payload, []byte("\r\n\r\n"))
	if separator < 0 {
		return nil, false
	}
	lines := strings.Split(string(payload[:separator]), "\r\n")
	for i, line := range lines {
		var prefix string
		if strings.HasPrefix(strings.ToLower(line), "to:") {
			prefix = "To:"
		} else if strings.HasPrefix(strings.ToLower(line), "from:") {
			prefix = "From:"
		} else {
			continue
		}
		converted, ok := convert(strings.TrimSpace(line[len(prefix):]))
		if !ok {
			return nil, false
		}
		lines[i] = prefix + " " + converted
	}
	rewritten := []byte(strings.Join(lines, "\r\n"))
	rewritten = append(rewritten, payload[separator:]...)
	return rewritten, true
}

func (n *notificationSession) msnp24InnerToMSNP21(payload []byte) ([]byte, bool) {
	return rewriteMSNP24Routing(payload, n.msnp24AddressToMSNP21)
}

func msnp24InnerFromMSNP21(payload []byte) ([]byte, bool) {
	return rewriteMSNP24Routing(payload, msnp24AddressFromMSNP21)
}

func msnp24WrappedMSNP21Payload(payload []byte, context string) ([]byte, bool) {
	converted, ok := msnp24InnerFromMSNP21(payload)
	if !ok {
		return nil, false
	}
	var headers []msnp24Header
	if context != "" {
		headers = append(headers, msnp24Header{name: "Context", value: context})
	}
	return msnp24Payload(headers, string(converted)), true
}

func (n *notificationSession) handleMSNP24PUT(trid string, args []string, payload []byte) bool {
	if len(args) != 1 {
		return false
	}
	headers, body := msnp24SplitPayload(payload)
	if !n.validMSNP24Registration(headers) {
		return false
	}
	xmlCommand := args[0] != `MSGR\PRESENCE`
	var root *xmlNode
	if xmlCommand {
		var err error
		root, err = parseXMLTree(body)
		if err != nil || root == nil {
			return false
		}
	}
	switch args[0] {
	case `MSGR\CHALLENGE`:
		if n.registered || n.pendingEmail == "" || n.challenge == "" || root.name != "challenge" {
			return false
		}
		appID := xmlText(xmlChild(root, "appId"))
		privateKey, ok := msnp6ChallengeKeys[appID]
		if !ok {
			return false
		}
		expected := solveMSNP11Challenge(appID, privateKey, n.challenge)
		provided := strings.ToLower(xmlText(xmlChild(root, "response")))
		if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			_ = n.sendPayload("911", []string{trid, "CON", "23"}, msnp24Payload(nil, "Authentication failed"))
			return false
		}
		email := n.pendingEmail
		user, err := n.server.store.GetUser(email)
		if err != nil || !n.registerAuthenticatedUser(user) {
			return false
		}
		n.challenge = ""
		response := `<auth-response><new-thread-allowed>false</new-thread-allowed><p2p-migration-allowed>false</p2p-migration-allowed></auth-response>`
		headers := []msnp24Header{{name: "Context", value: n.msnp24Context}}
		return n.sendPayload("ATH", []string{"0", "CON"}, msnp24Payload(headers, response)) == nil

	case `MSGR\PRESENCE`:
		if n.user == nil {
			return false
		}
		converted, ok := n.msnp24InnerToMSNP21(body)
		if !ok {
			return false
		}
		n.handleUserPUT(trid, converted)
		return true

	case `MSGR\ACTIVEENDPOINT`:
		if n.user == nil || root.name != "activeendpoint" {
			return false
		}
		timeout := xmlText(xmlChild(root, "timeout"))
		if timeout != "" {
			value, err := strconv.Atoi(timeout)
			if err != nil || value < 0 {
				return false
			}
			n.statusMu.Lock()
			n.endpointIdle = value == 0
			n.endpointIdleSet = true
			n.statusMu.Unlock()
		}
		return n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")) == nil

	case `MSGR\SUBSCRIPTIONS`:
		if n.user == nil || root.name != "subscribe" {
			return false
		}
		presence := xmlChild(root, "presence")
		buddies := xmlChild(presence, "buddies")
		if xmlChild(buddies, "all") != nil {
			contacts, err := n.server.store.Contacts(n.user.Email, "FL")
			if err != nil {
				return false
			}
			for _, contact := range contacts {
				n.updateServiceSubscription(contact.Email, mlForward, true)
			}
		}
		if err := n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")); err != nil {
			return false
		}
		n.server.hub.sendInitialPresence(n, trid)
		return true

	case `MSGR\CONTACTS`, `MSGR\PARTNERS`, `MSGR\OPTIONS`, `MSGR\NETWORKS`, `MSGR\REPORTSPAM`:
		if n.user == nil {
			return false
		}
		return n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")) == nil
	}
	return false
}

func (n *notificationSession) handleMSNP24SDG(trid string, args []string, payload []byte) bool {
	if n.user == nil || len(args) != 1 || args[0] != "MSGR" {
		return false
	}
	headers, body := msnp24SplitPayload(payload)
	if !n.validMSNP24Registration(headers) {
		return false
	}
	converted, ok := n.msnp24InnerToMSNP21(body)
	if !ok {
		return false
	}
	n.handleSDG(trid, converted)
	return true
}

func (n *notificationSession) handleMSNP24GET(trid string, args []string, payload []byte) bool {
	if n.user == nil || len(args) != 1 {
		return false
	}
	headers, body := msnp24SplitPayload(payload)
	if !n.validMSNP24Registration(headers) {
		return false
	}
	root, err := parseXMLTree(body)
	if err != nil || root == nil {
		return false
	}
	var response string
	switch args[0] {
	case `MSGR\RECENTCONVERSATIONS`:
		if root.name != "recentconversations" {
			return false
		}
		response = `<recentconversations-response><conversations></conversations><syncstate></syncstate><hasmore>False</hasmore></recentconversations-response>`
	case `MSGR\MESSAGESBYCONVERSATION`:
		if root.name != "messagesbyconversation" || xmlText(xmlChild(root, "id")) == "" {
			return false
		}
		response = `<messagesbyconversation-response><id>` + xmlEscape(xmlText(xmlChild(root, "id"))) + `</id><messages></messages><messagessyncstate></messagessyncstate><hasmore>False</hasmore></messagesbyconversation-response>`
	default:
		return false
	}
	responseHeaders := []msnp24Header{{name: "Context", value: n.msnp24Context}}
	return n.sendPayload("GET", []string{trid, "MSGR"}, msnp24Payload(responseHeaders, response)) == nil
}
