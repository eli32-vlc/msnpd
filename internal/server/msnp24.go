package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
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

func msnp24AuthResponse(threadsEnabled bool) string {
	newThreadAllowed := "false"
	if threadsEnabled {
		newThreadAllowed = "true"
	}
	return `<auth-response><new-thread-allowed>` + newThreadAllowed + `</new-thread-allowed><p2p-migration-allowed>false</p2p-migration-allowed></auth-response>`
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
	response := msnp24AuthResponse(n.msnp24Version >= 2)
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
	bindVersion, err := strconv.Atoi(xmlText(xmlChild(root, "ver")))
	if err != nil || bindVersion < 1 {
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
	n.msnp24ThreadsEnabled = bindVersion >= 2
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

func msnp24SafeHeaderValue(value string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, value)
}

func msnp24AugmentMSNP21Payload(payload []byte, message *CloudMessage, senderName string) []byte {
	if message == nil {
		return payload
	}
	parts := bytes.SplitN(payload, []byte("\r\n\r\n"), 4)
	if len(parts) != 4 {
		return payload
	}
	inner := string(parts[2])
	innerHeaders := parseCircleMIMEHeaders(parts[2])
	if innerHeaders["message-id"] != "" {
		return payload
	}
	timestamp := time.UnixMilli(message.SentAtMS).UTC().Format("2006-01-02T15:04:05Z")
	metadata := "\r\nMessage-ID: " + strconv.FormatInt(message.SentAtMS, 10) + "\r\nIM-Display-Name: " + msnp24SafeHeaderValue(senderName) + "\r\nRelationship-Type: Explicit\r\nIs-Active: true\r\nOriginal-Arrival-Time: " + timestamp
	parts[2] = []byte(inner + metadata)
	return bytes.Join(parts, []byte("\r\n\r\n"))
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
	case `MSGR\THREAD`:
		if !n.registered {
			return false
		}
		return n.handleMSNP24ThreadPUT(trid, root)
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
		response := msnp24AuthResponse(n.msnp24ThreadsEnabled)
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

	case `MSGR\CONVERSATION`:
		if n.user == nil || root.name != "conversation" {
			return false
		}
		conversationID, ok := normalizeMSNP24ConversationID(xmlText(xmlChild(root, "id")))
		if !ok || !n.validMSNP24Conversation(conversationID) {
			return false
		}
		consumptionHorizon := xmlText(xmlChild(xmlChild(root, "properties"), "consumptionhorizon"))
		if err := n.server.store.SetMSNP24ConversationConsumptionHorizon(n.user.Email, conversationID, consumptionHorizon); err != nil {
			return false
		}
		if err := n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")); err != nil {
			return false
		}
		body := `<conversation><id>` + xmlEscape(conversationID) + `</id><properties><consumptionhorizon>` + xmlEscape(consumptionHorizon) + `</consumptionhorizon></properties></conversation>`
		for _, session := range n.server.hub.notificationSessions(n.user.Email) {
			if session.dialect != 24 || !session.registered {
				continue
			}
			headers := []msnp24Header{{name: "Context", value: session.msnp24Context}}
			_ = session.sendPayload("NFY", []string{"0", `MSGR\CONVERSATION`}, msnp24Payload(headers, body))
		}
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
		subscribeHotmail := false
		notifications := xmlChild(root, "notifications")
		partners := xmlChild(notifications, "partners")
		for _, partner := range xmlChildren(partners, "partner") {
			if strings.EqualFold(xmlText(partner), "Hotmail") {
				subscribeHotmail = true
			}
		}
		if err := n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")); err != nil {
			return false
		}
		if subscribeHotmail && !n.msnp24Hotmail {
			n.msnp24Hotmail = true
			n.sendInitialOIMMetadata()
		}
		n.server.hub.sendInitialPresence(n, trid)
		return true

	case `MSGR\CONTACTS`:
		if n.user == nil || root.name != "ml" {
			return false
		}
		contacts := msnp24XMLContactNodes(root)
		if len(contacts) > 512 {
			return false
		}
		for _, contact := range contacts {
			if contact.attrs["t"] != "8" {
				continue
			}
			subscribesIM := false
			for _, service := range xmlChildren(contact, "s") {
				if strings.EqualFold(service.attrs["n"], "IM") {
					subscribesIM = true
					break
				}
			}
			if !subscribesIM {
				continue
			}
			email, ok := n.resolveMSNP24Entity(contact.attrs["n"])
			if !ok {
				continue
			}
			n.updateServiceSubscription(email, mlForward, true)
		}
		return n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")) == nil

	case `MSGR\PARTNERS`, `MSGR\OPTIONS`, `MSGR\NETWORKS`, `MSGR\REPORTSPAM`:
		if n.user == nil {
			return false
		}
		return n.sendPayload("PUT", []string{trid, args[0]}, msnp24Payload(nil, "")) == nil
	}
	return false
}

func (n *notificationSession) validMSNP24Conversation(conversationID string) bool {
	if strings.HasPrefix(conversationID, "19:") {
		_, err := n.server.store.MSNP24Thread(conversationID)
		return err == nil
	}
	if !strings.HasPrefix(conversationID, "8:") {
		return false
	}
	_, ok := n.resolveMSNP24Entity(strings.TrimPrefix(conversationID, "8:"))
	return ok
}

func msnp24XMLContactNodes(root *xmlNode) []*xmlNode {
	if root == nil {
		return nil
	}
	var contacts []*xmlNode
	if root.name == "c" {
		contacts = append(contacts, root)
	}
	for _, child := range root.children {
		contacts = append(contacts, msnp24XMLContactNodes(child)...)
	}
	return contacts
}

func (n *notificationSession) handleMSNP24SDG(trid string, args []string, payload []byte) bool {
	if n.user == nil || len(args) != 1 || args[0] != "MSGR" {
		return false
	}
	headers, body := msnp24SplitPayload(payload)
	if !n.validMSNP24Registration(headers) {
		return false
	}
	routing, _, _, _, parsed := splitCircleMIME(body)
	if parsed && strings.HasPrefix(strings.ToLower(routing["to"]), "19:") {
		return n.handleMSNP24ThreadSDG(trid, body)
	}
	converted, ok := n.msnp24InnerToMSNP21(body)
	if !ok {
		return false
	}
	n.handleSDG(trid, converted)
	return true
}

const msnp24SyncStatePrefix = "6d73706e64"

func msnp24EncodeSyncState(offset int) string {
	if offset < 0 {
		offset = 0
	}
	return fmt.Sprintf("%s%08x", msnp24SyncStatePrefix, offset)
}

func msnp24DecodeSyncState(value string) int {
	if len(value) != len(msnp24SyncStatePrefix)+8 || !strings.HasPrefix(value, msnp24SyncStatePrefix) {
		return 0
	}
	offset, err := strconv.ParseInt(value[len(msnp24SyncStatePrefix):], 16, 32)
	if err != nil || offset < 0 {
		return 0
	}
	return int(offset)
}

func msnp24XMLInt64(root *xmlNode, name string, fallback int64) int64 {
	text := xmlText(xmlChild(root, name))
	if text == "" {
		return fallback
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 {
		return fallback
	}
	return value
}

func msnp24XMLPageSize(root *xmlNode) int {
	value := int(msnp24XMLInt64(root, "pagesize", 100))
	if value < 1 {
		return 100
	}
	if value > 100 {
		return 100
	}
	return value
}

func msnp24CloudMessageXML(message CloudMessage) string {
	from := "8:" + msnp24LiveID(message.SenderEmail)
	if threadSender, ok := normalizeMSNP24ThreadID(message.SenderEmail); ok {
		from = threadSender
	} else if endpoint := strings.TrimSpace(message.SenderEndpoint); endpoint != "" {
		from += ";epid=" + endpoint
	}
	timestamp := time.UnixMilli(message.SentAtMS).UTC().Format("2006-01-02T15:04:05.000Z")
	out := `<message><messageid>` + strconv.FormatInt(message.SentAtMS, 10) + `</messageid><originalarrivaltime>` + timestamp + `</originalarrivaltime><from>` + xmlEscape(from) + `</from><messagetype>` + xmlEscape(message.MessageType) + `</messagetype><content>` + xmlEscape(message.Body) + `</content>`
	if message.ClientMessageID != "" {
		out += `<clientmessageid>` + xmlEscape(message.ClientMessageID) + `</clientmessageid>`
	}
	out += `<composetime>` + timestamp + `</composetime></message>`
	return out
}

func msnp24CloudConversationXMLID(userEmail string, message CloudMessage) string {
	if strings.HasPrefix(message.ConversationID, "thread:") {
		return strings.TrimPrefix(message.ConversationID, "thread:")
	}
	if strings.HasPrefix(message.ConversationID, "direct:") {
		participants := strings.Split(strings.TrimPrefix(message.ConversationID, "direct:"), "|")
		if len(participants) == 2 {
			if strings.EqualFold(participants[0], userEmail) {
				return "8:" + msnp24LiveID(participants[1])
			}
			return "8:" + msnp24LiveID(participants[0])
		}
	}
	return "8:" + msnp24LiveID(message.SenderEmail)
}

func (n *notificationSession) msnp24CloudThreadXML(message CloudMessage) string {
	if !strings.HasPrefix(message.ConversationID, "thread:") {
		return ""
	}
	threadID := strings.TrimPrefix(message.ConversationID, "thread:")
	thread, err := n.server.store.MSNP24Thread(threadID)
	if err != nil {
		return ""
	}
	lastJoinAt := thread.CreatedAtMS
	for _, member := range thread.Members {
		if strings.EqualFold(member.Email, n.user.Email) && member.CreatedAtMS > 0 {
			lastJoinAt = member.CreatedAtMS
			break
		}
	}
	out := `<thread><lastjoinat>` + strconv.FormatInt(lastJoinAt, 10) + `</lastjoinat>`
	if leftAt, err := n.server.store.MSNP24ThreadDeparture(thread.ID, n.user.Email); err == nil && leftAt > 0 {
		out += `<lastleaveat>` + strconv.FormatInt(leftAt, 10) + `</lastleaveat>`
	}
	out += `<version>` + strconv.FormatInt(thread.VersionMS, 10) + `</version>`
	if thread.Topic != "" {
		out += `<topic>` + xmlEscape(thread.Topic) + `</topic>`
	}
	return out + `</thread>`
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
		start := msnp24XMLInt64(root, "start", 0)
		pageSize := msnp24XMLPageSize(root)
		offset := msnp24DecodeSyncState(xmlText(xmlChild(root, "syncstate")))
		messages, hasMore, err := n.server.store.RecentCloudConversations(n.user.Email, start, offset, pageSize)
		if err != nil {
			return false
		}
		var conversations strings.Builder
		for _, message := range messages {
			conversationID := msnp24CloudConversationXMLID(n.user.Email, message)
			properties := `<properties></properties>`
			if consumptionHorizon, err := n.server.store.MSNP24ConversationConsumptionHorizon(n.user.Email, conversationID); err == nil && consumptionHorizon != "" {
				properties = `<properties><consumptionhorizon>` + xmlEscape(consumptionHorizon) + `</consumptionhorizon></properties>`
			}
			conversations.WriteString(`<conversation><id>` + xmlEscape(conversationID) + `</id><version>` + strconv.FormatInt(message.SentAtMS, 10) + `</version>` + properties + `<options></options><messages>` + msnp24CloudMessageXML(message) + `</messages>` + n.msnp24CloudThreadXML(message) + `</conversation>`)
		}
		nextOffset := offset + len(messages)
		hasMoreText := "False"
		if hasMore {
			hasMoreText = "True"
		}
		response = `<recentconversations-response><conversations>` + conversations.String() + `</conversations><syncstate>` + msnp24EncodeSyncState(nextOffset) + `</syncstate><hasmore>` + hasMoreText + `</hasmore></recentconversations-response>`
	case `MSGR\THREADS`:
		var ok bool
		response, ok = n.handleMSNP24ThreadsGET(trid, root)
		if !ok {
			return false
		}
	case `MSGR\MESSAGESBYCONVERSATION`:
		if root.name != "messagesbyconversation" || xmlText(xmlChild(root, "id")) == "" {
			return false
		}
		id := xmlText(xmlChild(root, "id"))
		start := msnp24XMLInt64(root, "start", 0)
		pageSize := msnp24XMLPageSize(root)
		offset := msnp24DecodeSyncState(xmlText(xmlChild(root, "messagessyncstate")))
		var messages []CloudMessage
		var hasMore bool
		var err error
		if strings.HasPrefix(strings.ToLower(id), "19:") {
			threadID, validThread := normalizeMSNP24ThreadID(id)
			if !validThread {
				return false
			}
			messages, hasMore, err = n.server.store.CloudThreadMessages(n.user.Email, threadID, start, offset, pageSize)
		} else {
			entity := strings.TrimPrefix(id, "8:")
			otherEmail, ok := n.resolveMSNP24Entity(entity)
			if !ok {
				return false
			}
			messages, hasMore, err = n.server.store.CloudMessagesByConversation(n.user.Email, otherEmail, start, offset, pageSize)
		}
		if err != nil {
			return false
		}
		var messageXML strings.Builder
		for _, message := range messages {
			messageXML.WriteString(msnp24CloudMessageXML(message))
		}
		nextOffset := offset + len(messages)
		hasMoreText := "False"
		if hasMore {
			hasMoreText = "True"
		}
		response = `<messagesbyconversation-response><id>` + xmlEscape(id) + `</id><messages>` + messageXML.String() + `</messages><messagessyncstate>` + msnp24EncodeSyncState(nextOffset) + `</messagessyncstate><hasmore>` + hasMoreText + `</hasmore></messagesbyconversation-response>`
	default:
		return false
	}
	responseHeaders := []msnp24Header{{name: "Context", value: n.msnp24Context}}
	return n.sendPayload("GET", []string{trid, "MSGR"}, msnp24Payload(responseHeaders, response)) == nil
}
