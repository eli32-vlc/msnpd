package server

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

const (
	bridgeQueuedMessageLimit = 32
	bridgeQueuedByteLimit    = 1024 * 1024
)

type bridgeSendStatus int

const (
	bridgeSendUnavailable bridgeSendStatus = iota
	bridgeSendAccepted
	bridgeSendQueueFull
)

type bridgeQueuedMessage struct {
	senderEmail    string
	recipientEmail string
	displayName    string
	payload        []byte
}

func parseLegacyMIME(data []byte) (circleMIMEHeaders, []byte, bool) {
	parts := bytes.SplitN(data, []byte("\r\n\r\n"), 2)
	if len(parts) != 2 {
		return nil, nil, false
	}
	return parseCircleMIMEHeaders(parts[0]), parts[1], true
}

func legacyContentType(headers circleMIMEHeaders) string {
	contentType, _, _ := strings.Cut(headers["content-type"], ";")
	return strings.ToLower(strings.TrimSpace(contentType))
}

func legacyDatacastID(body []byte) string {
	for _, line := range bytes.Split(body, []byte("\r\n")) {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if ok && strings.EqualFold(strings.TrimSpace(string(key)), "ID") {
			return strings.TrimSpace(string(value))
		}
	}
	return ""
}

func legacyPayloadToMSNP21SDG(recipientEmail, senderEmail string, payload []byte) ([]byte, bool) {
	headers, body, ok := parseLegacyMIME(payload)
	if !ok {
		return nil, false
	}
	messageType := ""
	serviceChannel := ""
	contentType := "Text/plain; charset=UTF-8"
	format := ""
	switch legacyContentType(headers) {
	case "text/plain":
		messageType = "Text"
		serviceChannel = "IM/Online"
		if value := headers["content-type"]; value != "" {
			contentType = value
		}
		format = headers["x-mms-im-format"]
	case "text/x-msmsgscontrol":
		messageType = "Control/Typing"
		body = nil
	case "text/x-msnmsgr-datacast":
		if legacyDatacastID(body) != "1" {
			return nil, false
		}
		messageType = "Nudge"
		body = []byte("\r\n")
	default:
		return nil, false
	}

	var out strings.Builder
	out.WriteString("Routing: 1.0\r\nTo: 1:" + NormalizeEmail(recipientEmail) + "\r\nFrom: 1:" + NormalizeEmail(senderEmail) + ";epid=" + msnp21ZeroEndpoint + "\r\n")
	if serviceChannel != "" {
		out.WriteString("Service-Channel: " + serviceChannel + "\r\n")
	}
	out.WriteString("\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: " + messageType + "\r\nContent-Type: " + contentType + "\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n")
	if format != "" {
		out.WriteString("X-MMS-IM-Format: " + format + "\r\n")
	}
	out.WriteString("\r\n")
	result := append([]byte(out.String()), body...)
	return result, true
}

func msnp21SDGToLegacyPayload(senderEmail string, inner circleMIMEHeaders, body []byte) ([]byte, bool) {
	var out strings.Builder
	out.WriteString("MIME-Version: 1.0\r\n")
	switch strings.ToLower(inner["message-type"]) {
	case "text":
		contentType := inner["content-type"]
		if contentType == "" {
			contentType = "text/plain; charset=UTF-8"
		}
		if legacyContentType(circleMIMEHeaders{"content-type": contentType}) != "text/plain" {
			return nil, false
		}
		out.WriteString("Content-Type: " + contentType + "\r\n")
		if format := inner["x-mms-im-format"]; format != "" {
			out.WriteString("X-MMS-IM-Format: " + format + "\r\n")
		}
	case "control/typing":
		out.WriteString("Content-Type: text/x-msmsgscontrol\r\nTypingUser: " + NormalizeEmail(senderEmail) + "\r\n")
		body = []byte("\r\n")
	case "nudge":
		out.WriteString("Content-Type: text/x-msnmsgr-datacast\r\n")
		body = []byte("ID: 1\r\n")
	default:
		return nil, false
	}
	out.WriteString("\r\n")
	return append([]byte(out.String()), body...), true
}

func (s *Server) deliverLegacyMessageToMSNP21(recipientEmail, senderEmail string, payload []byte) error {
	converted, ok := legacyPayloadToMSNP21SDG(recipientEmail, senderEmail, payload)
	if !ok {
		return errors.New("unsupported legacy message type")
	}
	delivered := false
	for _, viewer := range s.hub.notificationSessions(recipientEmail) {
		if viewer.dialect < 21 {
			continue
		}
		if err := viewer.sendPayload("SDG", []string{"0"}, converted); err == nil {
			delivered = true
		}
	}
	if !delivered {
		return errors.New("MSNP21 recipient endpoint unavailable")
	}
	return nil
}

func (s *Server) sendBridgeRNG(recipient *notificationSession, c *chat, token string, sender *User) {
	rngArgs := []string{
		fmt.Sprint(c.id), s.publicServiceAddr("switchboard", s.cfg.SwitchboardAddr),
		"CKI", token, sender.Email, sender.DisplayName,
	}
	if recipient.dialect >= 13 {
		rngArgs = append(rngArgs, "U", "messenger.msn.com")
	}
	if recipient.dialect >= 14 {
		rngArgs = append(rngArgs, "1")
	}
	recipient.send("RNG", rngArgs...)
}

func (n *notificationSession) bridgeMSNP21SDG(recipient *User, inner circleMIMEHeaders, body []byte) bridgeSendStatus {
	legacyPayload, ok := msnp21SDGToLegacyPayload(n.user.Email, inner, body)
	if !ok {
		return bridgeSendUnavailable
	}
	legacySessions := make([]*notificationSession, 0)
	for _, session := range n.server.hub.notificationSessions(recipient.Email) {
		if session.dialect < 21 {
			legacySessions = append(legacySessions, session)
		}
	}
	if len(legacySessions) == 0 {
		return bridgeSendUnavailable
	}
	c := n.server.hub.findBridgeChat(n.user.Email, recipient.Email)
	if c == nil {
		c = n.server.hub.createBridgeChat()
		c.joinBridge(n.server, n.user)
	}
	if c.needsBridgeInvite(recipient.Email) {
		invited := false
		for _, session := range legacySessions {
			token, err := n.server.hub.createInvite(c, recipient.Email)
			if err != nil {
				continue
			}
			n.server.sendBridgeRNG(session, c, token, n.user)
			invited = true
		}
		if !invited {
			return bridgeSendUnavailable
		}
	}
	return c.sendOrQueueBridgeMessage(n.user.Email, recipient.Email, n.user.DisplayName, legacyPayload)
}
