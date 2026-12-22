package server

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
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

func legacyDatacastValue(body []byte, wanted string) string {
	for _, line := range bytes.Split(body, []byte("\r\n")) {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if ok && strings.EqualFold(strings.TrimSpace(string(key)), wanted) {
			return strings.TrimSpace(string(value))
		}
	}
	return ""
}

func legacyDatacastID(body []byte) string {
	return legacyDatacastValue(body, "ID")
}

func legacyPayloadToMSNP21SDG(recipientEmail, senderEmail string, payload []byte) ([]byte, bool) {
	return legacyPayloadToMSNP21SDGTo("1:"+NormalizeEmail(recipientEmail), senderEmail, payload)
}

func legacyPayloadToMSNP21SDGTo(destination, senderEmail string, payload []byte) ([]byte, bool) {
	headers, body, ok := parseLegacyMIME(payload)
	if !ok {
		return nil, false
	}
	messageType := ""
	serviceChannel := ""
	contentType := "Text/plain; charset=UTF-8"
	format := ""
	binaryP2P := false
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
	case "text/x-mms-emoticon", "text/x-mms-animemoticon":
		messageType = "CustomEmoticon"
		contentType = legacyContentType(headers)
	case "application/x-msnmsgrp2p":
		messageType = "Data"
		serviceChannel = "PE"
		contentType = "application/x-msnmsgrp2p"
		binaryP2P = true
	case "text/x-msnmsgr-datacast":
		switch legacyDatacastID(body) {
		case "1":
			messageType = "Nudge"
			body = []byte("\r\n")
		case "2":
			data := legacyDatacastValue(body, "Data")
			if data == "" {
				return nil, false
			}
			messageType = "Wink"
			body = []byte(data)
		default:
			return nil, false
		}
	default:
		return nil, false
	}

	var out strings.Builder
	out.WriteString("Routing: 1.0\r\nTo: " + destination + "\r\nFrom: 1:" + NormalizeEmail(senderEmail) + ";epid=" + msnp21ZeroEndpoint + "\r\n")
	if serviceChannel != "" {
		out.WriteString("Service-Channel: " + serviceChannel + "\r\n")
	}
	out.WriteString("\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: " + messageType + "\r\nContent-Type: " + contentType + "\r\n")
	if binaryP2P {
		out.WriteString("Content-Transfer-Encoding: binary\r\nBridging-Offsets: 0\r\n")
	}
	out.WriteString("Content-Length: " + fmt.Sprint(len(body)) + "\r\n")
	if format != "" {
		out.WriteString("X-MMS-IM-Format: " + format + "\r\n")
	}
	out.WriteString("\r\n")
	result := append([]byte(out.String()), body...)
	return result, true
}

func parseBridgingOffsets(value string, length int) ([]int, bool) {
	if value == "" {
		if length == 0 {
			return nil, false
		}
		return []int{0}, true
	}
	parts := strings.Split(value, ",")
	offsets := make([]int, 0, len(parts))
	previous := -1
	for _, part := range parts {
		offset, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || offset < 0 || offset >= length || offset <= previous {
			return nil, false
		}
		if len(offsets) == 0 && offset != 0 {
			return nil, false
		}
		offsets = append(offsets, offset)
		previous = offset
	}
	if len(offsets) == 0 || offsets[len(offsets)-1] >= length {
		return nil, false
	}
	return offsets, true
}

func legacyP2PPayload(senderEmail, recipientEmail string, data []byte) []byte {
	var out strings.Builder
	out.WriteString("MIME-Version: 1.0\r\nContent-Type: application/x-msnmsgrp2p\r\nContent-Transfer-Encoding: binary\r\n")
	out.WriteString("P2P-Dest: " + NormalizeEmail(recipientEmail) + "\r\nP2P-Src: " + NormalizeEmail(senderEmail) + "\r\n\r\n")
	result := append([]byte(out.String()), data...)
	return result
}

func msnp21SDGToLegacyPayloads(senderEmail, recipientEmail string, inner circleMIMEHeaders, body []byte) ([][]byte, bool) {
	single := func(payload []byte) ([][]byte, bool) {
		return [][]byte{payload}, true
	}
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
	case "customemoticon":
		contentType := inner["content-type"]
		if legacyContentType(circleMIMEHeaders{"content-type": contentType}) != "text/x-mms-emoticon" && legacyContentType(circleMIMEHeaders{"content-type": contentType}) != "text/x-mms-animemoticon" {
			return nil, false
		}
		out.WriteString("Content-Type: " + contentType + "\r\n")
	case "nudge":
		out.WriteString("Content-Type: text/x-msnmsgr-datacast\r\n")
		body = []byte("ID: 1\r\n")
	case "wink":
		data := bytes.TrimSpace(body)
		if len(data) == 0 {
			return nil, false
		}
		out.WriteString("Content-Type: text/x-msnmsgr-datacast\r\n")
		body = append([]byte("ID: 2\r\nData: "), data...)
		body = append(body, []byte("\r\n")...)
	case "data":
		if legacyContentType(circleMIMEHeaders{"content-type": inner["content-type"]}) != "application/x-msnmsgrp2p" {
			return nil, false
		}
		offsets, ok := parseBridgingOffsets(inner["bridging-offsets"], len(body))
		if !ok {
			return nil, false
		}
		payloads := make([][]byte, 0, len(offsets))
		for index, start := range offsets {
			end := len(body)
			if index+1 < len(offsets) {
				end = offsets[index+1]
			}
			if end <= start {
				return nil, false
			}
			payloads = append(payloads, legacyP2PPayload(senderEmail, recipientEmail, body[start:end]))
		}
		return payloads, true
	default:
		return nil, false
	}
	out.WriteString("\r\n")
	return single(append([]byte(out.String()), body...))
}

func msnp21SignalPayload(messageType, recipientEmail, targetEndpoint, senderEmail, senderEndpoint string, payload []byte) []byte {
	to := "1:" + NormalizeEmail(recipientEmail)
	if targetEndpoint != "" {
		to += ";epid=" + targetEndpoint
	}
	if senderEndpoint == "" {
		senderEndpoint = msnp21ZeroEndpoint
	}
	var out strings.Builder
	out.WriteString("Routing: 1.0\r\nTo: " + to + "\r\nFrom: 1:" + NormalizeEmail(senderEmail) + ";epid=" + senderEndpoint + "\r\nService-Channel: PE\r\nOptions: 0\r\n")
	out.WriteString("\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: " + messageType + "\r\nContent-Length: " + fmt.Sprint(len(payload)) + "\r\n\r\n")
	return append([]byte(out.String()), payload...)
}

func (s *Server) deliverLegacyMessageToMSNP21(recipientEmail, senderEmail string, payload []byte) error {
	converted, ok := legacyPayloadToMSNP21SDG(recipientEmail, senderEmail, payload)
	if !ok {
		return errors.New("unsupported legacy message type")
	}
	delivered := false
	for _, viewer := range s.hub.notificationSessions(recipientEmail) {
		// MSNP24/25 Skype sessions use a different message envelope; routing
		// MSNP21-format frames to them produces noise the client cannot parse.
		if viewer.dialect < 21 || viewer.dialect >= 24 {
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

func (s *Server) deliverLegacyMessageToMSNP21Multiparty(groupID, recipientEmail, senderEmail string, payload []byte) error {
	state, ok := s.hub.multipartyMemberState(groupID, senderEmail)
	if !ok || state != multipartyStateAccepted {
		return errors.New("legacy sender is not a multiparty member")
	}
	converted, ok := legacyPayloadToMSNP21SDGTo(multipartyAddress(groupID), senderEmail, payload)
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
	s.hub.bindInviteRecipient(token, recipient)
	rngArgs := []string{
		c.wireID, s.publicServiceAddrWithOverride("switchboard", s.cfg.SwitchboardAddr, s.cfg.SwitchboardPublicAddr),
		"CKI", token, sender.Email, sender.DisplayName,
	}
	if recipient.dialect >= 13 {
		rngArgs = append(rngArgs, "U", "messenger.hotmail.com")
	}
	if recipient.dialect >= 14 {
		rngArgs = append(rngArgs, "1")
	}
	recipient.send("RNG", rngArgs...)
}

func (n *notificationSession) bridgeMSNP21SDG(recipient *User, inner circleMIMEHeaders, body []byte) bridgeSendStatus {
	legacySessions := make([]*notificationSession, 0)
	for _, session := range n.server.hub.notificationSessions(recipient.Email) {
		if session.dialect < 21 {
			legacySessions = append(legacySessions, session)
		}
	}
	if len(legacySessions) == 0 {
		return bridgeSendUnavailable
	}
	signalNotificationType := ""
	switch {
	case strings.EqualFold(inner["message-type"], "Signal/P2P"):
		signalNotificationType = "3"
	case strings.EqualFold(inner["message-type"], "Signal/CloseIMWindow"):
		signalNotificationType = "5"
	case strings.EqualFold(inner["message-type"], "Signal/ForceAbchSync"):
		if !strings.EqualFold(recipient.Email, n.user.Email) {
			return bridgeSendUnavailable
		}
		signalNotificationType = "6"
	case strings.EqualFold(inner["message-type"], "Signal/Turn"):
		signalNotificationType = "10"
	case strings.EqualFold(inner["message-type"], "Signal/AudioMeta"):
		signalNotificationType = "11"
	case strings.EqualFold(inner["message-type"], "Signal/AudioTunnel"):
		signalNotificationType = "12"
	}
	if signalNotificationType != "" {
		delivered := false
		for _, session := range legacySessions {
			source := n.user.Email
			if session.dialect >= 16 && n.machineGUID != "" {
				source = endpointAddress(n.user.Email, n.machineGUID)
			}
			if session.dialect >= 13 {
				if err := session.sendPayload("UBN", []string{source, signalNotificationType}, body); err == nil {
					delivered = true
				}
			}
		}
		if delivered {
			return bridgeSendAccepted
		}
		return bridgeSendUnavailable
	}
	legacyPayloads, ok := msnp21SDGToLegacyPayloads(n.user.Email, recipient.Email, inner, body)
	if !ok {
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
	result := bridgeSendUnavailable
	for _, legacyPayload := range legacyPayloads {
		status := c.sendOrQueueBridgeMessage(n.user.Email, recipient.Email, n.user.DisplayName, legacyPayload)
		if status == bridgeSendQueueFull {
			return bridgeSendQueueFull
		}
		if status == bridgeSendAccepted {
			result = bridgeSendAccepted
		}
	}
	return result
}
