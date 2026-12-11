package server

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

func (n *notificationSession) handleFQY(trid string, payload []byte) bool {
	root, err := parseXMLTree(payload)
	if err != nil || root == nil || root.name != "ml" {
		n.send("241", trid)
		return false
	}
	domains := xmlChildren(root, "d")
	if len(domains) != 1 {
		n.send("241", trid)
		return false
	}
	domainNode := domains[0]
	if len(domainNode.children) == 0 {
		n.send("240", trid)
		return false
	}
	if len(domainNode.children) != 1 || domainNode.children[0].name != "c" {
		n.send("241", trid)
		return false
	}
	domain := domainNode.attrs["n"]
	username := domainNode.children[0].attrs["n"]
	email := NormalizeEmail(username + "@" + domain)
	if !ValidEmail(email) {
		n.send("241", trid)
		return false
	}
	if _, err := n.server.store.GetUser(email); err != nil {
		n.send("208", trid)
		return true
	}
	response := `<ml><d n="` + xmlEscape(domain) + `"><c n="` + xmlEscape(username) + `" t="1" /></d></ml>`
	n.sendPayload("FQY", []string{trid}, []byte(response))
	return true
}

func (n *notificationSession) handleUUM(trid, recipientEmail, networkIDValue, notificationType string, payload []byte) bool {
	networkID, err := strconv.Atoi(networkIDValue)
	if err != nil {
		return false
	}
	typeNumber, err := strconv.Atoi(strings.TrimSpace(notificationType))
	if err != nil || typeNumber < 1 || typeNumber > 4 {
		return false
	}
	switch networkID {
	case 1:
		if n.dialect < 18 {
			return false
		}
		if typeNumber != 1 || strings.EqualFold(NormalizeEmail(recipientEmail), n.user.Email) {
			n.send("217", trid)
			return true
		}
		recipient, err := n.server.store.GetUser(recipientEmail)
		_, recipientVisible := n.server.hub.presence(recipientEmail)
		if err != nil || recipientVisible {
			n.send("217", trid)
			return true
		}
		allowed, err := n.server.store.AllowsContact(recipient.Email, n.user.Email)
		if err != nil || !allowed {
			n.send("217", trid)
			return true
		}
		headers, body, ok := splitMIMEHeaders(payload)
		if !ok || !validOfflineMessageType(headers) {
			n.send("217", trid)
			return true
		}
		originIP := ""
		if remote := n.conn.conn.RemoteAddr(); remote != nil {
			originIP, _, _ = net.SplitHostPort(remote.String())
		}
		message, err := n.server.store.SaveOfflineMessage(n.user.Email, n.user.DisplayName, recipient.Email, string(body), randomUUID(), originIP)
		if err != nil {
			if errors.Is(err, ErrOfflineMailboxFull) {
				n.send("217", trid)
			} else {
				n.send("500", trid)
			}
			return true
		}
		n.sendOIMSentNotification(message)
		return true
	case 2, 4, 8, 9, 16, 32:
		n.send("217", trid)
		return true
	default:
		return false
	}
}
