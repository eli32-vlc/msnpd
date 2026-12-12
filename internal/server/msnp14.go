package server

import (
	"errors"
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
	if len(domains) == 0 {
		n.send("240", trid)
		return false
	}
	type queryContact struct {
		username string
		email    string
	}
	type queryDomain struct {
		name     string
		contacts []queryContact
	}
	queries := make([]queryDomain, 0, len(domains))
	for _, domainNode := range domains {
		domain := domainNode.attrs["n"]
		contacts := xmlChildren(domainNode, "c")
		if domain == "" || len(contacts) == 0 {
			n.send("241", trid)
			return false
		}
		query := queryDomain{name: domain}
		for _, contactNode := range contacts {
			username := contactNode.attrs["n"]
			email := NormalizeEmail(username + "@" + domain)
			if username == "" || !ValidEmail(email) {
				n.send("241", trid)
				return false
			}
			query.contacts = append(query.contacts, queryContact{username: username, email: email})
		}
		queries = append(queries, query)
	}
	for _, query := range queries {
		for _, contact := range query.contacts {
			if _, err := n.server.store.GetUser(contact.email); err != nil {
				n.send("208", trid)
				return true
			}
		}
	}
	var response strings.Builder
	response.WriteString(`<ml>`)
	for _, query := range queries {
		response.WriteString(`<d n="` + xmlEscape(query.name) + `">`)
		for _, contact := range query.contacts {
			response.WriteString(`<c n="` + xmlEscape(contact.username) + `" t="1" />`)
		}
		response.WriteString(`</d>`)
	}
	response.WriteString(`</ml>`)
	n.sendPayload("FQY", []string{trid}, []byte(response.String()))
	return true
}

func (n *notificationSession) handleUUM(trid, recipientEmail, networkIDValue, notificationType string, payload []byte) bool {
	networkID, err := strconv.Atoi(networkIDValue)
	if err != nil {
		return false
	}
	typeNumber, err := strconv.Atoi(strings.TrimSpace(notificationType))
	if err != nil || typeNumber < 1 || typeNumber > 3 {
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
		sender, senderErr := n.server.store.GetUser(n.user.Email)
		if senderErr != nil {
			n.send("500", trid)
			return true
		}
		message, err := n.server.store.SaveOfflineMessage(n.user.Email, sender.DisplayName, recipient.Email, string(body), randomUUID(), 1)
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
