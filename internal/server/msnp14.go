package server

import (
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

func (n *notificationSession) handleUUM(trid, networkIDValue, notificationType string) bool {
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
		if n.dialect >= 18 {
			n.send("217", trid)
			return true
		}
		return false
	case 2, 4, 8, 9, 16, 32:
		n.send("217", trid)
		return true
	default:
		return false
	}
}
