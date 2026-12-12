package server

import (
	"html"
	"net/url"
	"strings"
)

func (n *notificationSession) handleServiceURL(trid string, args []string) {
	service := strings.ToUpper(strings.TrimSpace(args[0]))
	launch := ""
	siteID := "2"
	switch service {
	case "PASSWORD", "PERSON":
		launch = "/account/profile"
	case "INBOX":
		launch = "/mail/inbox"
	case "COMPOSE":
		launch = "/mail/compose"
		if len(args) > 1 && ValidEmail(args[1]) {
			launch += "?mailto=1&to=" + url.QueryEscape(args[1])
		}
	case "MESSAGE":
		launch = "/mail/message"
	case "FOLDERS":
		launch = "/mail/folders"
	case "MOBILE":
		launch = "/mobile/setup"
		siteID = "961"
	case "CHGMOB":
		launch = "/mobile/settings"
		siteID = "961"
	case "PROFILE":
		launch = "/directory/profile"
		siteID = "4263"
	case "N2PACCOUNT":
		launch = "/net2phone/account"
		siteID = "2823"
	case "N2PFUND":
		launch = "/net2phone/fund"
		siteID = "2823"
	case "CHAT":
		launch = "/chat"
		siteID = "2260"
	case "ADDRBOOK":
		launch = "/addressbook"
	case "ADVSEARCH":
		launch = "/directory/search"
	case "INTSEARCH":
		launch = "/directory/interests"
	default:
		n.send("201", trid)
		return
	}
	base := n.server.notificationHTTPBaseURL()
	n.send("URL", trid, launch, base+"/ppsecure/md5auth.srf?lc=1033", siteID)
}

func (s *Server) notificationHTTPBaseURL() string {
	if u := s.configuredMsgrConfigPublicURL(); u != nil {
		return u.Scheme + "://" + u.Host
	}
	scheme := "http"
	if s.cfg.HTTPAuthTLSCert != "" {
		scheme = "https"
	}
	return scheme + "://" + s.publicServiceAddr("httpauth", s.cfg.HTTPAuthAddr)
}

func mobileText(payload []byte) (string, bool) {
	text := string(payload)
	start := strings.Index(text, "<TEXT")
	if start < 0 {
		return "", false
	}
	contentStart := strings.Index(text[start:], ">")
	if contentStart < 0 {
		return "", false
	}
	contentStart += start + 1
	end := strings.Index(text[contentStart:], "</TEXT>")
	if end < 0 {
		return "", false
	}
	value := html.UnescapeString(text[contentStart : contentStart+end])
	if value == "" || len(value) > 1024 {
		return "", false
	}
	return value, true
}

func mobileNotificationXML(id, messageID, toEmail, fromEmail, text string) []byte {
	payload := `<NOTIFICATION id="` + xmlEscape(id) + `" siteid="111100400" siteurl="http://mobile.msn.com/"><TO name="` + xmlEscape(toEmail) + `" pid="0x00000001:0x00000002" email="` + xmlEscape(toEmail) + `"><VIA agent="mobile" /></TO><FROM pid="0x00000001:0x00000002" name="` + xmlEscape(fromEmail) + `" /><MSG pri="1" id="` + xmlEscape(messageID) + `"><ACTION url="2wayIM.asp" /><SUBSCR url="2wayIM.asp" /><CAT id="110110001" /><BODY lang="1033"><TEXT>` + xmlEscape(text) + `</TEXT></BODY></MSG></NOTIFICATION>`
	return []byte(payload)
}

func (n *notificationSession) sendMobileResult(trid, targetEmail, result string) {
	if n.dialect < 11 {
		return
	}
	payload := mobileNotificationXML(trid, result, n.user.Email, targetEmail, "")
	_ = n.sendPayload("IPG", nil, payload)
}

func (n *notificationSession) handleMobilePage(trid, targetEmail, deviceType string, payload []byte, acknowledge bool) {
	fail := func(commandError string, mobileError string) {
		if acknowledge {
			n.sendMobileResult(trid, targetEmail, mobileError)
			return
		}
		n.send(commandError, trid)
	}
	if !ValidEmail(targetEmail) {
		fail("208", "596")
		return
	}
	text, ok := mobileText(payload)
	if !ok {
		fail("240", "597")
		return
	}
	target, err := n.server.store.GetUser(targetEmail)
	if err != nil {
		fail("205", "591")
		return
	}
	allowed, err := n.server.store.AllowsContact(target.Email, n.user.Email)
	if err != nil || !allowed {
		fail("220", "413")
		return
	}
	properties, err := n.server.store.UserProperties(target.Email)
	if err != nil {
		fail("500", "580")
		return
	}
	enabled := strings.EqualFold(properties["MOB"], "Y")
	if deviceType == "2" {
		enabled = strings.EqualFold(properties["WWE"], "Y")
	}
	if !enabled {
		fail("220", "413")
		return
	}
	delivered := false
	for _, session := range n.server.hub.notificationSessions(target.Email) {
		if session.dialect < 6 {
			continue
		}
		incoming := mobileNotificationXML("0", "0", target.Email, n.user.Email, text)
		if err := session.sendPayload("IPG", nil, incoming); err == nil {
			delivered = true
		}
	}
	if !delivered {
		fail("606", "591")
		return
	}
	if acknowledge {
		n.sendMobileResult(trid, targetEmail, "1")
	}
}
