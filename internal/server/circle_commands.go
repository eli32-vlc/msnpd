package server

import (
	"bytes"
	"encoding/xml"
	"strconv"
	"strings"
)

type circleMIMEHeaders map[string]string

func parseCircleMIMEHeaders(data []byte) circleMIMEHeaders {
	headers := make(circleMIMEHeaders)
	for _, line := range bytes.Split(data, []byte("\r\n")) {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		headers[strings.ToLower(strings.TrimSpace(string(key)))] = strings.TrimSpace(string(value))
	}
	return headers
}

func splitCircleMIME(data []byte) (routing, reliability, inner circleMIMEHeaders, body []byte, ok bool) {
	parts := bytes.SplitN(data, []byte("\r\n\r\n"), 4)
	if len(parts) != 4 {
		return nil, nil, nil, nil, false
	}
	return parseCircleMIMEHeaders(parts[0]), parseCircleMIMEHeaders(parts[1]), parseCircleMIMEHeaders(parts[2]), parts[3], true
}

func circleContentLength(headers circleMIMEHeaders, body []byte) bool {
	value := headers["content-length"]
	if value == "" {
		return false
	}
	length, err := strconv.Atoi(value)
	return err == nil && length >= 0 && len(body) == length
}

func parseCircleRouteAddress(value string) (circleID, path string, ok bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "9:") {
		return "", "", false
	}
	address := strings.TrimPrefix(value, "9:")
	path = ""
	if before, after, found := strings.Cut(address, ";"); found {
		address = before
		if !strings.HasPrefix(after, "path=") {
			return "", "", false
		}
		path = strings.TrimPrefix(after, "path=")
	}
	if !strings.HasSuffix(strings.ToLower(address), "@live.com") {
		return "", "", false
	}
	guid := strings.TrimSuffix(strings.ToLower(address), "@live.com")
	circleID, ok = circleIDFromGUID(guid)
	return circleID, path, ok
}

func parseCircleSenderAddress(value string) (email string, ok bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "1:") {
		return "", false
	}
	address := strings.TrimPrefix(value, "1:")
	if before, _, found := strings.Cut(address, ";"); found {
		address = before
	}
	email = NormalizeEmail(address)
	return email, ValidEmail(email)
}

func parseCircleSDGSender(value string) (email, machineGUID string, ok bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "1:") {
		return "", "", false
	}
	address := strings.TrimPrefix(value, "1:")
	endpoint := ""
	if before, after, found := strings.Cut(address, ";"); found {
		address = before
		if !strings.HasPrefix(after, "epid=") {
			return "", "", false
		}
		endpoint = strings.TrimPrefix(after, "epid=")
	}
	email = NormalizeEmail(address)
	if !ValidEmail(email) {
		return "", "", false
	}
	if endpoint != "" {
		machineGUID, ok = normalizeMachineGUID(endpoint)
		if !ok {
			return "", "", false
		}
	}
	return email, machineGUID, true
}

func (h *hub) circleSessionJoined(circleID string, ns *notificationSession) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.circleSessions[normalizeCircleID(circleID)][ns]
	return ok
}

func (n *notificationSession) circleCommandCircle(trid string, routing circleMIMEHeaders, requireIMPath bool) (string, bool) {
	circleID, path, ok := parseCircleRouteAddress(routing["to"])
	if !ok || (requireIMPath && path != "IM") {
		n.send("201", trid)
		return "", false
	}
	membership, err := n.server.store.CircleMembership(circleID, n.user.Email)
	if err != nil || membership.State != circleStateAccepted || !n.circleAuthenticated || !n.server.hub.circleSessionJoined(circleID, n) {
		n.send("201", trid)
		return "", false
	}
	return circleID, true
}

type circlePutDocument struct {
	Roster struct {
		Users []struct {
			ID string `xml:"id"`
		} `xml:"user"`
	} `xml:"roster"`
	Props struct {
		Presence struct {
			Data struct {
				PSM          *string `xml:"PSM"`
				CurrentMedia *string `xml:"CurrentMedia"`
			} `xml:"Data"`
		} `xml:"presence"`
	} `xml:"props"`
}

func (n *notificationSession) handleCirclePUT(trid string, payload []byte) {
	if n.user == nil || n.dialect < 18 || len(payload) == 0 {
		n.send("201", trid)
		return
	}
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["content-type"] != "application/circles+xml" || !circleContentLength(inner, body) {
		n.send("201", trid)
		return
	}
	circleID, ok := n.circleCommandCircle(trid, routing, false)
	if !ok {
		return
	}
	var document circlePutDocument
	if err := xml.Unmarshal(body, &document); err != nil {
		n.send("201", trid)
		return
	}
	for _, userNode := range document.Roster.Users {
		email, valid := parseCircleSenderAddress(userNode.ID)
		if !valid || email != NormalizeEmail(n.user.Email) {
			n.send("201", trid)
			return
		}
	}
	psmNode := document.Props.Presence.Data.PSM
	mediaNode := document.Props.Presence.Data.CurrentMedia
	if psmNode != nil || mediaNode != nil {
		psm, media := "", ""
		if psmNode != nil {
			psm = *psmNode
		}
		if mediaNode != nil {
			media = *mediaNode
		}
		if len(psm) > 512 || len(media) > 1024 || n.server.store.UpdateCirclePresence(circleID, n.user.Email, psm, media, psmNode != nil, mediaNode != nil) != nil {
			n.send("201", trid)
			return
		}
		n.server.hub.broadcastCircleProps(circleID)
	}
	if len(document.Roster.Users) > 0 {
		n.server.hub.broadcastCirclePresence(circleID, n.user.Email)
	}
	n.sendPayload("PUT", []string{trid, "OK"}, []byte{})
}

func (n *notificationSession) handleCircleSDG(trid string, payload []byte) {
	if n.user == nil || n.dialect < 18 || len(payload) == 0 {
		n.send("201", trid)
		return
	}
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["messaging"] == "" || !circleContentLength(inner, body) {
		n.send("201", trid)
		return
	}
	circleID, ok := n.circleCommandCircle(trid, routing, true)
	if !ok {
		return
	}
	sender, senderEndpoint, ok := parseCircleSDGSender(routing["from"])
	if !ok || sender != NormalizeEmail(n.user.Email) || senderEndpoint != n.machineGUID {
		n.send("201", trid)
		return
	}
	n.server.hub.broadcastCircleSDG(circleID, n, payload)
}

func (h *hub) broadcastCircleSDG(circleID string, sender *notificationSession, payload []byte) {
	for _, viewer := range h.circleSessionsCopy(circleID) {
		if viewer == sender || viewer.user == nil {
			continue
		}
		membership, err := h.store.CircleMembership(circleID, viewer.user.Email)
		if err != nil || membership.State != circleStateAccepted || membership.Blocking {
			continue
		}
		viewer.sendPayload("SDG", []string{"0"}, payload)
	}
}

func (h *hub) broadcastCircleProps(circleID string) {
	for _, viewer := range h.circleSessionsCopy(circleID) {
		h.sendCircleProps(circleID, viewer)
	}
}
