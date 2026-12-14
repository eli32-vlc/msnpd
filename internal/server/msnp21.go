package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/eli32-vlc/msnpd/internal/msnp"
)

const msnp21ZeroEndpoint = "{00000000-0000-0000-0000-000000000000}"

func xfrCountCookie(count int) string {
	if count < 1 {
		count = 1
	}
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("Version: 1\r\nXfrCount: %d", count)))
}

func xfrCountFromCookie(value string) (int, bool) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(decoded), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "XfrCount") {
			continue
		}
		count, err := strconv.Atoi(strings.TrimSpace(val))
		if err == nil && count > 0 {
			return count, true
		}
	}
	return 0, false
}

func xfrCountFromCVRArgs(args []string) int {
	if len(args) == 0 {
		return 1
	}
	if count, ok := xfrCountFromCookie(args[len(args)-1]); ok {
		return count
	}
	return 1
}

func msnp21NFYPayload(to, from, notifType, contentType, body string) []byte {
	return []byte("Routing: 1.0\r\nTo: " + to + "\r\nFrom: " + from + "\r\n\r\nReliability: 1.0\r\n\r\nNotification: 1.0\r\nNotifNum: 0\r\nUri: /user\r\nNotifType: " + notifType + "\r\nContent-Type: " + contentType + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
}

func (n *notificationSession) sendMSNP21ProfileNotification() {
	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	body := `<user><s n="PF" ts="` + timestamp + `"></s></user>`
	n.sendPayload("NFY", []string{"PUT"}, msnp21NFYPayload("1:"+NormalizeEmail(n.user.Email)+";epid="+msnp21ZeroEndpoint, "1:"+NormalizeEmail(n.user.Email), "Partial", "application/user+xml", body))
}

var userDataPayloadFieldOrder = []string{"PSM", "CurrentMedia", "MachineGuid", "LOC", "SignatureSound", "RUM", "DDP", "ColorScheme", "Scene"}

func userDataPayloadFields(payload []byte) map[string]string {
	fields := make(map[string]string)
	if len(payload) == 0 {
		return fields
	}
	root, err := parseXMLTree(payload)
	if err != nil {
		return fields
	}
	for _, child := range root.children {
		fields[child.name] = xmlRawText(child)
	}
	return fields
}

func renderUserDataPayload(fields map[string]string) []byte {
	if len(fields) == 0 {
		return nil
	}
	var out strings.Builder
	out.WriteString(`<Data>`)
	written := make(map[string]bool, len(fields))
	for _, name := range userDataPayloadFieldOrder {
		value, ok := fields[name]
		if !ok {
			continue
		}
		written[name] = true
		out.WriteString(`<` + name + `>` + xmlEscape(value) + `</` + name + `>`)
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		if !written[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		out.WriteString(`<` + name + `>` + xmlEscape(fields[name]) + `</` + name + `>`)
	}
	out.WriteString(`</Data>`)
	return []byte(out.String())
}

func userDataPayloadField(payload []byte, name string) string {
	return userDataPayloadFields(payload)[name]
}

func mergeUserDataPayloadFields(existing []byte, updates map[string]string) ([]byte, bool) {
	fields := userDataPayloadFields(existing)
	for field, value := range updates {
		fields[field] = value
	}
	merged := renderUserDataPayload(fields)
	if len(merged) > maxUUXPayloadBytes {
		return nil, false
	}
	return merged, true
}

func msnp21Capabilities(value string) string {
	if value == "" {
		return "0:0"
	}
	return capabilitiesForDialect(value, 21)
}

func (h *hub) msnp21EndpointXML(email string, includePrivate bool) string {
	sessions := h.notificationSessions(email)
	type endpoint struct {
		guid         string
		capabilities string
		snapshot     endpointDataSnapshot
	}
	endpoints := make([]endpoint, 0, len(sessions))
	for _, session := range sessions {
		snapshot := session.endpointSnapshot()
		guid := snapshot.machineGUID
		if guid == "" {
			guid = msnp21ZeroEndpoint
		}
		endpoints = append(endpoints, endpoint{guid: guid, capabilities: msnp21Capabilities(snapshot.capabilities), snapshot: snapshot})
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].guid < endpoints[j].guid })
	var out strings.Builder
	for _, endpoint := range endpoints {
		out.WriteString(`<sep n="IM" epid="` + msnp21ZeroEndpoint + `"><Capabilities>` + xmlEscape(endpoint.capabilities) + `</Capabilities></sep>`)
		if endpoint.snapshot.peCapabilities != "" || endpoint.snapshot.peVersionSet || endpoint.snapshot.peTypeSet {
			peData := ""
			if endpoint.snapshot.peVersionSet {
				peData += `<VER>` + xmlEscape(endpoint.snapshot.peVersion) + `</VER>`
			}
			if endpoint.snapshot.peTypeSet {
				peData += `<TYP>` + xmlEscape(endpoint.snapshot.peType) + `</TYP>`
			}
			if endpoint.snapshot.peCapabilities != "" {
				peData += `<Capabilities>` + xmlEscape(msnp21Capabilities(endpoint.snapshot.peCapabilities)) + `</Capabilities>`
			}
			out.WriteString(`<sep n="PE" epid="` + xmlEscape(endpoint.guid) + `">` + peData + `</sep>`)
		}
		if includePrivate {
			privateData := ""
			if endpoint.snapshot.nameSet {
				privateData += `<EpName>` + xmlEscape(endpoint.snapshot.name) + `</EpName>`
			}
			if endpoint.snapshot.idleSet {
				idle := "false"
				if endpoint.snapshot.idle {
					idle = "true"
				}
				privateData += `<Idle>` + idle + `</Idle>`
			}
			if endpoint.snapshot.clientTypeSet {
				privateData += `<ClientType>` + xmlEscape(endpoint.snapshot.clientType) + `</ClientType>`
			}
			if endpoint.snapshot.stateSet {
				privateData += `<State>` + xmlEscape(endpoint.snapshot.state) + `</State>`
			}
			if privateData != "" {
				out.WriteString(`<sep n="PD" epid="` + xmlEscape(endpoint.guid) + `">` + privateData + `</sep>`)
			}
		}
	}
	return out.String()
}

func (h *hub) msnp21UserPresenceBody(changedUser *User, status string, online bool, viewer *notificationSession) string {
	selfViewer := viewer != nil && viewer.user != nil && NormalizeEmail(viewer.user.Email) == NormalizeEmail(changedUser.Email)
	if !online || (!visibleStatus(status) && !selfViewer) {
		if viewer != nil && viewer.dialect == 24 {
			return `<user><s n="IM"><Status></Status></s></user>`
		}
		return `<user><s n="IM"><Status>FLN</Status></s></user>`
	}
	uux := h.userUUXPayload(changedUser.Email)
	currentMedia := userDataPayloadField(uux, "CurrentMedia")
	imService := `<s n="IM"><Status>` + xmlEscape(status) + `</Status>`
	if currentMedia != "" {
		imService += `<CurrentMedia>` + xmlEscape(currentMedia) + `</CurrentMedia>`
	}
	imService += `</s>`
	userTile := ""
	_, observed, _ := h.presenceSession(changedUser.Email)
	if observed != nil {
		if msnobj := h.presenceObjectReference(observed); msnobj != "" {
			userTile = `<UserTileLocation>` + xmlEscape(msnp.EncodeMSNObject(msnobj)) + `</UserTileLocation>`
		}
	}
	peService := `<s n="PE">` + userTile + `<FriendlyName>` + xmlEscape(changedUser.DisplayName) + `</FriendlyName><RUM>` + xmlEscape(userDataPayloadField(uux, "RUM")) + `</RUM><PSM>` + xmlEscape(userDataPayloadField(uux, "PSM")) + `</PSM><DDP>` + xmlEscape(userDataPayloadField(uux, "DDP")) + `</DDP><ColorScheme>` + xmlEscape(userDataPayloadField(uux, "ColorScheme")) + `</ColorScheme><Scene>` + xmlEscape(userDataPayloadField(uux, "Scene")) + `</Scene><SignatureSound>` + xmlEscape(userDataPayloadField(uux, "SignatureSound")) + `</SignatureSound></s>`
	return `<user>` + imService + peService + h.msnp21EndpointXML(changedUser.Email, selfViewer) + `</user>`
}

func (h *hub) sendMSNP21UserPresence(viewer *notificationSession, changedUser *User, status string, online bool, notifType string) {
	if viewer == nil || viewer.user == nil || changedUser == nil {
		return
	}
	body := h.msnp21UserPresenceBody(changedUser, status, online, viewer)
	payload := msnp21NFYPayload("1:"+NormalizeEmail(viewer.user.Email), "1:"+NormalizeEmail(changedUser.Email), notifType, "application/user+xml", body)
	if viewer.dialect == 24 {
		wrapped, ok := msnp24WrappedMSNP21Payload(payload, viewer.msnp24Context)
		if ok {
			viewer.sendPayload("NFY", []string{"0", `MSGR\PUT`}, wrapped)
		}
		return
	}
	viewer.sendPayload("NFY", []string{"PUT"}, payload)
}

func parseMSNP21UserEndpointAddress(value string) (email, endpoint string, ok bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(strings.ToLower(value), "1:") {
		return "", "", false
	}
	address := value[2:]
	emailPart, parameters, _ := strings.Cut(address, ";")
	email = NormalizeEmail(emailPart)
	if !ValidEmail(email) {
		return "", "", false
	}
	if parameters != "" {
		for _, parameter := range strings.Split(parameters, ";") {
			key, val, found := strings.Cut(parameter, "=")
			key = strings.TrimSpace(key)
			if strings.EqualFold(key, "via") {
				return "", "", false
			}
			if strings.EqualFold(key, "epid") {
				normalized, valid := normalizeMachineGUID(val)
				if !found || !valid || endpoint != "" {
					return "", "", false
				}
				endpoint = normalized
			}
		}
	}
	return email, endpoint, true
}

func parseMSNP21UserAddress(value string) (string, bool) {
	email, _, ok := parseMSNP21UserEndpointAddress(value)
	return email, ok
}

func (n *notificationSession) handleUserSDG(trid string, payload []byte) {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["messaging"] == "" || inner["message-type"] == "" || !circleContentLength(inner, body) {
		n.send("201", trid)
		return
	}
	recipientEmail, targetEndpoint, ok := parseMSNP21UserEndpointAddress(routing["to"])
	if !ok {
		n.send("201", trid)
		return
	}
	sender, senderEndpoint, ok := parseCircleSDGSender(routing["from"])
	if !ok || sender != NormalizeEmail(n.user.Email) || senderEndpoint != n.machineGUID {
		n.send("201", trid)
		return
	}
	recipient, err := n.server.store.GetUser(recipientEmail)
	if err != nil {
		n.send("201", trid)
		return
	}
	selfMessage := NormalizeEmail(recipient.Email) == NormalizeEmail(n.user.Email)
	var cloudMessage *CloudMessage
	if strings.EqualFold(inner["message-type"], "Signal/ForceAbchSync") && !selfMessage {
		n.send("201", trid)
		return
	}
	if !selfMessage {
		allowed, err := n.server.store.AllowsContact(recipient.Email, n.user.Email)
		if err != nil || !allowed {
			n.send("201", trid)
			return
		}
		messageType := inner["message-type"]
		if validCloudMessageType(messageType) && !strings.HasPrefix(messageType, "ThreadActivity/") {
			var err error
			cloudMessage, err = n.server.store.SaveCloudMessage(n.user.Email, recipient.Email, messageType, string(body), inner["client-message-id"], n.machineGUID)
			if err != nil {
				n.send("500", trid)
				return
			}
		}
	}
	delivered := false
	recipientSessions := n.server.hub.notificationSessions(recipient.Email)
	for _, viewer := range recipientSessions {
		if viewer.dialect < 21 || (selfMessage && viewer == n) || (targetEndpoint != "" && viewer.machineGUID != targetEndpoint) {
			continue
		}
		if viewer.dialect == 24 {
			wrapped, ok := msnp24WrappedMSNP21Payload(msnp24AugmentMSNP21Payload(payload, cloudMessage, n.user.DisplayName), viewer.msnp24Context)
			if ok && viewer.sendPayload("SDG", []string{"0", "MSGR"}, wrapped) == nil {
				delivered = true
			}
			continue
		}
		if err := viewer.sendPayload("SDG", []string{"0"}, payload); err == nil {
			delivered = true
		}
	}
	bridgeStatus := bridgeSendUnavailable
	if (!selfMessage || strings.EqualFold(inner["message-type"], "Signal/ForceAbchSync")) && (targetEndpoint == "" || targetEndpoint == msnp21ZeroEndpoint) {
		bridgeStatus = n.bridgeMSNP21SDG(recipient, inner, body)
	}
	if !delivered && bridgeStatus == bridgeSendQueueFull {
		n.send("801", trid)
		return
	}
	bridged := bridgeStatus == bridgeSendAccepted
	if !delivered && !bridged && targetEndpoint != "" {
		n.send("217", trid)
		return
	}
	if !delivered && !bridged && !selfMessage && targetEndpoint == "" && len(recipientSessions) == 0 && strings.EqualFold(inner["message-type"], "Text") {
		sender, senderErr := n.server.store.GetUser(n.user.Email)
		if senderErr != nil {
			n.send("500", trid)
			return
		}
		message, err := n.server.store.SaveOfflineMessage(n.user.Email, sender.DisplayName, recipient.Email, string(body), randomUUID(), 1)
		if err == nil {
			n.sendOIMSentNotification(message)
		} else if errors.Is(err, ErrOfflineMailboxFull) {
			n.send("217", trid)
		} else {
			n.send("500", trid)
		}
	}
}

func (n *notificationSession) handleSDG(trid string, payload []byte) {
	n.server.statsMessagesReceived.Add(1)
	routing, _, _, _, ok := splitCircleMIME(payload)
	if ok && strings.HasPrefix(strings.ToLower(routing["to"]), "9:") {
		n.handleCircleSDG(trid, payload)
		return
	}
	if ok && strings.HasPrefix(strings.ToLower(routing["to"]), "10:") {
		if n.dialect < 21 {
			n.send("201", trid)
			return
		}
		n.handleMultipartySDG(trid, payload)
		return
	}
	if n.dialect < 21 {
		n.send("201", trid)
		return
	}
	n.handleUserSDG(trid, payload)
}

func xmlRawText(node *xmlNode) string {
	if node == nil {
		return ""
	}
	return node.text.String()
}

func xmlChildrenNamed(node *xmlNode, name string) []*xmlNode {
	if node == nil {
		return nil
	}
	var out []*xmlNode
	for _, child := range node.children {
		if child.name == name {
			out = append(out, child)
		}
	}
	return out
}

func (n *notificationSession) handleUserPUT(trid string, payload []byte) {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["publication"] == "" || inner["uri"] != "/user" || !strings.EqualFold(inner["content-type"], "application/user+xml") || !circleContentLength(inner, body) {
		n.send("201", trid)
		return
	}
	recipientEmail, ok := parseMSNP21UserAddress(routing["to"])
	if !ok || recipientEmail != NormalizeEmail(n.user.Email) {
		n.send("201", trid)
		return
	}
	sender, senderEndpoint, ok := parseCircleSDGSender(routing["from"])
	if !ok || sender != NormalizeEmail(n.user.Email) || senderEndpoint != n.machineGUID {
		n.send("201", trid)
		return
	}
	document, err := parseXMLTree(body)
	if err != nil || document.name != "user" {
		n.send("201", trid)
		return
	}
	first := n.currentStatus() == ""

	status, _, msnobj := n.presenceDetails()
	capabilities := n.endpointSnapshot().capabilities
	newStatus := ""
	msnobjSet := false
	currentMediaSet := false
	currentMedia := ""
	psmSet := false
	psm := ""
	friendlyNameSet := false
	friendlyName := ""
	personalFields := make(map[string]string)
	for _, service := range xmlChildrenNamed(document, "s") {
		switch service.attrs["n"] {
		case "IM":
			if node := xmlChild(service, "Status"); node != nil {
				newStatus = xmlText(node)
				if !validStatuses[newStatus] || newStatus == "FLN" {
					n.send("201", trid)
					return
				}
			}
			if node := xmlChild(service, "CurrentMedia"); node != nil {
				currentMediaSet = true
				currentMedia = xmlRawText(node)
			}
		case "PE":
			if node := xmlChild(service, "UserTileLocation"); node != nil {
				msnobjSet = true
				msnobj = msnp.DecodeMSNObject(xmlRawText(node))
			}
			if node := xmlChild(service, "FriendlyName"); node != nil {
				friendlyNameSet = true
				friendlyName = xmlRawText(node)
			}
			if node := xmlChild(service, "PSM"); node != nil {
				psmSet = true
				psm = xmlRawText(node)
			}
			for _, field := range []string{"RUM", "DDP", "Scene", "ColorScheme", "SignatureSound"} {
				if node := xmlChild(service, field); node != nil {
					personalFields[field] = xmlRawText(node)
				}
			}
		}
	}

	imCapabilities := ""
	peCapabilities := ""
	peCapabilitiesSet := false
	peVersion := ""
	peVersionSet := false
	peType := ""
	peTypeSet := false
	var privateNodes []*xmlNode
	for _, endpoint := range xmlChildrenNamed(document, "sep") {
		switch endpoint.attrs["n"] {
		case "IM":
			if node := xmlChild(endpoint, "Capabilities"); node != nil {
				imCapabilities = normalizeCapabilities(xmlText(node))
				if !validCapabilities(xmlText(node)) {
					n.send("201", trid)
					return
				}
			}
		case "PE":
			if node := xmlChild(endpoint, "Capabilities"); node != nil {
				peCapabilities = normalizeCapabilities(xmlText(node))
				peCapabilitiesSet = true
				if !validCapabilities(xmlText(node)) {
					n.send("201", trid)
					return
				}
			}
			if node := xmlChild(endpoint, "VER"); node != nil {
				peVersion = xmlRawText(node)
				peVersionSet = true
				if len(peVersion) > 128 {
					n.send("201", trid)
					return
				}
			}
			if node := xmlChild(endpoint, "TYP"); node != nil {
				peType = xmlText(node)
				peTypeSet = true
				if len(peType) == 0 || len(peType) > 10 {
					n.send("201", trid)
					return
				}
				if _, err := strconv.ParseUint(peType, 10, 32); err != nil {
					n.send("201", trid)
					return
				}
			}
		case "PD":
			privateNodes = append(privateNodes, endpoint)
		}
	}
	if imCapabilities != "" {
		capabilities = imCapabilities
	}
	if capabilities == "" {
		capabilities = "0:0"
	}

	type privateEndpointUpdate struct {
		name          string
		nameSet       bool
		idle          bool
		idleSet       bool
		clientType    string
		clientTypeSet bool
		state         string
		stateSet      bool
	}
	updates := make([]privateEndpointUpdate, 0, len(privateNodes))
	for _, endpoint := range privateNodes {
		snapshot := n.endpointSnapshot()
		update := privateEndpointUpdate{
			name:          snapshot.name,
			nameSet:       snapshot.nameSet,
			idle:          snapshot.idle,
			idleSet:       snapshot.idleSet,
			clientType:    snapshot.clientType,
			clientTypeSet: snapshot.clientTypeSet,
			state:         snapshot.state,
			stateSet:      snapshot.stateSet,
		}
		if node := xmlChild(endpoint, "EpName"); node != nil {
			update.name, update.nameSet = xmlRawText(node), true
		}
		if node := xmlChild(endpoint, "Idle"); node != nil {
			switch xmlText(node) {
			case "true":
				update.idle, update.idleSet = true, true
			case "false":
				update.idle, update.idleSet = false, true
			default:
				n.send("201", trid)
				return
			}
		}
		if node := xmlChild(endpoint, "ClientType"); node != nil {
			update.clientType, update.clientTypeSet = xmlText(node), true
		}
		if node := xmlChild(endpoint, "State"); node != nil {
			update.state = xmlText(node)
			if !validStatuses[update.state] || update.state == "FLN" {
				n.send("201", trid)
				return
			}
			update.stateSet = true
		}
		updates = append(updates, update)
	}

	if first && psmSet && psm == "" {
		psmSet = false
	}
	userDataUpdated := psmSet || currentMediaSet || len(personalFields) != 0
	var mergedUserData []byte
	if userDataUpdated {
		metadataUpdates := make(map[string]string, len(personalFields)+2)
		if psmSet {
			metadataUpdates["PSM"] = psm
		}
		if currentMediaSet {
			metadataUpdates["CurrentMedia"] = currentMedia
		}
		for field, value := range personalFields {
			metadataUpdates[field] = value
		}
		var ok bool
		mergedUserData, ok = mergeUserDataPayloadFields(n.server.hub.userUUXPayload(n.user.Email), metadataUpdates)
		if !ok {
			n.send("201", trid)
			return
		}
	}

	if friendlyNameSet && friendlyName != "" {
		currentUser, err := n.server.store.GetUser(n.user.Email)
		if err != nil {
			n.send("500", trid)
			return
		}
		n.user.Revision = currentUser.Revision
		if friendlyName != currentUser.DisplayName {
			revision, err := n.server.store.RenameUser(n.user.Email, friendlyName)
			if err != nil {
				n.send("500", trid)
				return
			}
			n.user.Revision = revision
		}
		n.user.DisplayName = friendlyName
	}
	if imCapabilities != "" {
		n.setEndpointCapabilities(imCapabilities)
	}
	if peCapabilitiesSet || peVersionSet || peTypeSet {
		n.setEndpointPEProperties(peCapabilities, peCapabilitiesSet, peVersion, peVersionSet, peType, peTypeSet)
	}
	for _, update := range updates {
		n.setPrivateEndpointData(update.name, update.nameSet, update.idle, update.idleSet, update.clientType, update.clientTypeSet, update.state, update.stateSet)
	}

	if newStatus != "" {
		if msnobjSet {
			n.setPresence(newStatus, capabilities, msnobj, true)
		} else {
			n.setPresence(newStatus, capabilities, msnobj)
		}
	} else if msnobjSet {
		n.setPresence(status, capabilities, msnobj, true)
	}
	if userDataUpdated {
		if psmSet {
			if err := n.server.store.UpdateStorageProfile(n.user.Email, nil, &psm); err != nil {
				n.send("500", trid)
				return
			}
		}
		n.server.hub.setUserUUX(n.user.Email, mergedUserData)
	}

	if n.dialect == 24 {
		n.sendPayload("PUT", []string{trid, `MSGR\PRESENCE`}, msnp24Payload(nil, ""))
	} else {
		n.sendPayload("PUT", []string{trid, "OK"}, []byte{})
	}
	if first {
		n.sendMultipartyBootstrap()
		n.sendInitialOIMMetadata()
	}
	n.server.hub.broadcastPresence(n.user.Email)
}

func (n *notificationSession) handlePUT(trid string, payload []byte) {
	routing, _, _, _, ok := splitCircleMIME(payload)
	if ok && strings.HasPrefix(strings.ToLower(routing["to"]), "9:") {
		n.handleCirclePUT(trid, payload)
		return
	}
	if ok && strings.HasPrefix(strings.ToLower(routing["to"]), "10:") {
		if n.dialect < 21 {
			n.send("201", trid)
			return
		}
		n.handleMultipartyPUT(trid, payload)
		return
	}
	if n.dialect < 21 {
		n.send("201", trid)
		return
	}
	n.handleUserPUT(trid, payload)
}

func (n *notificationSession) handleUserDEL(trid string, payload []byte) {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["publication"] == "" || inner["uri"] != "/user" || !strings.EqualFold(inner["content-type"], "application/user+xml") || !circleContentLength(inner, body) {
		n.send("201", trid)
		return
	}
	recipientEmail, ok := parseMSNP21UserAddress(routing["to"])
	if !ok || recipientEmail != NormalizeEmail(n.user.Email) {
		n.send("201", trid)
		return
	}
	sender, senderEndpoint, ok := parseCircleSDGSender(routing["from"])
	if !ok || sender != NormalizeEmail(n.user.Email) || senderEndpoint != n.machineGUID {
		n.send("201", trid)
		return
	}
	document, err := parseXMLTree(body)
	if err != nil || document.name != "user" {
		n.send("201", trid)
		return
	}
	targets := make(map[string]bool)
	for _, endpoint := range xmlChildrenNamed(document, "sep") {
		if endpoint.attrs["n"] != "IM" {
			continue
		}
		guid, ok := normalizeMachineGUID(endpoint.attrs["epid"])
		if !ok || guid == "" {
			n.send("201", trid)
			return
		}
		targets[guid] = true
	}
	if len(targets) == 0 {
		n.send("201", trid)
		return
	}
	var sessions []*notificationSession
	for _, session := range n.server.hub.notificationSessions(n.user.Email) {
		if targets[session.machineGUID] {
			sessions = append(sessions, session)
		}
	}
	if len(sessions) == 0 {
		n.send("201", trid)
		return
	}
	n.sendPayload("DEL", []string{trid, "OK"}, []byte{})
	notification := msnp21NFYPayload("1:"+NormalizeEmail(n.user.Email), "1:"+NormalizeEmail(n.user.Email), "Partial", "application/user+xml", string(body))
	for _, session := range n.server.hub.notificationSessions(n.user.Email) {
		session.sendPayload("NFY", []string{"DEL"}, notification)
	}
	for _, session := range sessions {
		session.conn.close()
	}
}

func (n *notificationSession) handleDEL(trid string, payload []byte) {
	if n.dialect < 21 {
		n.send("201", trid)
		return
	}
	routing, _, _, _, ok := splitCircleMIME(payload)
	if ok && strings.HasPrefix(strings.ToLower(routing["to"]), "10:") {
		n.handleMultipartyDEL(trid, payload)
		return
	}
	n.handleUserDEL(trid, payload)
}
