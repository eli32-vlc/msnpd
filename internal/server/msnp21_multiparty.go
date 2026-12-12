package server

import (
	"sort"
	"strconv"
	"strings"
)

const (
	multipartyStatePending       = "pending"
	multipartyStateAccepted      = "accepted"
	multipartyEmptyGUID          = "00000000-0000-0000-0000-000000000000"
	multipartyMaxGroupsPerMember = 32
)

type multiparty struct {
	creator   string
	members   map[string]string
	activated bool
}

type multipartyDeparture struct {
	groupID        string
	email          string
	closedInvitees []string
}

type multipartyRosterUser struct {
	email string
	state string
}

type multipartySnapshot struct {
	groupID string
	state   string
	members []string
}

func parseMultipartyAddress(value string) (groupID, path string, ok bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(strings.ToLower(value), "10:") {
		return "", "", false
	}
	address := value[3:]
	address, parameters, _ := strings.Cut(address, ";")
	account, domain, found := strings.Cut(address, "@")
	if !found || !strings.EqualFold(domain, "live.com") {
		return "", "", false
	}
	normalized, ok := normalizeMachineGUID(account)
	if !ok {
		return "", "", false
	}
	groupID = strings.Trim(normalized, "{}")
	path = ""
	if parameters != "" {
		for _, parameter := range strings.Split(parameters, ";") {
			key, val, found := strings.Cut(parameter, "=")
			if !found || !strings.EqualFold(strings.TrimSpace(key), "path") {
				return "", "", false
			}
			path = val
		}
	}
	return groupID, path, true
}

func multipartyAddress(groupID string) string {
	return "10:" + strings.ToLower(groupID) + "@live.com"
}

func parseMultipartyRoster(body []byte) ([]multipartyRosterUser, error) {
	document, err := parseXMLTree(body)
	if err != nil || document.name != "circle" {
		return nil, err
	}
	roster := xmlChild(document, "roster")
	if roster == nil || xmlText(xmlChild(roster, "id")) != "IM" {
		return nil, strconv.ErrSyntax
	}
	users := make([]multipartyRosterUser, 0)
	for _, user := range xmlChildrenNamed(roster, "user") {
		email, ok := parseMSNP21UserAddress(xmlText(xmlChild(user, "id")))
		if !ok {
			return nil, strconv.ErrSyntax
		}
		users = append(users, multipartyRosterUser{email: email, state: strings.ToLower(xmlText(xmlChild(user, "state")))})
	}
	if len(users) == 0 {
		return nil, strconv.ErrSyntax
	}
	return users, nil
}

func multipartyRosterXML(email, state string) string {
	return multipartyRosterListXML([]multipartyRosterUser{{email: email, state: state}})
}

func multipartyRosterListXML(users []multipartyRosterUser) string {
	out := `<circle><roster><id>IM</id>`
	for _, user := range users {
		out += `<user><id>1:` + xmlEscape(NormalizeEmail(user.email)) + `</id>`
		if user.state != "" {
			out += `<state>` + xmlEscape(user.state) + `</state>`
		}
		out += `</user>`
	}
	return out + `</roster></circle>`
}

func msnp21CircleNFYPayload(to, from, uri, notifType, contentType string, body []byte) []byte {
	return []byte("Routing: 1.0\r\nTo: " + to + "\r\nFrom: " + from + "\r\n\r\nReliability: 1.0\r\nStream: 0\r\n\r\nNotification: 1.0\r\nNotifNum: 0\r\nUri: " + uri + "\r\nNotifType: " + notifType + "\r\nContent-Type: " + contentType + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + string(body))
}

func (h *hub) createMultiparty(groupID, creatorEmail string) (created, limited bool) {
	creatorEmail = NormalizeEmail(creatorEmail)
	h.mu.Lock()
	defer h.mu.Unlock()
	memberships := 0
	for _, group := range h.multiparties {
		if group.creator == creatorEmail {
			memberships++
		}
	}
	if memberships >= multipartyMaxGroupsPerMember {
		return false, true
	}
	if _, exists := h.multiparties[groupID]; exists {
		return false, false
	}
	h.multiparties[groupID] = &multiparty{creator: creatorEmail, members: map[string]string{creatorEmail: multipartyStatePending}}
	return true, false
}

func (h *hub) multipartyMemberState(groupID, email string) (string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	group := h.multiparties[groupID]
	if group == nil {
		return "", false
	}
	state, ok := group.members[NormalizeEmail(email)]
	return state, ok
}

func (h *hub) joinMultipartyMember(groupID, email string) (newlyAccepted bool, ok bool) {
	email = NormalizeEmail(email)
	h.mu.Lock()
	defer h.mu.Unlock()
	group := h.multiparties[groupID]
	if group == nil {
		return false, false
	}
	switch group.members[email] {
	case multipartyStateAccepted:
		return false, true
	case multipartyStatePending:
		group.members[email] = multipartyStateAccepted
		group.activated = true
		return true, true
	default:
		return false, false
	}
}

func (h *hub) joinMultipartyLegacyMember(groupID, email string) (newlyAccepted bool, ok bool) {
	email = NormalizeEmail(email)
	h.mu.Lock()
	defer h.mu.Unlock()
	group := h.multiparties[groupID]
	if group == nil {
		return false, false
	}
	switch group.members[email] {
	case multipartyStateAccepted:
		return false, true
	case multipartyStatePending:
		group.members[email] = multipartyStateAccepted
		group.activated = true
		return true, true
	default:
		return false, false
	}
}

func (h *hub) acceptMultipartyLegacyJoin(groupID, email string) (newlyAccepted bool, ok bool) {
	email = NormalizeEmail(email)
	h.mu.Lock()
	defer h.mu.Unlock()
	group := h.multiparties[groupID]
	if group == nil {
		return false, false
	}
	switch group.members[email] {
	case multipartyStateAccepted:
		return false, true
	case multipartyStatePending:
		group.members[email] = multipartyStateAccepted
		group.activated = true
		return true, true
	case "":
		group.members[email] = multipartyStateAccepted
		group.activated = true
		return true, true
	default:
		return false, false
	}
}

func (h *hub) seedMultipartyPendingMembers(groupID, actorEmail string, emails []string) bool {
	actorEmail = NormalizeEmail(actorEmail)
	h.mu.Lock()
	defer h.mu.Unlock()
	group := h.multiparties[groupID]
	if group == nil || group.members[actorEmail] != multipartyStateAccepted {
		return false
	}
	for _, email := range emails {
		email = NormalizeEmail(email)
		if _, exists := group.members[email]; !exists {
			group.members[email] = multipartyStatePending
		}
	}
	return true
}

func (h *hub) inviteMultipartyMembers(groupID, actorEmail string, emails []string) bool {
	actorEmail = NormalizeEmail(actorEmail)
	h.mu.Lock()
	defer h.mu.Unlock()
	group := h.multiparties[groupID]
	if group == nil || group.members[actorEmail] != multipartyStateAccepted {
		return false
	}
	for _, email := range emails {
		email = NormalizeEmail(email)
		if _, exists := group.members[email]; exists {
			return false
		}
	}
	for _, email := range emails {
		group.members[NormalizeEmail(email)] = multipartyStatePending
	}
	return true
}

func multipartyHasAcceptedMember(group *multiparty) bool {
	for _, state := range group.members {
		if state == multipartyStateAccepted {
			return true
		}
	}
	return false
}

func multipartyPendingMembers(group *multiparty) []string {
	pending := make([]string, 0)
	for email, state := range group.members {
		if state == multipartyStatePending {
			pending = append(pending, email)
		}
	}
	sort.Strings(pending)
	return pending
}

func (h *hub) removeMultipartyMember(groupID, email string) (removed bool, closedInvitees []string) {
	email = NormalizeEmail(email)
	h.mu.Lock()
	defer h.mu.Unlock()
	group := h.multiparties[groupID]
	if group == nil || group.members[email] != multipartyStateAccepted {
		return false, nil
	}
	delete(group.members, email)
	for token, entry := range h.tokens {
		if strings.EqualFold(entry.email, email) && entry.chat.multipartyGroupID() == groupID {
			delete(h.tokens, token)
		}
	}
	if len(group.members) == 0 || (group.activated && !multipartyHasAcceptedMember(group)) {
		closedInvitees = multipartyPendingMembers(group)
		delete(h.multiparties, groupID)
	}
	return true, closedInvitees
}

func (h *hub) multipartySnapshot(groupID, email string) (multipartySnapshot, bool) {
	email = NormalizeEmail(email)
	h.mu.RLock()
	defer h.mu.RUnlock()
	group := h.multiparties[groupID]
	if group == nil {
		return multipartySnapshot{}, false
	}
	state, ok := group.members[email]
	if !ok {
		return multipartySnapshot{}, false
	}
	snapshot := multipartySnapshot{groupID: groupID, state: state, members: make([]string, 0, len(group.members))}
	for member, memberState := range group.members {
		if memberState == multipartyStateAccepted {
			snapshot.members = append(snapshot.members, member)
		}
	}
	sort.Strings(snapshot.members)
	return snapshot, true
}

func (h *hub) multipartySnapshotsForUser(email string) []multipartySnapshot {
	email = NormalizeEmail(email)
	h.mu.RLock()
	groupIDs := make([]string, 0)
	for groupID, group := range h.multiparties {
		if _, ok := group.members[email]; ok {
			groupIDs = append(groupIDs, groupID)
		}
	}
	h.mu.RUnlock()
	sort.Strings(groupIDs)
	out := make([]multipartySnapshot, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		if snapshot, ok := h.multipartySnapshot(groupID, email); ok {
			out = append(out, snapshot)
		}
	}
	return out
}

func (h *hub) multipartyAcceptedSessions(groupID string) []*notificationSession {
	h.mu.RLock()
	group := h.multiparties[groupID]
	members := make([]string, 0)
	if group != nil {
		for email, state := range group.members {
			if state == multipartyStateAccepted {
				members = append(members, email)
			}
		}
	}
	h.mu.RUnlock()
	seen := make(map[*notificationSession]bool)
	out := make([]*notificationSession, 0)
	for _, email := range members {
		for _, session := range h.notificationSessions(email) {
			if session.dialect >= 21 && !seen[session] {
				seen[session] = true
				out = append(out, session)
			}
		}
	}
	return out
}

func validMultipartyPublication(inner circleMIMEHeaders, body []byte, contentType string) bool {
	return inner["publication"] != "" && inner["uri"] != "" && strings.EqualFold(inner["content-type"], contentType) && circleContentLength(inner, body)
}

func validMultipartySender(n *notificationSession, routing circleMIMEHeaders) bool {
	sender, senderEndpoint, ok := parseCircleSDGSender(routing["from"])
	return ok && sender == NormalizeEmail(n.user.Email) && senderEndpoint == n.machineGUID
}

func (n *notificationSession) sendMultipartyRoster(groupID string, snapshot multipartySnapshot) {
	users := make([]multipartyRosterUser, 0, len(snapshot.members)+1)
	for _, member := range snapshot.members {
		users = append(users, multipartyRosterUser{email: member})
	}
	if snapshot.state == multipartyStatePending {
		users = append(users, multipartyRosterUser{email: n.user.Email, state: "Pending"})
	}
	if len(users) == 0 {
		return
	}
	to := "1:" + NormalizeEmail(n.user.Email) + ";epid=" + n.machineGUID
	n.sendPayload("NFY", []string{"PUT"}, msnp21CircleNFYPayload(to, multipartyAddress(groupID), "/circle", "Partial", "application/circles+xml", []byte(multipartyRosterListXML(users))))
}

func (s *Server) migrateLegacyChatToMultiparty(c *chat, actorEmail, inviteeEmail string) string {
	actorEmail = NormalizeEmail(actorEmail)
	if groupID := c.multipartyGroupID(); groupID != "" {
		return groupID
	}
	existing, hasBridge := c.distinctUserEmails()
	inviteeHasModernEndpoint := false
	for _, session := range s.hub.notificationSessions(inviteeEmail) {
		if session.dialect >= 21 {
			inviteeHasModernEndpoint = true
			break
		}
	}
	if !hasBridge && !inviteeHasModernEndpoint {
		return ""
	}
	outstandingInvites := s.hub.outstandingInviteEmails(c)
	prospective := make(map[string]bool, len(existing)+len(outstandingInvites)+1)
	for _, email := range existing {
		prospective[email] = true
	}
	for _, email := range outstandingInvites {
		prospective[email] = true
	}
	prospective[NormalizeEmail(inviteeEmail)] = true
	if len(prospective) < 3 {
		return ""
	}

	s.multipartyMigrationMu.Lock()
	defer s.multipartyMigrationMu.Unlock()
	if groupID := c.multipartyGroupID(); groupID != "" {
		return groupID
	}
	groupID := ""
	for i := 0; i < 8; i++ {
		candidate := randomUUID()
		created, limited := s.hub.createMultiparty(candidate, actorEmail)
		if created {
			groupID = candidate
			break
		}
		if limited {
			return ""
		}
	}
	if groupID == "" || !c.setMultipartyGroupID(groupID) {
		return c.multipartyGroupID()
	}
	if _, ok := s.hub.joinMultipartyLegacyMember(groupID, actorEmail); !ok {
		return ""
	}
	invitees := make([]string, 0, len(existing))
	for _, email := range existing {
		if email != actorEmail {
			invitees = append(invitees, email)
		}
	}
	if len(invitees) != 0 && !s.hub.seedMultipartyPendingMembers(groupID, actorEmail, invitees) {
		return ""
	}
	for _, email := range invitees {
		s.hub.joinMultipartyLegacyMember(groupID, email)
	}
	for _, email := range existing {
		s.ensureMultipartyBridgeRepresentation(groupID, email)
		s.hub.bootstrapMultipartyEndpoints(groupID, email, nil)
	}
	return groupID
}

func (s *Server) ensureMultipartyBridgeRepresentation(groupID, email string) {
	email = NormalizeEmail(email)
	modernOnline := false
	for _, session := range s.hub.notificationSessions(email) {
		if session.dialect >= 21 {
			modernOnline = true
			break
		}
	}
	if !modernOnline {
		return
	}
	user, err := s.store.GetUser(email)
	if err != nil {
		return
	}
	s.hub.ensureMultipartyBridgeChat(groupID).joinBridge(s, user)
}

func (s *Server) ensureMultipartyBridgeRepresentations(groupID, memberEmail string) {
	snapshot, ok := s.hub.multipartySnapshot(groupID, memberEmail)
	if !ok {
		return
	}
	for _, member := range snapshot.members {
		s.ensureMultipartyBridgeRepresentation(groupID, member)
	}
}

func (s *Server) removeMultipartyBridgeRepresentation(groupID, email string) {
	c := s.hub.findMultipartyBridgeChat(groupID)
	if c == nil {
		return
	}
	if participant := c.bridgeParticipant(email); participant != nil {
		c.leave(participant)
	}
}

func (s *Server) completeMultipartyLegacyJoin(groupID, email string) {
	newlyAccepted, ok := s.hub.acceptMultipartyLegacyJoin(groupID, email)
	if !ok {
		return
	}
	s.ensureMultipartyBridgeRepresentations(groupID, email)
	if newlyAccepted {
		s.hub.broadcastMultipartyUserJoined(groupID, email)
	}
}

func (s *Server) removeMultipartyMembership(groupID, email string) (bool, []string) {
	removed, closedInvitees := s.hub.removeMultipartyMember(groupID, email)
	if removed {
		s.removeMultipartyLegacySessions(groupID, email)
	}
	return removed, closedInvitees
}

func (s *Server) removeMultipartyLegacySessions(groupID, email string) {
	email = NormalizeEmail(email)
	for _, c := range s.hub.chatsCopy() {
		if c.multipartyGroupID() != groupID {
			continue
		}
		c.mu.Lock()
		sessions := make([]*switchboardSession, 0)
		for participant := range c.participants {
			if !participant.bridge && strings.EqualFold(participant.user.Email, email) {
				sessions = append(sessions, participant)
			}
		}
		c.mu.Unlock()
		for _, session := range sessions {
			c.leave(session)
			if session.conn != nil {
				session.conn.close()
			}
		}
	}
}

func (s *Server) leaveMultipartyLegacyMember(groupID, email string) {
	removed, closedInvitees := s.removeMultipartyMembership(groupID, email)
	if !removed {
		return
	}
	s.hub.broadcastMultipartyUserLeft(groupID, email, s.hub.notificationSessions(email))
	s.hub.broadcastMultipartyGroupClosed(groupID, closedInvitees)
}

func (n *notificationSession) sendMultipartyBootstrap() {
	for _, snapshot := range n.server.hub.multipartySnapshotsForUser(n.user.Email) {
		if snapshot.state == multipartyStateAccepted {
			n.server.ensureMultipartyBridgeRepresentation(snapshot.groupID, n.user.Email)
		}
		to := "1:" + NormalizeEmail(n.user.Email) + ";epid=" + n.machineGUID
		n.sendPayload("NFY", []string{"PUT"}, msnp21CircleNFYPayload(to, multipartyAddress(snapshot.groupID), "/circle", "Full", "application/circles+xml", nil))
		n.sendMultipartyRoster(snapshot.groupID, snapshot)
	}
}

func (h *hub) bootstrapMultipartyEndpoints(groupID, email string, except *notificationSession) {
	snapshot, ok := h.multipartySnapshot(groupID, email)
	if !ok {
		return
	}
	for _, session := range h.notificationSessions(email) {
		if session == except || session.dialect < 21 {
			continue
		}
		to := "1:" + NormalizeEmail(email) + ";epid=" + session.machineGUID
		session.sendPayload("NFY", []string{"PUT"}, msnp21CircleNFYPayload(to, multipartyAddress(groupID), "/circle", "Full", "application/circles+xml", nil))
		session.sendMultipartyRoster(groupID, snapshot)
	}
}

func (n *notificationSession) handleMultipartyCreate(trid string, body []byte) {
	if len(body) != 0 {
		n.send("201", trid)
		return
	}
	var groupID string
	limited := false
	for i := 0; i < 8; i++ {
		candidate := randomUUID()
		created, limit := n.server.hub.createMultiparty(candidate, n.user.Email)
		if created {
			groupID = candidate
			break
		}
		if limit {
			limited = true
			break
		}
	}
	if limited {
		n.send("217", trid)
		return
	}
	if groupID == "" {
		n.send("500", trid)
		return
	}
	endpoint := n.machineGUID
	if endpoint == "" {
		endpoint = msnp21ZeroEndpoint
	}
	response := []byte("Routing: 1.0\r\nTo: 1:" + NormalizeEmail(n.user.Email) + ";epid=" + endpoint + "\r\nFrom: " + multipartyAddress(groupID) + "\r\n\r\nReliability: 1.0\r\n\r\n")
	n.sendPayload("PUT", []string{trid, "OK"}, response)
}

func (n *notificationSession) handleMultipartyJoin(trid, groupID string, body []byte) {
	users, err := parseMultipartyRoster(body)
	if err != nil || len(users) != 1 || users[0].email != NormalizeEmail(n.user.Email) || users[0].state != "" {
		n.send("201", trid)
		return
	}
	newlyAccepted, ok := n.server.hub.joinMultipartyMember(groupID, n.user.Email)
	if !ok {
		n.send("201", trid)
		return
	}
	n.sendPayload("PUT", []string{trid, "OK"}, []byte{})
	to := "1:" + NormalizeEmail(n.user.Email) + ";epid=" + n.machineGUID
	n.sendPayload("NFY", []string{"PUT"}, msnp21CircleNFYPayload(to, multipartyAddress(groupID), "/circle", "Full", "application/circles+xml", nil))
	if snapshot, ok := n.server.hub.multipartySnapshot(groupID, n.user.Email); ok {
		n.sendMultipartyRoster(groupID, snapshot)
	}
	n.server.ensureMultipartyBridgeRepresentation(groupID, n.user.Email)
	if newlyAccepted {
		n.server.hub.bootstrapMultipartyEndpoints(groupID, n.user.Email, n)
		n.server.hub.broadcastMultipartyUserJoined(groupID, n.user.Email)
	}
}

func sendMultipartyInviteNotification(session *notificationSession, email, groupID string) {
	body := []byte(multipartyRosterXML(email, "Pending"))
	to := "1:" + NormalizeEmail(email) + ";epid=" + session.machineGUID
	session.sendPayload("NFY", []string{"PUT"}, msnp21CircleNFYPayload(to, multipartyAddress(groupID), "/circle", "Partial", "application/circles+xml", body))
}

func (n *notificationSession) handleMultipartyInvite(trid, groupID string, body []byte) {
	state, member := n.server.hub.multipartyMemberState(groupID, n.user.Email)
	if !member || state != multipartyStateAccepted {
		n.send("201", trid)
		return
	}
	users, err := parseMultipartyRoster(body)
	if err != nil {
		n.send("201", trid)
		return
	}
	emails := make([]string, 0, len(users))
	legacySessions := make(map[string][]*notificationSession)
	modernEmails := make(map[string]bool)
	seen := make(map[string]bool)
	for _, user := range users {
		if user.state != "" || seen[user.email] || user.email == NormalizeEmail(n.user.Email) {
			n.send("201", trid)
			return
		}
		seen[user.email] = true
		recipient, err := n.server.store.GetUser(user.email)
		if err != nil {
			n.send("201", trid)
			return
		}
		allowed, err := n.server.store.AllowsContact(recipient.Email, n.user.Email)
		if err != nil || !allowed {
			n.send("201", trid)
			return
		}
		modernOnline := false
		for _, session := range n.server.hub.notificationSessions(recipient.Email) {
			if session.dialect >= 21 {
				modernOnline = true
				continue
			}
			if session.chatEnabled.Load() {
				legacySessions[NormalizeEmail(recipient.Email)] = append(legacySessions[NormalizeEmail(recipient.Email)], session)
			}
		}
		if !modernOnline && len(legacySessions[NormalizeEmail(recipient.Email)]) == 0 {
			n.send("201", trid)
			return
		}
		modernEmails[NormalizeEmail(recipient.Email)] = modernOnline
		emails = append(emails, recipient.Email)
	}
	if !n.server.hub.inviteMultipartyMembers(groupID, n.user.Email, emails) {
		n.send("201", trid)
		return
	}
	n.sendPayload("PUT", []string{trid, "OK"}, []byte{})
	for _, email := range emails {
		for _, session := range n.server.hub.notificationSessions(email) {
			if session.dialect < 21 {
				continue
			}
			sendMultipartyInviteNotification(session, email, groupID)
		}
		if sessions := legacySessions[NormalizeEmail(email)]; len(sessions) != 0 && !modernEmails[NormalizeEmail(email)] {
			c := n.server.hub.ensureMultipartyBridgeChat(groupID)
			n.server.ensureMultipartyBridgeRepresentations(groupID, n.user.Email)
			for _, session := range sessions {
				token, err := n.server.hub.createInvite(c, email)
				if err != nil {
					continue
				}
				n.server.sendBridgeRNG(session, c, token, n.user)
			}
		}
	}
}

func (n *notificationSession) handleMultipartyPUT(trid string, payload []byte) {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["publication"] == "" || inner["uri"] != "/circle" || !circleContentLength(inner, body) || !validMultipartySender(n, routing) {
		n.send("201", trid)
		return
	}
	groupID, path, ok := parseMultipartyAddress(routing["to"])
	if !ok {
		n.send("201", trid)
		return
	}
	if groupID == multipartyEmptyGUID && path == "" && strings.EqualFold(inner["content-type"], "application/multiparty+xml") {
		n.handleMultipartyCreate(trid, body)
		return
	}
	if path == "" && strings.EqualFold(inner["content-type"], "application/circles+xml") {
		n.handleMultipartyJoin(trid, groupID, body)
		return
	}
	if path == "IM" && strings.EqualFold(inner["content-type"], "application/multiparty+xml") {
		n.handleMultipartyInvite(trid, groupID, body)
		return
	}
	n.send("201", trid)
}

func (n *notificationSession) handleMultipartyDEL(trid string, payload []byte) {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || !validMultipartyPublication(inner, body, "application/circles+xml") || len(body) != 0 || !validMultipartySender(n, routing) {
		n.send("201", trid)
		return
	}
	groupID, path, ok := parseMultipartyAddress(routing["to"])
	if !ok || path != "" {
		n.send("201", trid)
		return
	}
	expectedURI := "/circle/roster(IM)/user(1:" + NormalizeEmail(n.user.Email) + ")"
	if inner["uri"] != expectedURI {
		n.send("201", trid)
		return
	}
	removed, closedInvitees := n.server.removeMultipartyMembership(groupID, n.user.Email)
	if !removed {
		n.send("201", trid)
		return
	}
	n.sendPayload("DEL", []string{trid, "OK"}, []byte{})
	n.server.removeMultipartyBridgeRepresentation(groupID, n.user.Email)
	n.server.hub.broadcastMultipartyUserLeft(groupID, n.user.Email, n.server.hub.notificationSessions(n.user.Email))
	n.server.hub.broadcastMultipartyGroupClosed(groupID, closedInvitees)
}

func (h *hub) broadcastMultipartyUserJoined(groupID, email string) {
	body := []byte(multipartyRosterXML(email, ""))
	from := multipartyAddress(groupID)
	for _, session := range h.multipartyAcceptedSessions(groupID) {
		if NormalizeEmail(session.user.Email) == NormalizeEmail(email) {
			continue
		}
		to := "1:" + NormalizeEmail(session.user.Email) + ";epid=" + session.machineGUID
		session.sendPayload("NFY", []string{"PUT"}, msnp21CircleNFYPayload(to, from, "/circle", "Partial", "application/circles+xml", body))
	}
}

func (h *hub) broadcastMultipartyUserLeft(groupID, email string, extraSessions []*notificationSession) {
	uri := "/circle/roster(IM)/user(1:" + NormalizeEmail(email) + ")"
	from := multipartyAddress(groupID)
	seen := make(map[*notificationSession]bool)
	recipients := append(h.multipartyAcceptedSessions(groupID), extraSessions...)
	for _, session := range recipients {
		if session == nil || session.user == nil || session.dialect < 21 || seen[session] {
			continue
		}
		seen[session] = true
		to := "1:" + NormalizeEmail(session.user.Email)
		session.sendPayload("NFY", []string{"DEL"}, msnp21CircleNFYPayload(to, from, uri, "Partial", "application/circles+xml", nil))
	}
}

func (h *hub) broadcastMultipartyGroupClosed(groupID string, invitees []string) {
	from := multipartyAddress(groupID)
	for _, email := range invitees {
		for _, session := range h.notificationSessions(email) {
			if session.dialect < 21 {
				continue
			}
			to := "1:" + NormalizeEmail(email)
			session.sendPayload("NFY", []string{"DEL"}, msnp21CircleNFYPayload(to, from, "/circle", "Partial", "application/circles+xml", nil))
		}
	}
}

func (n *notificationSession) bridgeMultipartySDGToLegacy(groupID string, inner circleMIMEHeaders, body []byte) {
	snapshot, ok := n.server.hub.multipartySnapshot(groupID, n.user.Email)
	if !ok {
		return
	}
	c := n.server.hub.ensureMultipartyBridgeChat(groupID)
	n.server.ensureMultipartyBridgeRepresentations(groupID, n.user.Email)
	for _, member := range snapshot.members {
		if member == NormalizeEmail(n.user.Email) {
			continue
		}
		hasModernEndpoint := false
		legacyOnline := false
		for _, session := range n.server.hub.notificationSessions(member) {
			if session.dialect >= 21 {
				hasModernEndpoint = true
			} else if session.chatEnabled.Load() {
				legacyOnline = true
			}
		}
		if hasModernEndpoint || !legacyOnline {
			continue
		}
		legacyPayloads, ok := msnp21SDGToLegacyPayloads(n.user.Email, member, inner, body)
		if !ok {
			continue
		}
		for _, legacyPayload := range legacyPayloads {
			c.sendOrQueueBridgeMessage(n.user.Email, member, n.user.DisplayName, legacyPayload)
		}
	}
}

func (n *notificationSession) handleMultipartySDG(trid string, payload []byte) {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["messaging"] == "" || inner["message-type"] == "" || !circleContentLength(inner, body) || !validMultipartySender(n, routing) {
		n.send("201", trid)
		return
	}
	groupID, path, ok := parseMultipartyAddress(routing["to"])
	if !ok || path != "" {
		n.send("201", trid)
		return
	}
	state, ok := n.server.hub.multipartyMemberState(groupID, n.user.Email)
	if !ok || state != multipartyStateAccepted {
		n.send("201", trid)
		return
	}
	for _, session := range n.server.hub.multipartyAcceptedSessions(groupID) {
		if session == n {
			continue
		}
		session.sendPayload("SDG", []string{"0"}, payload)
	}
	n.bridgeMultipartySDGToLegacy(groupID, inner, body)
}
