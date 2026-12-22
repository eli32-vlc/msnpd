package server

import (
	"fmt"
	"strings"
)

type switchboardSession struct {
	server      *Server
	conn        *wireConn
	user        *User
	chat        *chat
	machineGUID string
	joinOrder   uint64
	bridge      bool
	bridgeKind  string
	joining     bool
}

func (s *Server) serveSwitchboard(c *wireConn) {
	ss := &switchboardSession{server: s, conn: c}
	defer func() {
		if ss.chat != nil {
			ss.chat.leave(ss)
		}
		c.close()
	}()

	for {
		msg, err := c.read()
		if err != nil {
			return
		}
		if !ss.handleMessage(msg.Command, msg.Args, msg.Payload) {
			return
		}
	}
}

func (s *switchboardSession) send(command string, args ...string) {
	if s.bridge {
		return
	}
	if err := s.conn.send(command, args...); err != nil {
		s.conn.close()
	}
}

func (s *switchboardSession) sendPayload(command string, args []string, payload []byte) error {
	if s.bridge {
		if command == "MSG" && len(args) > 0 {
			if s.bridgeKind == "ymsg" {
				// Frontend migration: the recipient may have moved to a
				// Messenger client since the bridge was created. Follow
				// their current frontend rather than stranding the reply
				// on a dead pager connection.
				if s.server.ymsgOnlineEmail(s.user.Email) {
					return s.server.deliverLegacyMessageToYmsg(s.user.Email, args[0], args[1], payload)
				}
			}
			if s.chat != nil && s.chat.multipartyGroupID() != "" {
				return s.server.deliverLegacyMessageToMSNP21Multiparty(s.chat.multipartyGroupID(), s.user.Email, args[0], payload)
			}
			return s.server.deliverLegacyMessageToMSNP21(s.user.Email, args[0], payload)
		}
		return nil
	}
	if command == "MSG" || command == "SDG" {
		s.server.countMessageSent()
	}
	if err := s.conn.sendPayload(command, args, payload); err != nil {
		s.conn.close()
		return err
	}
	return nil
}

func (s *switchboardSession) handleMessage(command string, args []string, payload []byte) bool {
	if len(args) == 0 {
		return false
	}
	trid := args[0]
	switch command {
	case "USR":
		if s.chat != nil || len(args) < 3 {
			return false
		}
		email, machineGUID, validEndpoint := splitEndpointAddress(args[1])
		if !validEndpoint {
			return false
		}
		token := args[2]
		chat, err := s.server.hub.consumeToken(token, email)
		if err != nil {
			s.send("911", trid)
			return false
		}
		user, err := s.server.store.GetUser(email)
		if err != nil || !s.server.hub.validNotificationEndpoint(email, machineGUID) {
			chat.cancelJoin()
			s.send("911", trid)
			return false
		}
		if machineGUID != "" && chat.hasEndpoint(email, machineGUID) {
			chat.cancelJoin()
			s.send("911", trid)
			return false
		}
		if !markGatewayAuthenticated(s.conn) {
			chat.cancelJoin()
			return false
		}
		s.user = user
		s.machineGUID = machineGUID
		s.chat = chat
		chat.join(s)
		s.send("USR", trid, "OK", user.Email, user.DisplayName)
		chat.completeJoin(s)
		return true

	case "ANS":
		if s.chat != nil || len(args) < 4 {
			return false
		}
		email, machineGUID, validEndpoint := splitEndpointAddress(args[1])
		if !validEndpoint {
			return false
		}
		token := args[2]
		sessionID := args[3]
		if sessionID == "" || len(sessionID) > 64 {
			return false
		}
		chat, err := s.server.hub.consumeToken(token, email, sessionID)
		if err != nil {
			s.send("911", trid)
			return false
		}
		user, err := s.server.store.GetUser(email)
		if err != nil || !s.server.hub.validNotificationEndpoint(email, machineGUID) {
			chat.cancelJoin()
			s.send("911", trid)
			return false
		}
		if machineGUID != "" && chat.hasEndpoint(email, machineGUID) {
			chat.cancelJoin()
			s.send("911", trid)
			return false
		}
		if !markGatewayAuthenticated(s.conn) {
			chat.cancelJoin()
			return false
		}
		s.user = user
		s.machineGUID = machineGUID
		s.chat = chat
		roster := chat.roster(s)
		chat.join(s)
		viewerDialect := s.server.hub.notificationDialectForEndpoint(user.Email, machineGUID)
		rosterEntries := expandSwitchboardRoster(roster, viewerDialect)
		for i, entry := range rosterEntries {
			participant := entry.participant
			participantAddress := participant.user.Email
			if entry.endpoint && viewerDialect >= 16 {
				participantAddress = endpointAddress(participant.user.Email, participant.machineGUID)
			}
			args := []string{trid, fmt.Sprint(i + 1), fmt.Sprint(len(rosterEntries)), participantAddress, participant.user.DisplayName}
			if viewerDialect >= 12 {
				args = append(args, s.server.hub.switchboardCapabilitiesForEndpoint(participant.user.Email, participant.machineGUID, viewerDialect))
			}
			s.send("IRO", args...)
		}
		s.send("ANS", trid, "OK")
		chat.completeJoin(s)
		firstPop := true
		for _, participant := range roster {
			if strings.EqualFold(participant.user.Email, user.Email) {
				firstPop = false
				break
			}
		}
		for _, participant := range roster {
			participantDialect := s.server.hub.notificationDialectForEndpoint(participant.user.Email, participant.machineGUID)
			capabilities := ""
			if participantDialect >= 12 {
				capabilities = s.server.hub.switchboardCapabilitiesForEndpoint(user.Email, machineGUID, participantDialect)
			}
			sendJoin := func(address string) {
				args := []string{address, user.DisplayName}
				if participantDialect >= 12 {
					args = append(args, capabilities)
				}
				participant.send("JOI", args...)
			}
			if participantDialect >= 16 && machineGUID != "" {
				sendJoin(endpointAddress(user.Email, machineGUID))
			}
			if participantDialect < 16 || machineGUID == "" || firstPop {
				sendJoin(user.Email)
			}
		}
		return true

	case "CAL":
		if s.chat == nil || s.user == nil || len(args) < 2 {
			return false
		}
		s.handleCal(trid, NormalizeEmail(args[1]))
		return true

	case "MSG":
		if s.chat == nil || s.user == nil || len(args) < 2 {
			return false
		}
		s.server.countMessageReceived()
		s.handleMsg(trid, strings.ToUpper(args[1]), payload)
		return true

	case "OUT":
		return false
	}
	return true
}

type switchboardRosterEntry struct {
	participant *switchboardSession
	endpoint    bool
}

func expandSwitchboardRoster(roster []*switchboardSession, viewerDialect int) []switchboardRosterEntry {
	if viewerDialect < 16 {
		out := make([]switchboardRosterEntry, 0, len(roster))
		for _, participant := range roster {
			out = append(out, switchboardRosterEntry{participant: participant})
		}
		return out
	}
	type userRoster struct {
		endpoints []*switchboardSession
		legacy    []*switchboardSession
	}
	users := make(map[string]*userRoster)
	order := make([]string, 0, len(roster))
	for _, participant := range roster {
		email := NormalizeEmail(participant.user.Email)
		entry := users[email]
		if entry == nil {
			entry = &userRoster{}
			users[email] = entry
			order = append(order, email)
		}
		if participant.machineGUID != "" {
			entry.endpoints = append(entry.endpoints, participant)
		} else {
			entry.legacy = append(entry.legacy, participant)
		}
	}
	out := make([]switchboardRosterEntry, 0, len(roster)+len(order))
	for _, email := range order {
		entry := users[email]
		for _, participant := range entry.endpoints {
			out = append(out, switchboardRosterEntry{participant: participant, endpoint: true})
		}
		for _, participant := range entry.legacy {
			out = append(out, switchboardRosterEntry{participant: participant})
		}
		if len(entry.endpoints) > 0 {
			out = append(out, switchboardRosterEntry{participant: entry.endpoints[0]})
		}
	}
	return out
}

func (s *switchboardSession) handleCal(trid, inviteeEmail string) {
	if !ValidEmail(inviteeEmail) {
		s.send("208", trid)
		return
	}
	invitee, err := s.server.store.GetUser(inviteeEmail)
	if err != nil {
		s.send("217", trid)
		return
	}
	selfInvite := strings.EqualFold(invitee.Email, s.user.Email)
	if selfInvite && s.server.hub.notificationDialectForEndpoint(s.user.Email, s.machineGUID) < 16 {
		s.send("215", trid)
		return
	}
	if !selfInvite {
		for _, participant := range s.chat.roster(nil) {
			if strings.EqualFold(participant.user.Email, invitee.Email) {
				s.send("215", trid)
				return
			}
		}
	}
	_, msnpOnline := s.server.hub.presence(invitee.Email)
	ymsgOnline := s.server.ymsgOnlineEmail(invitee.Email)
	if !msnpOnline && !ymsgOnline {
		s.send("217", trid)
		return
	}
	allowed, err := s.server.store.AllowsContact(invitee.Email, s.user.Email)
	if err != nil || !allowed {
		s.send("217", trid)
		return
	}

	recipients := make([]*notificationSession, 0, 1)
	hasMSNP21Endpoint := false
	for _, ns := range s.server.hub.notificationSessions(invitee.Email) {
		if selfInvite && ns.machineGUID == s.machineGUID {
			continue
		}
		if !ns.chatEnabled.Load() {
			continue
		}
		if ns.dialect >= 21 {
			hasMSNP21Endpoint = true
			continue
		}
		recipients = append(recipients, ns)
	}
	// Federation: a Yahoo-frontend invitee joins as a phantom participant —
	// the pager has no invitation ceremony, messages simply arrive.
	hasYmsgEndpoint := ymsgOnline && len(recipients) == 0 && !hasMSNP21Endpoint
	if len(recipients) == 0 && !hasMSNP21Endpoint && !hasYmsgEndpoint {
		s.send("217", trid)
		return
	}
	multipartyGroupID := s.chat.multipartyGroupID()
	if multipartyGroupID == "" {
		multipartyGroupID = s.server.migrateLegacyChatToMultiparty(s.chat, s.user.Email, invitee.Email)
	}
	multipartyInvite := false
	if multipartyGroupID != "" {
		if _, exists := s.server.hub.multipartyMemberState(multipartyGroupID, invitee.Email); exists {
			s.send("215", trid)
			return
		}
		if hasMSNP21Endpoint {
			if !s.server.hub.inviteMultipartyMembers(multipartyGroupID, s.user.Email, []string{invitee.Email}) {
				s.send("217", trid)
				return
			}
			for _, ns := range s.server.hub.notificationSessions(invitee.Email) {
				if ns.dialect >= 21 {
					sendMultipartyInviteNotification(ns, invitee.Email, multipartyGroupID)
				}
			}
		}
		multipartyInvite = true
	} else if hasMSNP21Endpoint {
		s.chat.joinBridge(s.server, invitee)
	}
	if hasYmsgEndpoint {
		s.chat.joinBridgeKind(s.server, invitee, "ymsg")
	}
	if multipartyInvite && hasMSNP21Endpoint {
		recipients = nil
	}
	tokens := make([]string, 0, len(recipients))
	for range recipients {
		token, err := s.server.hub.createInvite(s.chat, invitee.Email)
		if err != nil {
			s.send("500", trid)
			return
		}
		tokens = append(tokens, token)
	}
	for i, ns := range recipients {
		s.server.hub.bindInviteRecipient(tokens[i], ns)
		rngArgs := []string{
			s.chat.wireID, s.server.publicServiceAddrWithOverride("switchboard", s.server.cfg.SwitchboardAddr, s.server.cfg.SwitchboardPublicAddr),
			"CKI", tokens[i], s.user.Email, s.user.DisplayName,
		}
		if ns.dialect >= 13 {
			rngArgs = append(rngArgs, "U", "messenger.hotmail.com")
		}
		if ns.dialect >= 14 {
			rngArgs = append(rngArgs, "1")
		}
		ns.send("RNG", rngArgs...)
	}
	s.send("CAL", trid, "RINGING", s.chat.wireID)
	if selfInvite {
		dialect := s.server.hub.notificationDialectForEndpoint(s.user.Email, s.machineGUID)
		if dialect >= 16 {
			args := []string{s.user.Email, s.user.DisplayName, s.server.hub.switchboardCapabilitiesForEndpoint(s.user.Email, s.machineGUID, dialect)}
			s.send("JOI", args...)
		}
	}
}

func validDataMessagePayload(payload []byte) bool {
	headers, _, ok := parseLegacyMIME(payload)
	if !ok || strings.TrimSpace(headers["mime-version"]) != "1.0" {
		return false
	}
	switch legacyContentType(headers) {
	case "application/x-msnmsgrp2p", "application/octet-stream":
		return true
	default:
		return false
	}
}

func (s *switchboardSession) handleMsg(trid, ackType string, payload []byte) {
	if ackType == "D" && !validDataMessagePayload(payload) {
		s.send("282", trid)
		return
	}
	recipients := s.chat.roster(s)
	delivered := 0
	for _, recipient := range recipients {
		if err := recipient.sendPayload("MSG", []string{s.user.Email, s.user.DisplayName}, payload); err == nil {
			delivered++
		}
	}
	failed := delivered != len(recipients) || delivered == 0
	switch ackType {
	case "A", "D":
		if failed {
			s.send("NAK", trid)
		} else {
			s.send("ACK", trid)
		}
	case "N":
		if failed {
			s.send("NAK", trid)
		}
	case "S":
		if !failed {
			s.send("ACK", trid)
		}
	}
}
