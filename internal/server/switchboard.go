package server

import (
	"fmt"
	"strconv"
	"strings"
)

type switchboardSession struct {
	server *Server
	conn   *wireConn
	user   *User
	chat   *chat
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
	if err := s.conn.send(command, args...); err != nil {
		s.conn.close()
	}
}

func (s *switchboardSession) sendPayload(command string, args []string, payload []byte) error {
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
		email := NormalizeEmail(args[1])
		token := args[2]
		sessionID, ok := tokenSessionID(token)
		if !ok {
			s.send("911", trid)
			return false
		}
		chat, err := s.server.hub.consumeToken(token, email, sessionID)
		if err != nil {
			s.send("911", trid)
			return false
		}
		user, err := s.server.store.GetUser(email)
		if err != nil {
			chat.cancelJoin()
			s.send("911", trid)
			return false
		}
		s.user = user
		s.chat = chat
		chat.join(s)
		s.send("USR", trid, "OK", user.Email, user.DisplayName)
		return true

	case "ANS":
		if s.chat != nil || len(args) < 4 {
			return false
		}
		email := NormalizeEmail(args[1])
		token := args[2]
		sessionID, err := strconv.ParseUint(args[3], 10, 64)
		if err != nil {
			return false
		}
		chat, err := s.server.hub.consumeToken(token, email, sessionID)
		if err != nil {
			s.send("911", trid)
			return false
		}
		user, err := s.server.store.GetUser(email)
		if err != nil {
			chat.cancelJoin()
			s.send("911", trid)
			return false
		}
		s.user = user
		s.chat = chat
		roster := chat.roster(s)
		chat.join(s)
		viewerDialect := s.server.hub.notificationDialect(user.Email)
		for i, participant := range roster {
			args := []string{trid, fmt.Sprint(i + 1), fmt.Sprint(len(roster)), participant.user.Email, participant.user.DisplayName}
			if viewerDialect >= 12 {
				args = append(args, s.server.hub.switchboardCapabilities(participant.user.Email))
			}
			s.send("IRO", args...)
		}
		s.send("ANS", trid, "OK")
		for _, participant := range roster {
			args := []string{user.Email, user.DisplayName}
			participantDialect := s.server.hub.notificationDialect(participant.user.Email)
			if participantDialect >= 12 {
				args = append(args, s.server.hub.switchboardCapabilities(user.Email))
			}
			participant.send("JOI", args...)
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
		s.handleMsg(trid, strings.ToUpper(args[1]), payload)
		return true

	case "OUT":
		return false
	}
	return true
}

func tokenSessionID(token string) (uint64, bool) {
	prefix, _, ok := strings.Cut(token, ".")
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseUint(prefix, 10, 64)
	return id, err == nil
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
	if strings.EqualFold(invitee.Email, s.user.Email) {
		s.send("215", trid)
		return
	}
	if _, online := s.server.hub.presence(invitee.Email); !online {
		s.send("217", trid)
		return
	}
	allowed, err := s.server.store.AllowsContact(invitee.Email, s.user.Email)
	if err != nil || !allowed {
		s.send("217", trid)
		return
	}

	token, err := s.server.hub.createInvite(s.chat, invitee.Email)
	if err != nil {
		s.send("500", trid)
		return
	}
	for _, ns := range s.server.hub.notificationSessions(invitee.Email) {
		rngArgs := []string{
			fmt.Sprint(s.chat.id), publicAddress(s.server.cfg.PublicHost, s.server.cfg.SwitchboardAddr),
			"CKI", token, s.user.Email, s.user.DisplayName,
		}
		if ns.dialect >= 13 {
			rngArgs = append(rngArgs, "U", "messenger.msn.com")
		}
		if ns.dialect >= 14 {
			rngArgs = append(rngArgs, "1")
		}
		ns.send("RNG", rngArgs...)
	}
	s.send("CAL", trid, "RINGING", fmt.Sprint(s.chat.id))
}

func (s *switchboardSession) handleMsg(trid, ackType string, payload []byte) {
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
