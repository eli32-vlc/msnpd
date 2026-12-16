package server

// Cross-network bridging between the Yahoo and MSN frontends. The 2006-2009
// Yahoo/Windows Live interoperability made this real: Yahoo clients added
// MSN buddies with the msn/ prefix (wire key 241=2 per the pidgin evidence),
// and MSN users added Yahoo contacts by email. Because msnpd hosts both
// networks with unified accounts, federation is genuine here rather than
// emulated: messages route by account across the two protocol frontends,
// using the existing switchboard bridge-participant machinery.

import (
	"strings"
)

// ymsgOnlineEmail reports whether the account has any live Yahoo pager
// sessions.
func (s *Server) ymsgOnlineEmail(email string) bool {
	id := yahooUsernameForEmail(email)
	if id == "" {
		return false
	}
	return len(s.ymsg.lookup(id)) > 0
}

// deliverYmsgMessageToMSNP delivers a Yahoo-originated instant message to a
// recipient who is online on the MSNP frontend only. It mirrors the MSNP21
// bridge flow: a bridge chat links the Yahoo sender (as a phantom
// participant) with the recipient's real switchboard sessions, invitations
// go out as RNGs, and the text rides a legacy MIME payload.
func (s *Server) deliverYmsgMessageToMSNP(sender *User, recipientEmail, text string) bool {
	recipients := make([]*notificationSession, 0)
	for _, session := range s.hub.notificationSessions(recipientEmail) {
		if session.dialect < 21 && session.chatEnabled.Load() {
			recipients = append(recipients, session)
		}
	}
	if len(recipients) == 0 {
		return false
	}
	// The recipient's Messenger privacy policy applies on this side of the
	// bridge exactly as it does for native MSNP invitations.
	if allowed, err := s.store.AllowsContact(recipientEmail, sender.Email); err != nil || !allowed {
		return false
	}
	c := s.hub.findBridgeChat(sender.Email, recipientEmail)
	if c == nil {
		c = s.hub.createBridgeChat()
		c.joinBridgeKind(s, sender, "ymsg")
	} else if c.bridgeParticipant(sender.Email) == nil {
		c.joinBridgeKind(s, sender, "ymsg")
	}
	if c.needsBridgeInvite(recipientEmail) {
		invited := false
		for _, session := range recipients {
			token, err := s.hub.createInvite(c, recipientEmail)
			if err != nil {
				continue
			}
			s.sendBridgeRNG(session, c, token, sender)
			invited = true
		}
		if !invited {
			return false
		}
	}
	payload := "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n" +
		"X-MMS-IM-Format: FN=MS%20Shell%20Dlg; EF=; CO=0; CS=0; PF=0\r\n\r\n" + text
	return c.sendOrQueueBridgeMessage(sender.Email, recipientEmail, sender.DisplayName, []byte(payload)) == bridgeSendAccepted
}

// deliverLegacyMessageToYmsg translates a legacy switchboard MSG payload
// into the recipient's Yahoo pager session. Text messages arrive as service
// 0x06 frames; typing notifications translate to the YMSG TYPING notify.
// Everything else (nudges, winks, P2P data) has no Yahoo-side rendering and
// is accepted silently, as a lossless-but-dropped relay would be.
func (s *Server) deliverLegacyMessageToYmsg(recipientEmail, senderEmail, senderDisplayName string, payload []byte) error {
	headers, body, ok := parseLegacyMIME(payload)
	if !ok {
		return errYmsgBridgeUndeliverable
	}
	senderYahooID := yahooUsernameForEmail(senderEmail)
	if senderYahooID == "" {
		return errYmsgBridgeUndeliverable
	}
	targetID := yahooUsernameForEmail(recipientEmail)
	sessions := s.ymsg.lookup(targetID)
	if len(sessions) == 0 {
		return errYmsgBridgeUndeliverable
	}
	switch legacyContentType(headers) {
	case "text/plain":
		text := strings.TrimRight(string(body), "\r\n")
		// The pager wire format cannot carry its own separator inside
		// values: Messenger clients can type the bytes, Yahoo clients
		// never could, so they must not survive the crossing or they
		// would frame-inject extra fields into the delivered packet.
		text = strings.ReplaceAll(text, "\xc0\x80", "")
		if text == "" || len(text) > 4000 {
			return errYmsgBridgeUndeliverable
		}
		for _, target := range sessions {
			s.countMessageSent()
			kv := newYmsgKeyValues()
			kv.add("5", targetID)
			kv.add("4", senderYahooID)
			kv.add("14", text)
			kv.add("63", ";0")
			kv.add("64", "0")
			kv.add("97", "1")
			target.send(ymsgServiceMessage, ymsgStatusBRB, target.sessID, kv)
		}
		return nil
	case "text/x-msmsgscontrol":
		for _, target := range sessions {
			kv := newYmsgKeyValues()
			kv.add("4", senderYahooID)
			kv.add("5", targetID)
			kv.add("49", "TYPING")
			kv.add("13", "1")
			target.send(ymsgServiceNotify, ymsgStatusBRB, target.sessID, kv)
		}
		return nil
	default:
		// Nudges, winks, emoticon payloads and P2P data have no Yahoo-side
		// rendering; swallow them rather than failing the sender's ACK.
		return nil
	}
}

type ymsgBridgeError string

func (e ymsgBridgeError) Error() string { return string(e) }

const errYmsgBridgeUndeliverable = ymsgBridgeError("ymsg recipient unavailable")
