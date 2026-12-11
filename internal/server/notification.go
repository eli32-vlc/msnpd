package server

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

var validStatuses = map[string]bool{
	"NLN": true,
	"BSY": true,
	"IDL": true,
	"BRB": true,
	"AWY": true,
	"PHN": true,
	"LUN": true,
	"HDN": true,
	"FLN": true,
}

type notificationSession struct {
	server       *Server
	conn         *wireConn
	dialect      int
	user         *User
	pendingEmail string
	registered   bool

	statusMu sync.RWMutex
	status   string
}

func (n *notificationSession) setStatus(status string) {
	n.statusMu.Lock()
	n.status = status
	n.statusMu.Unlock()
}

func (n *notificationSession) currentStatus() string {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	return n.status
}

func (s *Server) serveNotification(c *wireConn) {
	ns := &notificationSession{server: s, conn: c}
	defer func() {
		if ns.registered {
			s.hub.removeNotification(ns)
		}
		c.close()
	}()

	for {
		msg, err := c.read()
		if err != nil {
			return
		}
		if !ns.handleMessage(msg.Command, msg.Args) {
			return
		}
	}
}

func (n *notificationSession) send(command string, args ...string) {
	if err := n.conn.send(command, args...); err != nil {
		n.conn.close()
	}
}

func (n *notificationSession) sendPayload(command string, args []string, payload []byte) {
	if err := n.conn.sendPayload(command, args, payload); err != nil {
		n.conn.close()
	}
}

func (n *notificationSession) handleMessage(command string, args []string) bool {
	if command == "PNG" {
		n.send("QNG")
		return true
	}
	if len(args) == 0 {
		return false
	}
	trid := args[0]

	switch command {
	case "VER":
		n.dialect = negotiateDialect(args[1:])
		if n.dialect == 0 {
			n.send("VER", trid, "0")
			return false
		}
		n.send("VER", trid, msnpVersion(n.dialect))

	case "INF":
		if n.dialect == 0 {
			return false
		}
		n.send("INF", trid, "MD5")

	case "CVR":
		clientVersion := "1.0.0863"
		if len(args) >= 7 {
			clientVersion = args[6]
		}
		n.send("CVR", trid, clientVersion, clientVersion, clientVersion, "https://github.com/eli32-vlc/msnpd", "https://github.com/eli32-vlc/msnpd")

	case "USR":
		return n.handleUSR(trid, args[1:])

	case "SYN":
		if n.user == nil || len(args) < 2 {
			return false
		}
		n.handleSYN(trid)

	case "GTC", "BLP":
		if n.user == nil || len(args) < 2 {
			return false
		}
		allowedBefore := make(map[string]bool)
		if command == "BLP" {
			for _, viewer := range n.server.hub.onlineSessions() {
				viewerEmail := NormalizeEmail(viewer.user.Email)
				if viewerEmail == NormalizeEmail(n.user.Email) {
					continue
				}
				allowed, err := n.server.store.AllowsContact(n.user.Email, viewerEmail)
				if err == nil {
					allowedBefore[viewerEmail] = allowed
				}
			}
		}
		revision, err := n.server.store.SetPrivacy(n.user.Email, command, strings.ToUpper(args[1]))
		if err != nil {
			n.send("715", trid)
			return true
		}
		n.user.Revision = revision
		n.send(command, trid, fmt.Sprint(revision), strings.ToUpper(args[1]))
		for viewerEmail, wasAllowed := range allowedBefore {
			allowed, err := n.server.store.AllowsContact(n.user.Email, viewerEmail)
			if err == nil && allowed != wasAllowed {
				n.server.hub.notifyPrivacyPresence(n.user.Email, viewerEmail, allowed)
			}
		}

	case "LST":
		if n.user == nil || len(args) < 2 {
			return false
		}
		n.sendList(trid, strings.ToUpper(args[1]))

	case "ADD":
		if n.user == nil || len(args) < 4 {
			return false
		}
		n.handleAdd(trid, strings.ToUpper(args[1]), args[2], args[3])

	case "REM":
		if n.user == nil || len(args) < 3 {
			return false
		}
		n.handleRemove(trid, strings.ToUpper(args[1]), args[2])

	case "REA":
		if n.user == nil || len(args) < 3 {
			return false
		}
		n.handleRename(trid, args[1], args[2])

	case "CHG":
		if n.user == nil || len(args) < 2 || !validStatuses[strings.ToUpper(args[1])] {
			return false
		}
		status := strings.ToUpper(args[1])
		first := n.currentStatus() == ""
		n.setStatus(status)
		n.send("CHG", trid, status)
		if first {
			n.server.hub.sendInitialPresence(n, trid)
		}
		n.server.hub.broadcastPresence(n.user.Email)

	case "XFR":
		if n.user == nil || len(args) < 2 || strings.ToUpper(args[1]) != "SB" {
			return false
		}
		if !visibleStatus(n.currentStatus()) {
			n.send("913", trid)
			return true
		}
		_, token, err := n.server.hub.createChat(n.user.Email)
		if err != nil {
			n.send("500", trid)
			return true
		}
		n.send("XFR", trid, "SB", publicAddress(n.server.cfg.PublicHost, n.server.cfg.SwitchboardAddr), "CKI", token)

	case "OUT":
		return false
	}
	return true
}

func (n *notificationSession) handleUSR(trid string, args []string) bool {
	if len(args) < 2 || !strings.EqualFold(args[0], "MD5") {
		n.send("911", trid)
		return false
	}
	stage := strings.ToUpper(args[1])
	switch stage {
	case "I":
		if len(args) < 3 {
			n.send("911", trid)
			return false
		}
		email := NormalizeEmail(args[2])
		if !ValidEmail(email) {
			n.send("911", trid)
			return false
		}
		n.pendingEmail = email
		salt, err := n.server.store.LegacySaltProbe(email)
		if err != nil {
			return false
		}
		if user, err := n.server.store.GetUser(email); err == nil {
			salt = user.Salt
		}
		n.send("USR", trid, "MD5", "S", salt)
		return true
	case "S":
		if n.pendingEmail == "" || len(args) < 3 {
			n.send("911", trid)
			return false
		}
		user, err := n.server.store.Authenticate(n.pendingEmail, args[2])
		if err != nil {
			n.send("911", trid)
			return false
		}
		n.user = user
		n.pendingEmail = ""
		closeSupersededNotifications(n.server.hub.replaceNotification(n))
		n.registered = true
		n.send("USR", trid, "OK", user.Email, user.DisplayName)
		n.sendProfile()
		return true
	default:
		n.send("911", trid)
		return false
	}
}

func (n *notificationSession) sendProfile() {
	payload := []byte(fmt.Sprintf(
		"MIME-Version: 1.0\r\nContent-Type: text/x-msmsgsprofile; charset=UTF-8\r\nLoginTime: %d\r\nEmailEnabled: 0\r\nMemberIdHigh: 0\r\nMemberIdLow: %d\r\nlang_preference: 1033\r\npreferredEmail:\r\ncountry:\r\nPostalCode:\r\nGender:\r\nKid: 0\r\nAge:\r\nBDayPre:\r\nBirthday:\r\nWallet:\r\nFlags: 0\r\nsid: 507\r\nMSPAuth:\r\nClientIP: \r\nClientPort: \r\nABCHMigrated: 0\r\nMPOPEnabled: 0\r\n\r\n",
		time.Now().Unix(), n.user.ID,
	))
	n.sendPayload("MSG", []string{"Hotmail", "Hotmail"}, payload)
}

func (n *notificationSession) handleSYN(trid string) {
	user, err := n.server.store.GetUser(n.user.Email)
	if err != nil {
		return
	}
	n.user = user
	n.send("SYN", trid, fmt.Sprint(user.Revision))
	n.send("GTC", trid, fmt.Sprint(user.Revision), user.GTC)
	n.send("BLP", trid, fmt.Sprint(user.Revision), user.BLP)
	for _, list := range []string{"FL", "AL", "BL", "RL"} {
		n.sendList(trid, list)
	}
}

func (n *notificationSession) sendList(trid, list string) {
	contacts, err := n.server.store.Contacts(n.user.Email, list)
	if err != nil {
		return
	}
	user, err := n.server.store.GetUser(n.user.Email)
	if err != nil {
		return
	}
	if len(contacts) == 0 {
		n.send("LST", trid, list, fmt.Sprint(user.Revision), "0", "0")
		return
	}
	for i, contact := range contacts {
		n.send("LST", trid, list, fmt.Sprint(user.Revision), fmt.Sprint(i+1), fmt.Sprint(len(contacts)), contact.Email, contact.DisplayName)
	}
}

func (n *notificationSession) handleAdd(trid, list, targetEmail, displayName string) {
	if list == "RL" {
		return
	}
	wasAllowed, beforeErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
	mutation, err := n.server.store.AddContact(n.user.Email, list, targetEmail, displayName)
	if err != nil {
		switch err {
		case ErrUserNotFound:
			n.send("205", trid)
		case ErrContactExists:
			n.send("215", trid)
		case ErrConflictingLists:
			n.send("219", trid)
		default:
			n.send("201", trid)
		}
		return
	}
	n.user.Revision = mutation.Revision
	n.send("ADD", trid, list, fmt.Sprint(mutation.Revision), NormalizeEmail(targetEmail), displayName)
	if list == "FL" {
		n.server.hub.sendContactPresence(n, trid, targetEmail)
		for _, reverse := range n.server.hub.notificationSessions(targetEmail) {
			reverse.send("ADD", "0", "RL", fmt.Sprint(mutation.ReverseRevision), n.user.Email, n.user.DisplayName)
		}
	} else {
		allowed, afterErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
		if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
			n.server.hub.notifyPrivacyPresence(n.user.Email, targetEmail, allowed)
		}
	}
}

func (n *notificationSession) handleRemove(trid, list, targetEmail string) {
	if list == "RL" {
		return
	}
	wasAllowed, beforeErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
	mutation, err := n.server.store.RemoveContact(n.user.Email, list, targetEmail)
	if err != nil {
		if err == ErrContactMissing {
			n.send("216", trid)
		} else {
			n.send("205", trid)
		}
		return
	}
	n.user.Revision = mutation.Revision
	n.send("REM", trid, list, fmt.Sprint(mutation.Revision), NormalizeEmail(targetEmail))
	if list == "FL" {
		for _, reverse := range n.server.hub.notificationSessions(targetEmail) {
			reverse.send("REM", "0", "RL", fmt.Sprint(mutation.ReverseRevision), n.user.Email)
		}
	} else {
		allowed, afterErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
		if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
			n.server.hub.notifyPrivacyPresence(n.user.Email, targetEmail, allowed)
		}
	}
}

func (n *notificationSession) handleRename(trid, targetEmail, displayName string) {
	var revision int
	var err error
	if strings.EqualFold(NormalizeEmail(targetEmail), n.user.Email) {
		revision, err = n.server.store.RenameUser(n.user.Email, displayName)
		if err == nil {
			n.user.DisplayName = displayName
		}
	} else {
		revision, err = n.server.store.RenameContact(n.user.Email, targetEmail, displayName)
	}
	if err != nil {
		n.send("205", trid)
		return
	}
	n.user.Revision = revision
	n.send("REA", trid, fmt.Sprint(revision), NormalizeEmail(targetEmail), displayName)
	if strings.EqualFold(NormalizeEmail(targetEmail), n.user.Email) {
		n.server.hub.broadcastPresence(n.user.Email)
	}
}
