package server

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"math/big"
	"strconv"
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
	challenge    string

	statusMu     sync.RWMutex
	status       string
	capabilities string
	msnobj       string
}

func (n *notificationSession) setStatus(status string) {
	n.setPresence(status, "0", "")
}

func (n *notificationSession) setPresence(status, capabilities, msnobj string) {
	n.statusMu.Lock()
	n.status = status
	n.capabilities = capabilities
	n.msnobj = msnobj
	n.statusMu.Unlock()
}

func (n *notificationSession) currentStatus() string {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	return n.status
}

func (n *notificationSession) presenceDetails() (status, capabilities, msnobj string) {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	return n.status, n.capabilities, n.msnobj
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
		if !ns.handleMessage(msg.Command, msg.Args, msg.Payload) {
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

func (n *notificationSession) handleMessage(command string, args []string, payload []byte) bool {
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
		if n.dialect == 0 || n.dialect >= 8 {
			return false
		}
		n.send("INF", trid, "MD5")

	case "CVR":
		latest, minimum, downloadURL := clientVersionInfo(n.dialect)
		n.send("CVR", trid, latest, latest, minimum, downloadURL, "http://messenger.msn.com/")

	case "USR":
		return n.handleUSR(trid, args[1:])

	case "SND":
		if n.user == nil || len(args) < 2 {
			return false
		}
		n.send("SND", trid, "OK")

	case "SDC":
		if n.user == nil || n.dialect < 5 || len(args) < 8 {
			return false
		}
		n.send("SDC", trid, "OK")

	case "PAG":
		if n.user == nil || n.dialect < 5 || n.dialect >= 9 || len(args) < 2 {
			return false
		}

	case "CHL":
		if n.user == nil || n.dialect < 6 {
			return false
		}
		if !n.sendChallenge() {
			return false
		}

	case "QRY":
		if n.user == nil || n.dialect < 6 || len(args) < 2 {
			return false
		}
		return n.handleQRY(trid, args[1], payload)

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

	case "PRP":
		if n.user == nil || n.dialect < 5 || len(args) < 2 {
			return false
		}
		value := ""
		if len(args) >= 3 {
			value = args[2]
		}
		if !n.handlePRP(trid, strings.ToUpper(args[1]), value) {
			return false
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
		groupID := -1
		if n.dialect >= 7 && strings.ToUpper(args[1]) == "FL" && len(args) >= 5 {
			var ok bool
			groupID, ok = parseGroupID(args[4])
			if !ok {
				return false
			}
		}
		n.handleAdd(trid, strings.ToUpper(args[1]), args[2], args[3], groupID)

	case "REM":
		if n.user == nil || len(args) < 3 {
			return false
		}
		groupID := -1
		if n.dialect >= 7 && strings.ToUpper(args[1]) == "FL" && len(args) >= 4 {
			var ok bool
			groupID, ok = parseGroupID(args[3])
			if !ok {
				return false
			}
		}
		n.handleRemove(trid, strings.ToUpper(args[1]), args[2], groupID)

	case "LSG":
		if n.user == nil || n.dialect < 7 {
			return false
		}
		n.sendGroups(trid)

	case "ADG":
		if n.user == nil || n.dialect < 7 || len(args) < 2 {
			return false
		}
		n.handleAddGroup(trid, args[1])

	case "REG":
		if n.user == nil || n.dialect < 7 || len(args) < 3 {
			return false
		}
		groupID, ok := parseGroupID(args[1])
		if !ok {
			return false
		}
		n.handleRenameGroup(trid, groupID, args[2])

	case "RMG":
		if n.user == nil || n.dialect < 7 || len(args) < 2 {
			return false
		}
		groupID, ok := parseGroupID(args[1])
		if !ok {
			return false
		}
		n.handleRemoveGroup(trid, groupID)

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
		capabilities := "0"
		msnobj := ""
		if n.dialect >= 8 {
			if len(args) < 3 {
				return false
			}
			capabilities = args[2]
			if _, err := strconv.ParseUint(capabilities, 10, 32); err != nil {
				return false
			}
		}
		hasMSNObj := n.dialect >= 9 && len(args) >= 4
		if hasMSNObj {
			msnobj = args[3]
		} else {
			_, _, msnobj = n.presenceDetails()
		}
		first := n.currentStatus() == ""
		n.setPresence(status, capabilities, msnobj)
		response := []string{trid, status}
		if n.dialect >= 8 {
			response = append(response, capabilities)
		}
		if hasMSNObj {
			response = append(response, msnobj)
		}
		n.send("CHG", response...)
		if first {
			n.server.hub.sendInitialPresence(n, trid)
			if n.dialect >= 6 {
				n.sendChallenge()
			}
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
	if len(args) < 2 {
		n.send("911", trid)
		return false
	}
	authType := strings.ToUpper(args[0])
	if (authType == "MD5" && n.dialect >= 8) || (authType == "TWN" && n.dialect < 8) || (authType != "MD5" && authType != "TWN") {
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
		if authType == "TWN" {
			n.send("USR", trid, "TWN", "S", "ct=1,rver=1,wp=FS_40SEC_0_COMPACT,lc=1,id=1")
			return true
		}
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
		var user *User
		var err error
		if authType == "TWN" {
			user, err = n.server.store.AuthenticateToken(n.pendingEmail, passportTicket(args[2]))
		} else {
			user, err = n.server.store.Authenticate(n.pendingEmail, args[2])
		}
		if err != nil {
			n.send("911", trid)
			return false
		}
		return n.completeLogin(trid, user)
	default:
		n.send("911", trid)
		return false
	}
}

func passportTicket(text string) string {
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '&' }) {
		if strings.HasPrefix(part, "t=") {
			return part[2:]
		}
	}
	return text
}

func (n *notificationSession) completeLogin(trid string, user *User) bool {
	n.user = user
	n.pendingEmail = ""
	closeSupersededNotifications(n.server.hub.replaceNotification(n))
	n.registered = true
	response := []string{trid, "OK", user.Email}
	if n.dialect < 10 {
		response = append(response, user.DisplayName)
	}
	if n.dialect >= 6 {
		response = append(response, "1")
	}
	if n.dialect >= 8 {
		response = append(response, "0")
	}
	n.send("USR", response...)
	n.sendProfile()
	return true
}

func (n *notificationSession) sendProfile() {
	payload := []byte(fmt.Sprintf(
		"MIME-Version: 1.0\r\nContent-Type: text/x-msmsgsprofile; charset=UTF-8\r\nLoginTime: %d\r\nEmailEnabled: 0\r\nMemberIdHigh: 0\r\nMemberIdLow: %d\r\nlang_preference: 1033\r\npreferredEmail:\r\ncountry:\r\nPostalCode:\r\nGender:\r\nKid: 0\r\nAge:\r\nBDayPre:\r\nBirthday:\r\nWallet:\r\nFlags: 0\r\nsid: 507\r\nMSPAuth:\r\nClientIP: \r\nClientPort: \r\nABCHMigrated: 0\r\nMPOPEnabled: 0\r\n\r\n",
		time.Now().Unix(), n.user.ID,
	))
	n.sendPayload("MSG", []string{"Hotmail", "Hotmail"}, payload)
}

func clientVersionInfo(dialect int) (latest, minimum, downloadURL string) {
	switch {
	case dialect >= 8:
		return "6.2.0205", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/6.2/win98me/en-us/mmssetup.exe"
	case dialect >= 7:
		return "4.6.0083", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/4.6/win98me/en-us/mmssetup.exe"
	case dialect >= 5:
		return "3.6.0039", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/3.0/Win98me/EN-US/mmssetup.exe"
	default:
		return "2.2.1053", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/2.0/Win98/EN-US/mmssetup.exe"
	}
}

func (n *notificationSession) sendChallenge() bool {
	challenge, err := randomChallenge()
	if err != nil {
		return false
	}
	n.challenge = challenge
	n.send("CHL", "0", challenge)
	return true
}

func randomChallenge() (string, error) {
	var b strings.Builder
	for b.Len() < 20 {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('0' + n.Int64()))
	}
	return b.String(), nil
}

var msnp6ChallengeKeys = map[string]string{
	"msmsgs@msnmsgr.com": "Q1P7W2E4J9R8U3S5",
	"PROD0038W!61ZTF9":   "VT6PX?UQTM4WM%YR",
	"PROD0058#7IL2{QD":   "QHDCY@7R1TB6W?5B",
	"PROD0061VRRZH@4F":   "JXQ6J@TUOGYV@N0M",
	"PROD00504RLUG%WL":   "I2EBK%PYNLZL5_J4",
	"PROD0076ENE8*@AW":   "CEQJ8}OE0!WTSWII",
}

func (n *notificationSession) handleQRY(trid, publicKey string, payload []byte) bool {
	privateKey, ok := msnp6ChallengeKeys[publicKey]
	expected := ""
	if ok && n.challenge != "" {
		expected = LegacyMD5(n.challenge, privateKey)
	}
	provided := strings.ToLower(string(payload))
	if expected == "" || len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		n.send("540", trid)
		return false
	}
	n.challenge = ""
	n.send("QRY", trid)
	return true
}

func (n *notificationSession) handleSYN(trid string) {
	user, err := n.server.store.GetUser(n.user.Email)
	if err != nil {
		return
	}
	n.user = user
	if n.dialect >= 8 {
		n.sendMSNP8Sync(trid, user)
		return
	}
	n.send("SYN", trid, fmt.Sprint(user.Revision))
	n.send("GTC", trid, fmt.Sprint(user.Revision), user.GTC)
	n.send("BLP", trid, fmt.Sprint(user.Revision), user.BLP)
	if n.dialect >= 5 {
		n.sendOwnProperties(trid, user.Revision)
	}
	if n.dialect >= 7 {
		n.sendGroups(trid)
	}
	for _, list := range []string{"FL", "AL", "BL", "RL"} {
		n.sendList(trid, list)
	}
}

func contactListMask(contact Contact) int {
	mask := 0
	if contact.Forward {
		mask |= 1
	}
	if contact.Allow {
		mask |= 2
	}
	if contact.Block {
		mask |= 4
	}
	if contact.Reverse {
		mask |= 8
	}
	return mask
}

func (n *notificationSession) sendMSNP8Sync(trid string, user *User) {
	contacts, err := n.server.store.CombinedContacts(user.Email)
	if err != nil {
		return
	}
	groups, err := n.server.store.Groups(user.Email)
	if err != nil {
		return
	}
	n.send("SYN", trid, fmt.Sprint(user.Revision), fmt.Sprint(len(contacts)), fmt.Sprint(len(groups)))
	n.send("GTC", user.GTC)
	n.send("BLP", user.BLP)
	properties, err := n.server.store.UserProperties(user.Email)
	if err == nil {
		for _, key := range []string{"PHH", "PHW", "PHM", "MOB", "MBE"} {
			if value := properties[key]; value != "" {
				n.send("PRP", key, value)
			}
		}
	}
	for _, group := range groups {
		n.send("LSG", fmt.Sprint(group.ID), group.Name, fmt.Sprint(group.Order))
	}
	for _, contact := range contacts {
		displayName := contact.DisplayName
		if displayName == "" {
			displayName = contact.Email
		}
		lstArgs := []string{contact.Email, displayName, fmt.Sprint(contactListMask(contact))}
		if contact.Forward {
			lstArgs = append(lstArgs, n.contactGroupList(contact.Email))
		}
		n.send("LST", lstArgs...)
		if contact.Forward {
			n.sendMSNP8ContactProperties(contact.Email)
		}
	}
}

func (n *notificationSession) sendMSNP8ContactProperties(email string) {
	allowed, err := n.server.store.AllowsContact(email, n.user.Email)
	if err != nil || !allowed {
		return
	}
	properties, err := n.server.store.UserProperties(email)
	if err != nil {
		return
	}
	for _, key := range []string{"PHH", "PHM", "PHW", "MOB"} {
		if value := properties[key]; value != "" {
			n.send("BPR", key, value)
		}
	}
}

func (n *notificationSession) handlePRP(trid, key, value string) bool {
	if len(key) > 3 {
		return false
	}
	valid := map[string]bool{"PHH": true, "PHW": true, "PHM": true, "MOB": true, "MBE": true}
	if !valid[key] {
		n.send("715", trid)
		return true
	}
	if strings.HasPrefix(key, "PH") && len(value) > 95 {
		return false
	}
	if (key == "MOB" || key == "MBE") && value != "" && value != "Y" && value != "N" {
		n.send("715", trid)
		return true
	}
	revision, err := n.server.store.SetUserProperty(n.user.Email, key, value)
	if err != nil {
		n.send("715", trid)
		return true
	}
	n.user.Revision = revision
	response := []string{trid, fmt.Sprint(revision), key}
	if value != "" {
		response = append(response, value)
	}
	n.send("PRP", response...)
	n.server.hub.broadcastProperty(n.user.Email, key, value, revision)
	return true
}

func (n *notificationSession) sendOwnProperties(trid string, revision int) {
	properties, err := n.server.store.UserProperties(n.user.Email)
	if err != nil {
		return
	}
	for _, key := range []string{"PHH", "PHW", "PHM", "MOB", "MBE"} {
		value := properties[key]
		if (key == "MOB" || key == "MBE") && value == "" {
			value = "N"
		}
		args := []string{"PRP", trid, fmt.Sprint(revision), key}
		if value != "" {
			args = append(args, value)
		}
		n.send(args[0], args[1:]...)
	}
}

func (n *notificationSession) sendContactProperties(email string, revision int) {
	allowed, err := n.server.store.AllowsContact(email, n.user.Email)
	if err != nil || !allowed {
		return
	}
	properties, err := n.server.store.UserProperties(email)
	if err != nil {
		return
	}
	for _, key := range []string{"PHH", "PHM", "PHW", "MOB"} {
		value := properties[key]
		if key == "MOB" && value == "" {
			value = "N"
		}
		args := []string{fmt.Sprint(revision), NormalizeEmail(email), key}
		if value != "" {
			args = append(args, value)
		}
		n.send("BPR", args...)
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
		response := []string{trid, list, fmt.Sprint(user.Revision), fmt.Sprint(i + 1), fmt.Sprint(len(contacts)), contact.Email, contact.DisplayName}
		if n.dialect >= 7 && list == "FL" {
			response = append(response, n.contactGroupList(contact.Email))
		}
		n.send("LST", response...)
		if n.dialect >= 5 && list == "FL" {
			n.sendContactProperties(contact.Email, user.Revision)
		}
	}
}

func parseGroupID(text string) (int, bool) {
	id, err := strconv.Atoi(text)
	return id, err == nil && id >= 0 && id <= 29
}

func (n *notificationSession) contactGroupList(email string) string {
	groups, err := n.server.store.ContactGroups(n.user.Email, email)
	if err != nil || len(groups) == 0 {
		return "0"
	}
	parts := make([]string, len(groups))
	for i, id := range groups {
		parts[i] = fmt.Sprint(id)
	}
	return strings.Join(parts, ",")
}

func (n *notificationSession) sendGroups(trid string) {
	groups, err := n.server.store.Groups(n.user.Email)
	if err != nil {
		return
	}
	user, err := n.server.store.GetUser(n.user.Email)
	if err != nil {
		return
	}
	for i, group := range groups {
		n.send("LSG", trid, fmt.Sprint(user.Revision), fmt.Sprint(i+1), fmt.Sprint(len(groups)), fmt.Sprint(group.ID), group.Name, fmt.Sprint(group.Order))
	}
}

func (n *notificationSession) handleAddGroup(trid, name string) {
	group, revision, err := n.server.store.AddGroup(n.user.Email, name)
	if err != nil {
		switch err {
		case ErrGroupLimit:
			n.send("223", trid)
		case ErrGroupExists:
			n.send("228", trid)
		case ErrGroupNameTooLong:
			n.send("229", trid)
		default:
			n.send("201", trid)
		}
		return
	}
	n.user.Revision = revision
	n.send("ADG", trid, fmt.Sprint(revision), name, fmt.Sprint(group.ID), "0")
}

func (n *notificationSession) handleRenameGroup(trid string, groupID int, name string) {
	revision, err := n.server.store.RenameGroup(n.user.Email, groupID, name)
	if err != nil {
		switch err {
		case ErrGroupNotFound:
			n.send("224", trid)
		case ErrGroupExists:
			n.send("228", trid)
		case ErrGroupNameTooLong:
			n.send("229", trid)
		default:
			n.send("201", trid)
		}
		return
	}
	n.user.Revision = revision
	n.send("REG", trid, fmt.Sprint(revision), fmt.Sprint(groupID), name, "0")
}

func (n *notificationSession) handleRemoveGroup(trid string, groupID int) {
	removal, err := n.server.store.RemoveGroup(n.user.Email, groupID)
	if err != nil {
		switch err {
		case ErrCannotRemoveOtherGroup:
			n.send("230", trid)
		case ErrGroupNotFound:
			n.send("224", trid)
		default:
			n.send("201", trid)
		}
		return
	}
	n.user.Revision = removal.Revision
	n.send("RMG", trid, fmt.Sprint(removal.Revision), fmt.Sprint(groupID))
	for _, removed := range removal.RemovedContacts {
		for _, reverse := range n.server.hub.notificationSessions(removed.Email) {
			reverse.send("REM", "0", "RL", fmt.Sprint(removed.ReverseRevision), n.user.Email)
		}
	}
}

func (n *notificationSession) handleAdd(trid, list, targetEmail, displayName string, groupID int) {
	if list == "RL" {
		return
	}
	wasAllowed, beforeErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
	var mutation *ContactMutation
	var err error
	if list == "FL" && groupID >= 0 {
		mutation, err = n.server.store.AddContactToGroup(n.user.Email, targetEmail, displayName, groupID)
	} else {
		mutation, err = n.server.store.AddContact(n.user.Email, list, targetEmail, displayName)
	}
	if err != nil {
		switch err {
		case ErrUserNotFound:
			n.send("205", trid)
		case ErrContactExists:
			n.send("215", trid)
		case ErrConflictingLists:
			n.send("219", trid)
		case ErrGroupNotFound:
			n.send("224", trid)
		default:
			n.send("201", trid)
		}
		return
	}
	n.user.Revision = mutation.Revision
	response := []string{trid, list, fmt.Sprint(mutation.Revision), NormalizeEmail(targetEmail), displayName}
	if groupID >= 0 {
		response = append(response, fmt.Sprint(groupID))
	}
	n.send("ADD", response...)
	if list == "FL" {
		if mutation.ForwardAdded {
			n.server.hub.sendContactPresence(n, trid, targetEmail)
			for _, reverse := range n.server.hub.notificationSessions(targetEmail) {
				reverse.send("ADD", "0", "RL", fmt.Sprint(mutation.ReverseRevision), n.user.Email, n.user.DisplayName)
			}
		}
	} else {
		allowed, afterErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
		if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
			n.server.hub.notifyPrivacyPresence(n.user.Email, targetEmail, allowed)
		}
	}
}

func (n *notificationSession) handleRemove(trid, list, targetEmail string, groupID int) {
	if list == "RL" {
		return
	}
	wasAllowed, beforeErr := n.server.store.AllowsContact(n.user.Email, targetEmail)
	var mutation *ContactMutation
	var err error
	if list == "FL" && groupID >= 0 {
		var revision int
		revision, err = n.server.store.RemoveContactFromGroup(n.user.Email, targetEmail, groupID)
		mutation = &ContactMutation{Revision: revision}
	} else {
		mutation, err = n.server.store.RemoveContact(n.user.Email, list, targetEmail)
	}
	if err != nil {
		switch err {
		case ErrContactMissing:
			n.send("216", trid)
		case ErrGroupNotFound:
			n.send("224", trid)
		case ErrContactNotInGroup:
			n.send("225", trid)
		default:
			n.send("205", trid)
		}
		return
	}
	n.user.Revision = mutation.Revision
	response := []string{trid, list, fmt.Sprint(mutation.Revision), NormalizeEmail(targetEmail)}
	if groupID >= 0 {
		response = append(response, fmt.Sprint(groupID))
	}
	n.send("REM", response...)
	if list == "FL" && groupID < 0 {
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
