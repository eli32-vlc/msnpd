package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	server               *Server
	conn                 *wireConn
	dialect              int
	user                 *User
	pendingEmail         string
	registered           bool
	challenge            string
	rpsChallenge         string
	authToken            string
	machineGUID          string
	circleAuthenticated  bool
	notificationOrder    uint64
	msnp24Version        int
	msnp24Registration   string
	msnp24Context        string
	msnp24Hotmail        bool
	msnp24ThreadsEnabled bool
	xfrCount             int
	chatEnabled          atomic.Bool

	statusMu               sync.RWMutex
	status                 string
	capabilities           string
	msnobj                 string
	msnobjSet              bool
	endpointCapabilities   string
	endpointPECapabilities string
	endpointPEVersion      string
	endpointPEVersionSet   bool
	endpointPEType         string
	endpointPETypeSet      bool
	endpointName           string
	endpointNameSet        bool
	endpointIdle           bool
	endpointIdleSet        bool
	endpointClientType     string
	endpointClientTypeSet  bool
	endpointState          string
	endpointStateSet       bool
	serviceSubscriptions   map[string]int
}

func (n *notificationSession) updateServiceSubscription(email string, bits int, add bool) {
	n.statusMu.Lock()
	defer n.statusMu.Unlock()
	if n.serviceSubscriptions == nil {
		n.serviceSubscriptions = make(map[string]int)
	}
	email = NormalizeEmail(email)
	if add {
		n.serviceSubscriptions[email] |= bits
	} else {
		n.serviceSubscriptions[email] &^= bits
	}
	if n.serviceSubscriptions[email] == 0 {
		delete(n.serviceSubscriptions, email)
	}
}

func (n *notificationSession) serviceSubscribed(email string) bool {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	return n.serviceSubscriptions[NormalizeEmail(email)]&mlForward != 0
}

func (n *notificationSession) setStatus(status string) {
	n.setPresence(status, "0", "")
}

func (n *notificationSession) setPresence(status, capabilities, msnobj string, objectSet ...bool) {
	n.statusMu.Lock()
	n.status = status
	n.capabilities = capabilities
	n.endpointCapabilities = capabilities
	n.msnobj = msnobj
	if len(objectSet) != 0 {
		n.msnobjSet = objectSet[0]
	}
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

func (n *notificationSession) presenceObjectSet() bool {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	return n.msnobjSet
}

func (s *Server) serveNotification(c *wireConn) {
	ns := &notificationSession{server: s, conn: c}
	ns.chatEnabled.Store(true)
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

func (n *notificationSession) sendPayload(command string, args []string, payload []byte) error {
	if command == "MSG" || command == "SDG" || command == "UUM" {
		n.server.countMessageSent()
	}
	if err := n.conn.sendPayload(command, args, payload); err != nil {
		n.conn.close()
		return err
	}
	return nil
}

func (n *notificationSession) handleMessage(command string, args []string, payload []byte) bool {
	if command == "PNG" {
		if n.dialect == 24 {
			if len(args) != 2 || args[1] != "CON" {
				return false
			}
			return n.sendPayload("PNG", []string{args[0], "CON"}, msnp24Payload(nil, "")) == nil
		}
		if n.dialect >= 9 {
			n.send("QNG", "60")
		} else {
			n.send("QNG")
		}
		return true
	}
	if len(args) == 0 {
		return false
	}
	trid := args[0]

	switch command {
	case "CNT":
		return n.handleCNT(trid, args[1:], payload)
	case "ATH":
		return n.handleATH(trid, args[1:], payload)
	case "BND":
		return n.handleBND(trid, args[1:], payload)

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

	case "CVR", "CVQ":
		n.xfrCount = xfrCountFromCVRArgs(args[1:])
		latest, minimum, downloadURL, infoURL := clientVersionInfoForCVR(n.dialect, args)
		n.send(command, trid, latest, latest, minimum, downloadURL, infoURL)

	case "USR":
		return n.handleUSR(trid, args[1:])

	case "FND":
		if n.user == nil || len(args) < 2 {
			return false
		}
		n.send("502", trid)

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
		if n.user == nil || n.dialect < 5 || len(args) < 2 {
			return false
		}
		if n.dialect >= 9 {
			n.send("715", trid)
			return true
		}
		n.handleMobilePage(trid, args[1], "1", payload, false)

	case "PGD":
		if n.user == nil || n.dialect < 9 || len(args) < 3 {
			return false
		}
		deviceType, err := strconv.Atoi(args[2])
		if err != nil {
			return false
		}
		if deviceType != 1 && deviceType != 2 {
			n.send("201", trid)
			return true
		}
		n.handleMobilePage(trid, args[1], args[2], payload, n.dialect >= 11)

	case "IMS":
		if n.user == nil || n.dialect < 3 || len(args) < 2 {
			return false
		}
		mode := strings.ToUpper(args[1])
		if mode != "ON" && mode != "OFF" {
			return false
		}
		n.chatEnabled.Store(mode == "ON")
		n.send("IMS", trid, "0", mode)

	case "GSB":
		if n.user == nil || n.dialect < 11 {
			return false
		}
		n.send("SBS", trid, "null")

	case "URL":
		if n.user == nil || len(args) < 2 {
			return false
		}
		n.handleServiceURL(trid, args[1:])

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
		if n.user == nil || n.dialect >= 13 || len(args) < 2 || (n.dialect >= 10 && len(args) < 3) {
			return false
		}
		n.handleSYN(trid)

	case "GTC", "BLP":
		if n.user == nil || len(args) < 2 || (command == "GTC" && n.dialect >= 13) {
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
		if n.dialect >= 10 {
			n.send(command, trid, strings.ToUpper(args[1]))
		} else {
			n.send(command, trid, fmt.Sprint(revision), strings.ToUpper(args[1]))
		}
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
		if n.user == nil || n.dialect >= 10 || len(args) < 4 {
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

	case "ADC":
		if n.user == nil || n.dialect < 10 || n.dialect >= 13 || len(args) < 3 {
			return false
		}
		if !n.handleADC(trid, args[1:]) {
			return false
		}

	case "REM":
		if n.user == nil || n.dialect >= 13 || len(args) < 3 {
			return false
		}
		list := strings.ToUpper(args[1])
		targetEmail := NormalizeEmail(args[2])
		if n.dialect >= 10 && list == "FL" {
			var err error
			targetEmail, err = n.contactEmailForWire(args[2], true)
			if err != nil {
				n.send("216", trid)
				return true
			}
		}
		groupID := -1
		if n.dialect >= 7 && list == "FL" && len(args) >= 4 {
			var ok bool
			groupID, ok = n.groupIDForWire(args[3])
			if !ok {
				if n.dialect >= 10 {
					n.send("224", trid)
					return true
				}
				return false
			}
		}
		n.handleRemove(trid, list, targetEmail, groupID)

	case "LSG":
		if n.user == nil || n.dialect < 7 {
			return false
		}
		n.sendGroups(trid)

	case "ADG":
		if n.user == nil || n.dialect < 7 || n.dialect >= 13 || len(args) < 2 {
			return false
		}
		n.handleAddGroup(trid, args[1])

	case "REG":
		if n.user == nil || n.dialect < 7 || n.dialect >= 13 || len(args) < 3 {
			return false
		}
		groupID, ok := n.groupIDForWire(args[1])
		if !ok {
			return false
		}
		n.handleRenameGroup(trid, groupID, args[2])

	case "RMG":
		if n.user == nil || n.dialect < 7 || n.dialect >= 13 || len(args) < 2 {
			return false
		}
		groupID, ok := n.groupIDForWire(args[1])
		if !ok {
			return false
		}
		n.handleRemoveGroup(trid, groupID)

	case "REA":
		if n.user == nil || n.dialect >= 10 || len(args) < 3 {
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
			if n.dialect >= 16 {
				if !validCapabilities(capabilities) {
					return false
				}
				capabilities = normalizeCapabilities(capabilities)
			} else if _, err := strconv.ParseUint(capabilities, 10, 32); err != nil {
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
		n.setPresence(status, capabilities, msnobj, hasMSNObj)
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
			n.sendInitialOIMMetadata()
			if n.dialect >= 6 && n.dialect < 11 {
				n.sendChallenge()
			}
		}
		n.server.hub.broadcastPresence(n.user.Email)

	case "SBP":
		if n.user == nil || n.dialect < 10 || n.dialect >= 13 || len(args) < 4 {
			return false
		}
		n.handleSBP(trid, args[1:])

	case "UUX":
		if n.user == nil || n.dialect < 11 {
			return false
		}
		if !n.handleUUX(trid, payload) {
			return false
		}

	case "GCF":
		if n.user == nil || n.dialect < 11 || n.dialect >= 13 || len(args) < 2 || args[1] != "Shields.xml" {
			return false
		}
		n.sendPayload("GCF", []string{trid, args[1]}, []byte(shieldsConfig))

	case "LKP":
		if n.user == nil || n.dialect < 12 || len(args) < 2 {
			return false
		}
		n.handleLKP(trid, args[1])

	case "ADL", "RML":
		if n.user == nil || n.dialect < 13 || len(payload) == 0 {
			return false
		}
		n.handleMembershipPayload(trid, command, payload)

	case "UUN":
		if n.user == nil || n.dialect < 13 || len(args) < 3 {
			return false
		}
		n.handleUUN(trid, args[1], args[2], payload)

	case "FQY":
		if n.user == nil || n.dialect < 14 || len(payload) == 0 {
			return false
		}
		return n.handleFQY(trid, payload)

	case "VAS":
		if n.user == nil || n.dialect < 16 || len(args) < 4 {
			return false
		}
		return n.handleVAS(trid, args[1], args[2], args[3], payload)

	case "UUM":
		if n.user == nil || n.dialect < 14 || len(args) < 4 {
			return false
		}
		return n.handleUUM(trid, args[1], args[2], args[3], payload)

	case "PUT":
		if n.dialect == 24 {
			return n.handleMSNP24PUT(trid, args[1:], payload)
		}
		if n.user == nil || n.dialect < 18 || len(payload) == 0 {
			return false
		}
		n.handlePUT(trid, payload)

	case "GET":
		if n.dialect != 24 {
			return false
		}
		return n.handleMSNP24GET(trid, args[1:], payload)

	case "SDG":
		if n.dialect == 24 {
			return n.handleMSNP24SDG(trid, args[1:], payload)
		}
		if n.user == nil || n.dialect < 18 || len(payload) == 0 {
			return false
		}
		n.handleSDG(trid, payload)

	case "DEL":
		if n.user == nil || len(payload) == 0 {
			return false
		}
		if n.dialect == 24 {
			if len(args) != 2 || args[1] != `MSGR\THREAD` {
				return false
			}
			headers, body := msnp24SplitPayload(payload)
			if !n.validMSNP24Registration(headers) {
				return false
			}
			root, err := parseXMLTree(body)
			if err != nil || root == nil {
				return false
			}
			return n.handleMSNP24ThreadDEL(trid, root)
		}
		n.handleDEL(trid, payload)

	case "FSL":
		if n.user == nil || n.dialect < 21 || len(args) < 3 {
			return false
		}
		n.send("FSL", trid)

	case "RFS":
		return false

	case "XFR":
		if n.user == nil || len(args) < 2 {
			return false
		}
		serverType := strings.ToUpper(args[1])
		if serverType == "NS" {
			address := n.server.publicServiceAddrWithOverride("notification", n.server.cfg.NotificationAddr, n.server.cfg.NotificationPublicAddr)
			transferType := "U"
			if _, gateway := n.conn.conn.(*gatewayConn); gateway {
				address = n.server.publicServiceAddr("httpauth", n.server.cfg.HTTPAuthAddr)
				transferType = "G"
			}
			xfrArgs := []string{trid, "NS", address}
			if n.dialect >= 21 {
				count := n.xfrCount
				if count == 0 {
					count = 1
				}
				xfrArgs = append(xfrArgs, transferType, "D", xfrCountCookie(count+1))
			} else if n.dialect >= 13 {
				xfrArgs = append(xfrArgs, transferType, "D")
			} else if n.dialect >= 7 {
				xfrArgs = append(xfrArgs, "0", n.server.publicServiceAddrWithOverride("dispatch", n.server.cfg.DispatchAddr, n.server.cfg.DispatchPublicAddr))
			} else if n.dialect >= 3 {
				xfrArgs = append(xfrArgs, "0")
			}
			n.send("XFR", xfrArgs...)
			return false
		}
		if serverType != "SB" {
			return false
		}
		status := n.currentStatus()
		if status == "" || status == "FLN" || (status == "HDN" && n.dialect < 13) {
			n.send("913", trid)
			return true
		}
		_, token, err := n.server.hub.createChat(n.user.Email)
		if err != nil {
			n.send("500", trid)
			return true
		}
		xfrArgs := []string{trid, "SB", n.server.publicServiceAddrWithOverride("switchboard", n.server.cfg.SwitchboardAddr, n.server.cfg.SwitchboardPublicAddr), "CKI", token}
		if n.dialect >= 13 {
			xfrArgs = append(xfrArgs, "U", "messenger.msn.com")
		}
		if n.dialect >= 14 {
			xfrArgs = append(xfrArgs, "1")
		}
		n.send("XFR", xfrArgs...)

	case "OUT":
		return false
	}
	return true
}

// sendMPOPTransfer reconstructs the server-initiated MSNP16+ endpoint
// transfer: "XFR 0 NS <addr> M D <hop-cookie>". The wire format itself is
// documented (msnp-sharp parses exactly this shape); when the official
// server chose to send it is not, so msnpd uses it to make room for a new
// endpoint when the MPOP endpoint limit is reached instead of dropping the
// new sign-in. The transfer targets this same server — multi-node farms
// are out of scope — and the hop-count cookie increments on each hop so a
// client caught in a transfer loop eventually stops retrying.
func (n *notificationSession) sendMPOPTransfer() {
	if n.dialect < 16 {
		return
	}
	address := n.server.publicServiceAddrWithOverride("notification", n.server.cfg.NotificationAddr, n.server.cfg.NotificationPublicAddr)
	if _, gateway := n.conn.conn.(*gatewayConn); gateway {
		address = n.server.publicServiceAddr("httpauth", n.server.cfg.HTTPAuthAddr)
	}
	count := n.xfrCount
	if count == 0 {
		count = 1
	}
	args := []string{"0", "NS", address, "M", "D", xfrCountCookie(count + 1)}
	n.send("XFR", args...)
	n.conn.close()
}

func (n *notificationSession) handleUSR(trid string, args []string) bool {
	if len(args) < 2 {
		n.send("911", trid)
		return false
	}
	authType := strings.ToUpper(args[0])
	validAuthType := (authType == "CTP" && n.dialect == 2) || (authType == "MD5" && n.dialect < 8) || (authType == "TWN" && n.dialect >= 8 && n.dialect < 15) || (authType == "SSO" && n.dialect >= 15) || (authType == "SHA" && n.dialect >= 18) || (authType == "WEB" && n.dialect >= 16)
	if !validAuthType {
		n.send("911", trid)
		return false
	}
	if authType == "WEB" {
		if len(args) != 2 || n.user != nil {
			n.send("911", trid)
			return false
		}
		machineGUID, ok := normalizeMachineGUID(args[1])
		if !ok {
			n.send("911", trid)
			return false
		}
		user, token, err := n.authenticateGatewayWeb()
		if err != nil {
			n.send("911", trid)
			return false
		}
		n.machineGUID = machineGUID
		n.authToken = token
		return n.completeLogin(trid, user)
	}
	stage := strings.ToUpper(args[1])
	if authType == "CTP" {
		if stage != "I" || len(args) < 4 {
			n.send("911", trid)
			return false
		}
		user, err := n.server.store.AuthenticatePassword(NormalizeEmail(args[2]), args[3])
		if err != nil {
			n.send("911", trid)
			return false
		}
		return n.completeLogin(trid, user)
	}
	if authType == "SHA" && stage != "A" {
		n.send("911", trid)
		return false
	}
	switch stage {
	case "A":
		if authType != "SHA" || n.user == nil || len(args) < 3 {
			n.send("911", trid)
			return false
		}
		key, err := n.server.circleTicketKey()
		if err != nil || !validateSignedCircleTicket(args[2], n.user.Email, &key.PublicKey) {
			n.send("911", trid)
			return true
		}
		n.circleAuthenticated = true
		n.send("USR", trid, "OK", n.user.Email, "1", "0")
		n.sendCircleBootstraps()
		return true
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
			if n.dialect >= 13 {
				n.sendPayload("GCF", []string{"0"}, []byte(msnp13Policies))
			}
			n.send("USR", trid, "TWN", "S", tweenerChallenge())
			return true
		}
		if authType == "SSO" {
			challenge, err := newRPSChallenge()
			if err != nil {
				return false
			}
			n.rpsChallenge = challenge
			if n.dialect >= 13 {
				n.sendPayload("GCF", []string{"0"}, []byte(msnp13Policies))
			}
			policy := "MBI_KEY_OLD"
			if n.dialect >= 21 {
				policy = "MBI_KEY"
			}
			n.send("USR", trid, "SSO", "S", policy, challenge)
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
			ticket := passportTicket(args[2])
			user, err = n.server.store.AuthenticateToken(n.pendingEmail, ticket)
			if err == nil {
				n.authToken = ticket
			}
		} else if authType == "SSO" {
			ticket := passportTicket(args[2])
			var binarySecret string
			user, binarySecret, err = n.server.store.AuthenticateTokenWithSecret(n.pendingEmail, ticket, tokenDomainMessengerClear)
			challenge := n.rpsChallenge
			n.rpsChallenge = ""
			if err == nil && binarySecret != "" && (len(args) < 4 || challenge == "" || !validateRPSResponse(challenge, binarySecret, args[3])) {
				err = errors.New("invalid RPS response")
			}
			if err == nil && n.dialect >= 16 {
				if len(args) < 5 {
					err = errors.New("missing endpoint ID")
				} else if machineGUID, ok := normalizeMachineGUID(args[4]); !ok {
					err = errors.New("invalid endpoint ID")
				} else {
					n.machineGUID = machineGUID
				}
			}
			if err == nil {
				n.authToken, err = n.server.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainMessenger, "")
			}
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
	ticket := text
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '&' }) {
		if strings.HasPrefix(part, "t=") {
			ticket = part[2:]
			break
		}
	}
	if index := strings.Index(ticket, rst2CompactTokenSuffix); index > 0 {
		return ticket[:index]
	}
	if len(ticket) > authTokenLength {
		return ticket[:authTokenLength]
	}
	return ticket
}

func (n *notificationSession) registerAuthenticatedUser(user *User) bool {
	if user == nil || !markGatewayAuthenticated(n.conn) {
		return false
	}
	n.user = user
	n.pendingEmail = ""
	if n.dialect >= 16 && n.machineGUID != "" && n.server.mpopEnabledForUser(user.Email) {
		if n.server.cfg.MPOPOverflowTransfer {
			for _, victim := range n.server.hub.evictMPOPOverflowVictim(n, n.server.cfg.MPOPEndpointLimit) {
				victim.sendMPOPTransfer()
			}
		}
		superseded, allowed := n.server.hub.registerMPOPNotificationLimited(n, n.server.cfg.MPOPEndpointLimit)
		if !allowed {
			n.send("OUT", "TME")
			n.conn.close()
			return false
		}
		closeSupersededNotifications(superseded)
	} else {
		closeSupersededNotifications(n.server.hub.replaceNotification(n))
	}
	if n.dialect >= 11 {
		n.server.hydrateStorageProfilePresence(user.Email)
	}
	n.registered = true
	return true
}

func (n *notificationSession) completeLogin(trid string, user *User) bool {
	if !n.registerAuthenticatedUser(user) {
		return false
	}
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
	if n.dialect >= 21 {
		n.sendChallenge()
		n.sendMSNP21ProfileNotification()
	} else if n.dialect >= 11 {
		n.send("SBS", "0", "null")
	}
	n.sendProfile()
	if n.dialect >= 16 && n.dialect < 21 {
		n.sendPayload("UBX", ubxArgs(user.Email, n.dialect), []byte{})
	}
	return true
}

func (s *Server) hydrateStorageProfilePresence(email string) {
	if s.hub == nil || len(s.hub.userUUXPayload(email)) != 0 {
		return
	}
	profile, err := s.store.EnsureStorageProfile(email)
	if err != nil || profile.PersonalStatus == "" {
		return
	}
	s.hub.setUserUUX(email, replaceDataPayloadPSM(nil, profile.PersonalStatus))
}

const mspAuthTicketSuffix = rst2CompactTokenSuffix + "&p="

func passportMemberIDs(email string) (int32, int32) {
	compact := strings.ReplaceAll(userUUID(email), "-", "")
	raw, err := hex.DecodeString(compact)
	if err != nil || len(raw) != 16 {
		return 1, 1
	}
	high := int32(binary.BigEndian.Uint32(raw[0:4]))
	low := int32(binary.BigEndian.Uint32(raw[12:16]))
	if high == 0 {
		high = 1
	}
	if low == 0 {
		low = 1
	}
	return high, low
}

func clientEndpointProfileFields(conn net.Conn) (string, string) {
	if conn == nil {
		return "", ""
	}
	address, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return "", ""
	}
	port := uint16(address.Port)
	swapped := port<<8 | port>>8
	return address.IP.String(), strconv.Itoa(int(swapped))
}

func (n *notificationSession) sendProfile() {
	abchMigrated := "0"
	nickname := ""
	if n.dialect >= 10 {
		abchMigrated = "1"
		nickname = "Nickname: " + n.user.DisplayName + "\r\n"
	}
	mspAuth := ""
	if n.authToken != "" {
		mspAuth = n.authToken + mspAuthTicketSuffix
	}
	memberHigh, memberLow := passportMemberIDs(n.user.Email)
	clientIP, clientPort := clientEndpointProfileFields(n.conn.conn)
	payload := []byte(fmt.Sprintf(
		"MIME-Version: 1.0\r\nContent-Type: text/x-msmsgsprofile; charset=UTF-8\r\nLoginTime: %d\r\nEmailEnabled: 0\r\nMemberIdHigh: %d\r\nMemberIdLow: %d\r\nlang_preference: 1033\r\npreferredEmail:\r\ncountry:\r\nPostalCode:\r\nGender:\r\nKid: 0\r\nAge:\r\nBDayPre:\r\nBirthday:\r\nWallet:\r\nFlags: 536872513\r\nsid: 507\r\nMSPAuth: %s\r\nClientIP: %s\r\nClientPort: %s\r\nABCHMigrated: %s\r\nMPOPEnabled: %d\r\n%s\r\n",
		time.Now().Unix(), memberHigh, memberLow, mspAuth, clientIP, clientPort, abchMigrated, mpopEnabled(n.dialect, n.server.mpopEnabledForUser(n.user.Email)), nickname,
	))
	n.sendPayload("MSG", []string{"Hotmail", "Hotmail"}, payload)
}

func tweenerChallenge() string {
	return fmt.Sprintf("ct=%d,rver=5.5.4177.0,wp=FS_40SEC_0_COMPACT,lc=1033,id=507,ru=http://messenger.msn.com,tw=0,kpp=1,kv=4,ver=2.1.6000.1,rn=1lgjBfIL,tpf=b0735e3a873dfb5e75054465196398e0", time.Now().Unix())
}

func clientVersionInfoForCVR(dialect int, args []string) (latest, minimum, downloadURL, infoURL string) {
	for _, index := range []int{5, 7} {
		if len(args) > index && strings.EqualFold(args[index], "MSGSTRST") {
			latest, _, _, infoURL := clientVersionInfo(dialect)
			path := "3.6"
			platform := "Win98me"
			if dialect < 5 {
				path = "2.1"
				platform = "Win98"
			} else if dialect < 6 {
				path = "3.0"
			}
			return latest, "1.0.0000", "http://download.microsoft.com/download/msnmessenger/patch/" + path + "/" + platform + "/EN-US/msgstrst.dll", infoURL
		}
	}
	latest, minimum, downloadURL, infoURL = clientVersionInfo(dialect)
	if dialect < 22 && len(args) > 6 && args[6] != "" {
		return args[6], args[6], downloadURL, infoURL
	}
	return latest, minimum, downloadURL, infoURL
}

func clientVersionInfo(dialect int) (latest, minimum, downloadURL, infoURL string) {
	switch {
	case dialect >= 22:
		return "1.0.0000", "1.0.0000", "http://msgr.dlservice.microsoft.com", "http://download.live.com/?sku=messenger"
	case dialect >= 19:
		return "15.4.3538.0513", "15.4.3538.0513", "http://msgruser.dlservice.microsoft.com/download/0/9/7/0974F7CD-D082-46FE-922D-806670345793/en/wlsetup-cvr.exe", "http://download.live.com/?sku=messenger"
	case dialect >= 18:
		return "14.0.8089", "14.0.8089", "http://msgruser.dlservice.microsoft.com/download/0/9/7/0974F7CD-D082-46FE-922D-806670345793/en/wlsetup-cvr.exe", "http://download.live.com/?sku=messenger"
	case dialect >= 16:
		return "8.5.1302", "8.1.0178", "http://msgr.dlservice.microsoft.com/download/5/6/4/5646481F-33EF-4B08-AF00-4904F7677B89/EN/Install_WLMessenger.exe", "http://get.live.com"
	case dialect >= 15:
		return "8.1.0178", "7.0.0777", "http://download.microsoft.com/download/1/a/4/1a4feb1a-18e0-423a-b898-f697402e4f7f/Install_Messenger.exe", "http://messenger.msn.com/"
	case dialect >= 13:
		return "8.0.0812", "7.0.0777", "http://msgr.dlservice.microsoft.com/download/9/a/f/9af04d2e-d539-4d98-9216-a598505a1ffd/Install_Messenger.exe", "http://messenger.msn.com/"
	case dialect >= 12:
		return "7.5.0324", "6.2.0208", "http://msgr.dlservice.microsoft.com/download/5/a/8/5a892c0f-5b87-4767-8927-6fe5d8cfc582/Install_MSN_Messenger.exe", "http://messenger.msn.com/"
	case dialect >= 11:
		return "7.0.0816", "7.0.0777", "http://msgr.dlservice.microsoft.com/download/4/b/c/4bc83bb2-18dd-486f-943f-332a9b3e01dc/Install_MSN_Messenger_DL.exe", "http://messenger.msn.com/"
	case dialect >= 10:
		return "6.1.0211", "6.1.0155", "http://download.microsoft.com/download/C/0/6/C06E33C7-E22D-4A06-A4BE-ED0E2F9BF5B9/SetupDl.exe", "http://messenger.msn.com/"
	case dialect >= 8:
		return "6.2.0205", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/6.2/win98me/en-us/mmssetup.exe", "http://messenger.msn.com/"
	case dialect >= 7:
		return "4.6.0083", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/4.6/win98me/en-us/mmssetup.exe", "http://messenger.msn.com/"
	case dialect >= 5:
		return "3.6.0039", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/3.0/Win98me/EN-US/mmssetup.exe", "http://messenger.msn.com/"
	default:
		return "2.2.1053", "1.0.0863", "http://download.microsoft.com/download/msnmessenger/install/2.0/Win98/EN-US/mmssetup.exe", "http://messenger.msn.com/"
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
	"msmsgs@msnmsgr.com":  "Q1P7W2E4J9R8U3S5",
	"macmsgr@msnmsgr.com": "A8J3D5F7L3K2V6F4",
	"PROD0038W!61ZTF9":    "VT6PX?UQTM4WM%YR",
	"PROD0039E3VGM%GB":    "B7WRX$T9S3875{68",
	"PROD00504RLUG%WL":    "I2EBK%PYNLZL5_J4",
	"PROD00517IFH4@RV":    "MYRED!3QTCFWG@9G",
	"PROD0058#7IL2{QD":    "QHDCY@7R1TB6W?5B",
	"PROD0061VRRZH@4F":    "JXQ6J@TUOGYV@N0M",
	"PROD0066X_86JBY8":    "%_IP#M2WDG247}@I",
	"PROD0075THRTM{7!":    "WLJIQ$8LDLNI_J4Q",
	"PROD0076ENE8*@AW":    "CEQJ8}OE0!WTSWII",
	"PROD008955JTJ_S7":    "DHCPQ$8JI5HD3{4L",
	"PROD0090YUAUV{2B":    "YMM8C_H7KCQ2S_KL",
	"PROD00974#MT*RC2":    "LMCVO*18PQJ3H!K3",
	"PROD0101{0RM?UBW":    "CFHUR$52U_{VIX5T",
	"PROD0104U6VVM{UJ":    "VK67B}379XYM5}$T",
	"PROD01065C%ZFN6F":    "O4BG@C7BWLYQX?5G",
	"PROD0112J1LW7%NB":    "RH96F{PHI8PPX_TJ",
	"PROD0113H11T8$X_":    "RG@XY*28Q5QHS%Q5",
	"PROD0114ES4Z%Q5W":    "PK}_A_0N_K%O?A9S",
	"PROD0116PE?TSI1_":    "EXFK#_48PJR82_3G",
	"PROD0118R6%2WYOS":    "YIXPX@5I2P0UT*LK",
	"PROD0119GSJUC$18":    "ILTXC!4IXB5FB*PX",
	"PROD0120PW!CCV9@":    "C1BX{V4W}Q3*10SM",
}

func (n *notificationSession) handleQRY(trid, publicKey string, payload []byte) bool {
	privateKey, ok := msnp6ChallengeKeys[publicKey]
	expected := ""
	if ok && n.challenge != "" {
		if n.dialect >= 11 {
			expected = solveMSNP11Challenge(publicKey, privateKey, n.challenge)
		} else {
			expected = LegacyMD5(n.challenge, privateKey)
		}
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
	if n.dialect >= 10 {
		n.sendMSNP10Sync(trid, user)
		return
	}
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
	if contact.Reverse && !contact.ReverseHidden {
		mask |= 8
	}
	if contact.Pending {
		mask |= 16
	}
	return mask
}

func contactListMaskForDialect(contact Contact, dialect int) int {
	mask := contactListMask(contact)
	if dialect < 10 {
		return mask &^ 16
	}
	if contact.Pending {
		return mask &^ 8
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
		lstArgs := []string{contact.Email, displayName, fmt.Sprint(contactListMaskForDialect(contact, n.dialect))}
		if contact.Forward {
			lstArgs = append(lstArgs, n.contactGroupList(contact.Email))
		}
		n.send("LST", lstArgs...)
		if contact.Forward {
			n.sendMSNP8ContactProperties(contact.Email)
		}
	}
}

func (n *notificationSession) sendMSNP10Sync(trid string, user *User) {
	contacts, err := n.server.store.CombinedContacts(user.Email)
	if err != nil {
		return
	}
	groups, err := n.server.store.Groups(user.Email)
	if err != nil {
		return
	}
	revision := soapNow()
	n.send("SYN", trid, revision, revision, fmt.Sprint(len(contacts)), fmt.Sprint(len(groups)))
	n.send("GTC", user.GTC)
	n.send("BLP", user.BLP)
	n.send("PRP", "MFN", user.DisplayName)
	properties, err := n.server.store.UserProperties(user.Email)
	if err == nil {
		for _, key := range []string{"PHH", "PHW", "PHM", "MOB", "MBE"} {
			if value := properties[key]; value != "" {
				n.send("PRP", key, value)
			}
		}
	}
	for _, group := range groups {
		n.send("LSG", group.Name, group.GUID)
	}
	for _, contact := range contacts {
		displayName := contact.DisplayName
		if displayName == "" {
			displayName = contact.Email
		}
		lstArgs := []string{"N=" + contact.Email, "F=" + displayName}
		if contact.Forward {
			lstArgs = append(lstArgs, "C="+userUUID(contact.Email))
		}
		lstArgs = append(lstArgs, fmt.Sprint(contactListMaskForDialect(contact, n.dialect)))
		if n.dialect >= 12 {
			networkID := "1"
			if ValidTelephoneAddress(contact.Email) {
				networkID = "4"
			}
			if properties, err := n.server.store.ContactProperties(user.Email, contact.Email); err == nil && properties["MNI"] != "" {
				networkID = "8"
			}
			lstArgs = append(lstArgs, networkID)
		}
		if contact.Forward {
			lstArgs = append(lstArgs, n.contactGroupListWire(contact.Email))
		}
		n.send("LST", lstArgs...)
		if contact.Forward {
			n.sendMSNP8ContactProperties(contact.Email)
		}
	}
}

func (n *notificationSession) sendMSNP8ContactProperties(email string) {
	properties := make(map[string]string)
	if allowed, err := n.server.store.AllowsContact(email, n.user.Email); err == nil && allowed {
		if accountProperties, err := n.server.store.UserProperties(email); err == nil {
			for key, value := range accountProperties {
				properties[key] = value
			}
		}
	}
	if cachedProperties, err := n.server.store.ContactProperties(n.user.Email, email); err == nil {
		for key, value := range cachedProperties {
			properties[key] = value
		}
	}
	for _, key := range []string{"PHH", "PHM", "PHW", "MOB", "WWE", "HSB", "MNI"} {
		if value := properties[key]; value != "" {
			n.send("BPR", key, value)
		}
	}
}

func (n *notificationSession) handlePRP(trid, key, value string) bool {
	if len(key) > 3 {
		return false
	}
	valid := map[string]bool{"PHH": true, "PHW": true, "PHM": true, "MOB": true}
	if key == "MFN" && n.dialect >= 10 {
		valid[key] = true
	}
	if !valid[key] {
		n.send("715", trid)
		return true
	}
	if strings.HasPrefix(key, "PH") && len(value) > 95 {
		return false
	}
	if key == "MFN" && encodedWireLength(value) > 387 {
		return false
	}
	if (key == "MOB" || key == "MBE") && value != "" && value != "Y" && value != "N" {
		n.send("715", trid)
		return true
	}
	var revision int
	var err error
	if key == "MFN" {
		displayName := value
		if displayName == "" {
			displayName = n.user.Email
		}
		revision, err = n.server.store.RenameUser(n.user.Email, displayName)
		if err == nil {
			n.user.DisplayName = displayName
		}
	} else {
		revision, err = n.server.store.SetUserProperty(n.user.Email, key, value)
	}
	if err != nil {
		n.send("715", trid)
		return true
	}
	n.user.Revision = revision
	response := []string{trid}
	if n.dialect < 10 {
		response = append(response, fmt.Sprint(revision))
	}
	response = append(response, key)
	if value != "" {
		response = append(response, value)
	}
	n.send("PRP", response...)
	if key == "MFN" {
		n.server.hub.broadcastPresence(n.user.Email)
	} else {
		n.server.hub.broadcastProperty(n.user.Email, key, value, revision)
	}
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

func (n *notificationSession) contactWireID(email string) string {
	if n.dialect >= 10 {
		return userUUID(email)
	}
	return NormalizeEmail(email)
}

func (n *notificationSession) contactEmailForWire(value string, forwardOnly bool) (string, error) {
	if n.dialect >= 10 {
		return n.server.contactEmailForUUID(n.user, value, forwardOnly)
	}
	return NormalizeEmail(value), nil
}

func (n *notificationSession) groupWireIDForID(groupID int) string {
	if n.dialect < 10 {
		return fmt.Sprint(groupID)
	}
	groups, err := n.server.store.Groups(n.user.Email)
	if err == nil {
		for _, group := range groups {
			if group.ID == groupID {
				return group.GUID
			}
		}
	}
	return fmt.Sprint(groupID)
}

func (n *notificationSession) groupIDForWire(value string) (int, bool) {
	if n.dialect >= 10 {
		id, err := n.server.groupIDForUUID(n.user, value)
		return id, err == nil
	}
	return parseGroupID(value)
}

func (n *notificationSession) contactGroupListWire(email string) string {
	groups, err := n.server.store.ContactGroups(n.user.Email, email)
	if err != nil || len(groups) == 0 {
		return n.groupWireIDForID(0)
	}
	parts := make([]string, len(groups))
	for i, id := range groups {
		parts[i] = n.groupWireIDForID(id)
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
	if n.dialect >= 10 {
		n.send("ADG", trid, name, group.GUID)
	} else {
		n.send("ADG", trid, fmt.Sprint(revision), name, fmt.Sprint(group.ID), "0")
	}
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
	if n.dialect >= 10 {
		n.send("REG", trid, n.groupWireIDForID(groupID), name)
	} else {
		n.send("REG", trid, fmt.Sprint(revision), fmt.Sprint(groupID), name, "0")
	}
}

func (n *notificationSession) handleRemoveGroup(trid string, groupID int) {
	wireID := n.groupWireIDForID(groupID)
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
	if n.dialect >= 10 {
		n.send("RMG", trid, wireID)
	} else {
		n.send("RMG", trid, fmt.Sprint(removal.Revision), fmt.Sprint(groupID))
	}
	for _, removed := range removal.RemovedContacts {
		for _, reverse := range n.server.hub.notificationSessions(removed.Email) {
			sendReverseListUpdate(reverse, n.user, removed.ReverseRevision, false, false)
		}
	}
}

func (n *notificationSession) handleAdd(trid, list, targetEmail, displayName string, groupID int) {
	n.handleAddVersion(trid, list, targetEmail, displayName, groupID, false)
}

func (n *notificationSession) handleADC(trid string, args []string) bool {
	list := strings.ToUpper(args[0])
	if list == "PL" || len(args) < 2 {
		return false
	}
	if strings.HasPrefix(args[1], "N=") {
		targetEmail := NormalizeEmail(args[1][2:])
		if (!ValidEmail(targetEmail) && !ValidTelephoneAddress(targetEmail)) || (ValidTelephoneAddress(targetEmail) && (n.dialect < 11 || list != "FL")) {
			n.send("201", trid)
			return true
		}
		displayName := targetEmail
		if list == "FL" && len(args) >= 3 && strings.HasPrefix(args[2], "F=") {
			displayName = args[2][2:]
		}
		n.handleAddVersion(trid, list, targetEmail, displayName, -1, true)
		return true
	}
	if list == "FL" && strings.HasPrefix(args[1], "C=") && len(args) >= 3 {
		targetEmail, err := n.contactEmailForWire(args[1][2:], true)
		if err != nil {
			n.send("216", trid)
			return true
		}
		groupID, ok := n.groupIDForWire(args[2])
		if !ok {
			return false
		}
		flags, err := n.server.store.ContactFlags(n.user.Email, targetEmail)
		if err != nil || !flags.Forward {
			n.send("216", trid)
			return true
		}
		displayName := flags.DisplayName
		if displayName == "" {
			displayName = targetEmail
		}
		n.handleAddVersion(trid, list, targetEmail, displayName, groupID, true)
		return true
	}
	n.send("201", trid)
	return true
}

func (n *notificationSession) handleAddVersion(trid, list, targetEmail, displayName string, groupID int, modern bool) {
	if list == "RL" {
		if !modern {
			return
		}
		targetEmail = NormalizeEmail(targetEmail)
		reverseFlags, err := n.server.store.ContactFlags(targetEmail, n.user.Email)
		if err != nil {
			n.send("208", trid)
			return
		}
		if !reverseFlags.Forward {
			n.send("216", trid)
			return
		}
		if revision, err := n.server.store.ClearPendingMembership(n.user.Email, targetEmail, true); err == nil {
			n.user.Revision = revision
		} else if err != ErrContactMissing {
			n.send("201", trid)
			return
		}
		n.send("ADC", trid, list, "N="+targetEmail)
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
			if modern {
				n.send("208", trid)
			} else {
				n.send("205", trid)
			}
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
	if modern {
		targetEmail = NormalizeEmail(targetEmail)
		if groupID >= 0 {
			n.send("ADC", trid, list, "C="+n.contactWireID(targetEmail), n.groupWireIDForID(groupID))
		} else if list == "FL" {
			n.send("ADC", trid, list, "N="+targetEmail, "F="+displayName, "C="+n.contactWireID(targetEmail))
		} else {
			n.send("ADC", trid, list, "N="+targetEmail)
		}
	} else {
		response := []string{trid, list, fmt.Sprint(mutation.Revision), NormalizeEmail(targetEmail), displayName}
		if groupID >= 0 {
			response = append(response, fmt.Sprint(groupID))
		}
		n.send("ADD", response...)
	}
	if list == "FL" {
		if mutation.ForwardAdded {
			n.server.hub.sendContactPresence(n, trid, targetEmail)
			for _, reverse := range n.server.hub.notificationSessions(targetEmail) {
				sendReverseListUpdate(reverse, n.user, mutation.ReverseRevision, true, mutation.PendingReverse)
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
	if list == "PL" {
		if n.dialect < 10 || groupID >= 0 {
			return
		}
		revision, err := n.server.store.ClearPendingMembership(n.user.Email, targetEmail, false)
		if err == ErrContactMissing {
			n.send("216", trid)
			return
		}
		if err != nil {
			n.send("205", trid)
			return
		}
		n.user.Revision = revision
		response := []string{trid, list}
		if n.dialect < 10 {
			response = append(response, fmt.Sprint(revision))
		}
		n.send("REM", append(response, NormalizeEmail(targetEmail))...)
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
	if list == "FL" && groupID < 0 {
		if deleteMutation, deleteErr := n.server.store.DeleteContactResource(n.user.Email, targetEmail); deleteErr == nil {
			mutation.Revision = deleteMutation.Revision
			if deleteMutation.ForwardRemoved {
				mutation.ReverseRevision = deleteMutation.ReverseRevision
				mutation.PendingReverse = false
			}
		} else if !errors.Is(deleteErr, ErrContactMissing) {
			n.send("205", trid)
			return
		}
	}
	n.user.Revision = mutation.Revision
	response := []string{trid, list}
	if n.dialect < 10 {
		response = append(response, fmt.Sprint(mutation.Revision))
	}
	if n.dialect >= 10 && list == "FL" {
		response = append(response, n.contactWireID(targetEmail))
	} else {
		response = append(response, NormalizeEmail(targetEmail))
	}
	if groupID >= 0 {
		response = append(response, n.groupWireIDForID(groupID))
	}
	n.send("REM", response...)
	if list == "FL" && groupID < 0 {
		for _, reverse := range n.server.hub.notificationSessions(targetEmail) {
			sendReverseListUpdate(reverse, n.user, mutation.ReverseRevision, false, mutation.PendingReverse)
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
