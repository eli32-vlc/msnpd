package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var switchboardTokenTTL = 2 * time.Minute
var switchboardSweepInterval = 30 * time.Second

type hub struct {
	store *Store

	// presenceExtender folds federated frontend presence (the Yahoo pager)
	// into MSNP presence computation. It returns an MSNP status for an
	// account with no MSNP sessions but live sessions on another frontend.
	presenceExtender func(email string) (string, bool)

	// presenceBroadcastHook runs at the end of every broadcastPresence so
	// federated frontends can mirror the change to their own watchers.
	presenceBroadcastHook func(email string)

	// privacyChangeHook runs when a privacy mutation flips a viewer's
	// access, so federated frontends can push the one-time presence
	// transition that routine broadcasts deliberately skip.
	privacyChangeHook func(observedEmail, viewerEmail string, allowed bool)

	tileObjectMu sync.RWMutex
	tileObjects  map[string]userTileObjectCacheEntry

	mu                    sync.RWMutex
	notifications         map[string]map[*notificationSession]struct{}
	userUUX               map[string][]byte
	userUUXPending        map[string]bool
	chats                 map[uint64]*chat
	tokens                map[string]chatToken
	circleSessions        map[string]map[*notificationSession]struct{}
	multiparties          map[string]*multiparty
	nextChatID            atomic.Uint64
	nextNotificationOrder uint64
}

type chatToken struct {
	chat      *chat
	email     string
	createdAt time.Time
	recipient *notificationSession
}

type chat struct {
	id           uint64
	wireID       string
	multipartyID atomic.Pointer[string]

	bridgeMu         sync.Mutex
	mu               sync.Mutex
	nextJoinOrder    uint64
	participants     map[*switchboardSession]struct{}
	pendingJoins     int
	joining          int
	emptySince       time.Time
	bridgeMessages   []bridgeQueuedMessage
	joinedRealUsers  map[string]time.Time
	invitedRealUsers map[string]time.Time
}

func (c *chat) multipartyGroupID() string {
	groupID := c.multipartyID.Load()
	if groupID == nil {
		return ""
	}
	return *groupID
}

func (c *chat) setMultipartyGroupID(groupID string) bool {
	return c.multipartyID.CompareAndSwap(nil, &groupID)
}

func newHub(store *Store) *hub {
	h := &hub{
		store:          store,
		notifications:  make(map[string]map[*notificationSession]struct{}),
		userUUX:        make(map[string][]byte),
		userUUXPending: make(map[string]bool),
		chats:          make(map[uint64]*chat),
		tokens:         make(map[string]chatToken),
		circleSessions: make(map[string]map[*notificationSession]struct{}),
		multiparties:   make(map[string]*multiparty),
		tileObjects:    make(map[string]userTileObjectCacheEntry),
	}
	h.nextChatID.Store(100000000)
	return h
}

func (h *hub) removeNotification(ns *notificationSession) {
	email := NormalizeEmail(ns.user.Email)
	beforeStatus, beforeSession, _ := h.presenceSession(email)
	leftCircles := make([]string, 0)
	leftMultiparties := make([]multipartyDeparture, 0)
	h.mu.Lock()
	if sessions := h.notifications[email]; sessions != nil {
		delete(sessions, ns)
		if len(sessions) == 0 {
			delete(h.notifications, email)
			delete(h.userUUX, email)
			delete(h.userUUXPending, email)
		}
	}
	hasMSNP21Endpoint := false
	for session := range h.notifications[email] {
		if session.dialect >= 21 {
			hasMSNP21Endpoint = true
			break
		}
	}
	if !hasMSNP21Endpoint {
		for groupID, group := range h.multiparties {
			state, ok := group.members[email]
			if !ok {
				continue
			}
			delete(group.members, email)
			var closedInvitees []string
			if len(group.members) == 0 || (group.activated && !multipartyHasAcceptedMember(group)) {
				closedInvitees = multipartyPendingMembers(group)
				delete(h.multiparties, groupID)
			}
			if state == multipartyStateAccepted {
				leftMultiparties = append(leftMultiparties, multipartyDeparture{groupID: groupID, email: email, closedInvitees: closedInvitees})
			}
		}
	}
	for circleID, sessions := range h.circleSessions {
		if _, ok := sessions[ns]; !ok {
			continue
		}
		delete(sessions, ns)
		leftCircles = append(leftCircles, circleID)
		if len(sessions) == 0 {
			delete(h.circleSessions, circleID)
		}
	}
	revokedInvites := make(map[*chat][]string)
	for token, entry := range h.tokens {
		if entry.recipient == ns {
			delete(h.tokens, token)
			revokedInvites[entry.chat] = append(revokedInvites[entry.chat], entry.email)
		}
	}
	for c, emails := range revokedInvites {
		c.mu.Lock()
		for _, email := range emails {
			stillInvited := false
			for _, entry := range h.tokens {
				if entry.chat == c && strings.EqualFold(entry.email, email) {
					stillInvited = true
					break
				}
			}
			if !stillInvited {
				delete(c.invitedRealUsers, NormalizeEmail(email))
			}
		}
		c.mu.Unlock()
	}
	h.mu.Unlock()
	if !hasMSNP21Endpoint {
		for _, c := range h.chatsCopy() {
			if participant := c.bridgeParticipant(email); participant != nil {
				c.leave(participant)
			}
		}
	}
	for _, departure := range leftMultiparties {
		h.broadcastMultipartyUserLeft(departure.groupID, departure.email, nil)
		h.broadcastMultipartyGroupClosed(departure.groupID, departure.closedInvitees)
	}
	for _, circleID := range leftCircles {
		if !h.circleHasUser(circleID, email) {
			h.broadcastCirclePresence(circleID, email)
		}
		h.broadcastCircleRoster(circleID)
	}
	afterStatus, afterSession, afterOnline := h.presenceSession(email)
	if !afterOnline || beforeSession != afterSession || beforeStatus != afterStatus {
		h.broadcastPresence(email)
	} else {
		h.broadcastUUX(email)
	}
}

func (h *hub) setUserUUX(email string, payload []byte) {
	h.mu.Lock()
	email = NormalizeEmail(email)
	h.userUUX[email] = append([]byte(nil), payload...)
	h.userUUXPending[email] = true
	h.mu.Unlock()
}

func (h *hub) consumeUserUUXPending(email string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	email = NormalizeEmail(email)
	if !h.userUUXPending[email] {
		return false
	}
	delete(h.userUUXPending, email)
	return true
}

func (h *hub) userUUXPayload(email string) []byte {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]byte(nil), h.userUUX[NormalizeEmail(email)]...)
}

func (h *hub) notificationSessions(email string) []*notificationSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var out []*notificationSession
	for ns := range h.notifications[NormalizeEmail(email)] {
		out = append(out, ns)
	}
	return out
}

func (h *hub) replaceNotification(ns *notificationSession) []*notificationSession {
	h.mu.Lock()
	email := NormalizeEmail(ns.user.Email)
	oldSessions := make([]*notificationSession, 0, len(h.notifications[email]))
	for session := range h.notifications[email] {
		if session != ns {
			oldSessions = append(oldSessions, session)
		}
	}
	h.nextNotificationOrder++
	ns.notificationOrder = h.nextNotificationOrder
	h.notifications[email] = map[*notificationSession]struct{}{ns: {}}
	delete(h.userUUX, email)
	delete(h.userUUXPending, email)
	h.mu.Unlock()
	return oldSessions
}

// evictMPOPOverflowVictim mirrors the endpoint-counting logic of
// registerMPOPNotificationLimited: when the incoming session would overflow
// the endpoint limit, it synchronously evicts one existing endpoint's
// sessions from the hub so registration can proceed, and returns them so
// the caller can transfer them away with XFR. Returns nil when there is no
// overflow (nothing to evict).
func (h *hub) evictMPOPOverflowVictim(ns *notificationSession, limit int) []*notificationSession {
	if limit <= 0 {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	email := NormalizeEmail(ns.user.Email)
	endpoints := make(map[string]bool)
	replacesExisting := false
	for session := range h.notifications[email] {
		if session == ns {
			continue
		}
		if session.machineGUID == ns.machineGUID {
			replacesExisting = true
			continue
		}
		if session.dialect >= 16 && session.machineGUID != "" {
			endpoints[session.machineGUID] = true
		}
	}
	if replacesExisting || len(endpoints) < limit {
		return nil
	}
	// Evict the oldest endpoint (lowest notificationOrder), not a random one:
	// the newest device is the one the user is most likely holding.
	victimGUID := ""
	victimOrder := uint64(0)
	for session := range h.notifications[email] {
		if session == ns || session.machineGUID == ns.machineGUID {
			continue
		}
		if victimGUID == "" || session.notificationOrder < victimOrder {
			victimGUID = session.machineGUID
			victimOrder = session.notificationOrder
		}
	}
	victims := make([]*notificationSession, 0)
	for session := range h.notifications[email] {
		if session != ns && session.machineGUID == victimGUID {
			victims = append(victims, session)
			delete(h.notifications[email], session)
		}
	}
	return victims
}

func (h *hub) registerMPOPNotificationLimited(ns *notificationSession, limit int) ([]*notificationSession, bool) {
	if limit <= 0 {
		return h.registerMPOPNotification(ns), true
	}
	h.mu.Lock()
	email := NormalizeEmail(ns.user.Email)
	if h.notifications[email] == nil {
		h.notifications[email] = make(map[*notificationSession]struct{})
	}
	endpoints := make(map[string]bool)
	replacesExisting := false
	for session := range h.notifications[email] {
		if session == ns {
			continue
		}
		if session.machineGUID == ns.machineGUID {
			replacesExisting = true
			continue
		}
		if session.dialect >= 16 && session.machineGUID != "" {
			endpoints[session.machineGUID] = true
		}
	}
	if !replacesExisting && len(endpoints) >= limit {
		h.mu.Unlock()
		return nil, false
	}
	superseded := make([]*notificationSession, 0, len(h.notifications[email]))
	for session := range h.notifications[email] {
		if session == ns {
			continue
		}
		if session.dialect < 16 || session.machineGUID == ns.machineGUID {
			superseded = append(superseded, session)
			delete(h.notifications[email], session)
		}
	}
	if len(h.notifications[email]) == 0 {
		delete(h.userUUX, email)
		delete(h.userUUXPending, email)
	}
	h.nextNotificationOrder++
	ns.notificationOrder = h.nextNotificationOrder
	h.notifications[email][ns] = struct{}{}
	h.mu.Unlock()
	return superseded, true
}

func (h *hub) registerMPOPNotification(ns *notificationSession) []*notificationSession {
	h.mu.Lock()
	email := NormalizeEmail(ns.user.Email)
	if h.notifications[email] == nil {
		h.notifications[email] = make(map[*notificationSession]struct{})
	}
	superseded := make([]*notificationSession, 0, len(h.notifications[email]))
	for session := range h.notifications[email] {
		if session == ns {
			continue
		}
		if session.dialect < 16 || session.machineGUID == ns.machineGUID {
			superseded = append(superseded, session)
			delete(h.notifications[email], session)
		}
	}
	if len(h.notifications[email]) == 0 {
		delete(h.userUUX, email)
		delete(h.userUUXPending, email)
	}
	h.nextNotificationOrder++
	ns.notificationOrder = h.nextNotificationOrder
	h.notifications[email][ns] = struct{}{}
	h.mu.Unlock()
	return superseded
}

func closeSupersededNotifications(sessions []*notificationSession) {
	for _, session := range sessions {
		session.send("OUT", "OTH")
		session.conn.close()
	}
}

func (h *hub) onlineSessions() []*notificationSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var out []*notificationSession
	for _, sessions := range h.notifications {
		for ns := range sessions {
			out = append(out, ns)
		}
	}
	return out
}

func visibleStatus(status string) bool {
	return status != "" && status != "FLN" && status != "HDN"
}

func (h *hub) presence(email string) (string, bool) {
	status, _, online := h.presenceSession(email)
	return status, online
}

func (h *hub) presenceSession(email string) (string, *notificationSession, bool) {
	return h.selectPresenceSession(email, false)
}

func (h *hub) presenceSessionIncludingHidden(email string) (string, *notificationSession, bool) {
	return h.selectPresenceSession(email, true)
}

func (h *hub) selectPresenceSession(email string, includeHidden bool) (string, *notificationSession, bool) {
	sessions := h.notificationSessions(email)
	var selected *notificationSession
	for _, ns := range sessions {
		status := ns.currentStatus()
		if status == "" || status == "FLN" || (!includeHidden && !visibleStatus(status)) {
			continue
		}
		if selected == nil || ns.notificationOrder < selected.notificationOrder {
			selected = ns
		}
	}
	if selected == nil {
		if h.presenceExtender != nil {
			if status, online := h.presenceExtender(email); online {
				return status, nil, true
			}
		}
		return "FLN", nil, false
	}
	return selected.currentStatus(), selected, true
}

func networkIDForAddress(email string) string {
	if ValidTelephoneAddress(email) {
		return "4"
	}
	return "1"
}

func presenceUserArgs(email, displayName string, dialect int) []string {
	if dialect >= 18 {
		return []string{networkIDForAddress(email) + ":" + email, displayName}
	}
	args := []string{email}
	if dialect >= 14 {
		args = append(args, networkIDForAddress(email))
	}
	return append(args, displayName)
}

func flnArgs(email string, dialect int) []string {
	args := []string{email}
	if dialect >= 18 {
		args[0] = networkIDForAddress(email) + ":" + email
	}
	if dialect >= 14 {
		capabilities := "0"
		if dialect >= 16 {
			capabilities = "0:0"
		}
		if dialect >= 18 {
			args = append(args, capabilities)
		} else {
			args = append(args, networkIDForAddress(email), capabilities)
		}
	}
	return args
}

func sendFLN(session *notificationSession, email string) {
	session.send("FLN", flnArgs(email, session.dialect)...)
}

func ubxArgs(email string, dialect int) []string {
	if dialect >= 18 {
		return []string{networkIDForAddress(email) + ":" + email}
	}
	args := []string{email}
	if dialect >= 14 {
		args = append(args, networkIDForAddress(email))
	}
	return args
}

func (h *hub) appendPresenceDetails(args []string, viewerDialect int, observed *notificationSession) []string {
	if viewerDialect < 8 {
		return args
	}
	capabilities := "0"
	msnobj := "<msnobj/>"
	if observed != nil {
		_, observedCapabilities, observedMSNObj := observed.presenceDetails()
		if snapshot := observed.endpointSnapshot(); snapshot.capabilities != "" {
			observedCapabilities = snapshot.capabilities
		}
		if observedCapabilities != "" {
			capabilities = observedCapabilities
		}
		if observedMSNObj != "" {
			msnobj = observedMSNObj
		} else if generated := h.presenceObjectReference(observed); generated != "" {
			msnobj = generated
		}
	}
	args = append(args, capabilitiesForDialect(capabilities, viewerDialect))
	if viewerDialect >= 9 {
		args = append(args, msnobj)
	}
	return args
}

func (h *hub) circleIDsForJoinedUser(email string) []string {
	email = NormalizeEmail(email)
	h.mu.RLock()
	defer h.mu.RUnlock()
	var circleIDs []string
	for circleID, sessions := range h.circleSessions {
		for session := range sessions {
			if session.user != nil && NormalizeEmail(session.user.Email) == email {
				circleIDs = append(circleIDs, circleID)
				break
			}
		}
	}
	sort.Strings(circleIDs)
	return circleIDs
}

func (h *hub) circleSessionsCopy(circleID string) []*notificationSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	sessions := h.circleSessions[normalizeCircleID(circleID)]
	out := make([]*notificationSession, 0, len(sessions))
	for session := range sessions {
		out = append(out, session)
	}
	return out
}

func (h *hub) circleHasUser(circleID, email string) bool {
	email = NormalizeEmail(email)
	for _, session := range h.circleSessionsCopy(circleID) {
		if session.user != nil && NormalizeEmail(session.user.Email) == email {
			return true
		}
	}
	return false
}

func (h *hub) joinCircle(circleID string, ns *notificationSession) {
	circleID = normalizeCircleID(circleID)
	h.mu.Lock()
	if h.circleSessions[circleID] == nil {
		h.circleSessions[circleID] = make(map[*notificationSession]struct{})
	}
	alreadyJoined := false
	if _, ok := h.circleSessions[circleID][ns]; ok {
		alreadyJoined = true
	} else {
		h.circleSessions[circleID][ns] = struct{}{}
	}
	h.mu.Unlock()
	if alreadyJoined || ns.user == nil {
		return
	}
	h.sendCircleProps(circleID, ns)
	seenMembers := make(map[string]bool)
	for _, session := range h.circleSessionsCopy(circleID) {
		if session == ns || session.user == nil {
			continue
		}
		email := NormalizeEmail(session.user.Email)
		if email == NormalizeEmail(ns.user.Email) || seenMembers[email] {
			continue
		}
		seenMembers[email] = true
		h.sendCircleOnlinePresence(circleID, email, ns)
	}
	status, _, online := h.presenceSession(ns.user.Email)
	if online && visibleStatus(status) && !h.circleHasOtherUserSession(circleID, ns.user.Email, ns) {
		h.broadcastCirclePresence(circleID, ns.user.Email)
	}
	h.broadcastCircleRoster(circleID)
}

func (h *hub) circleHasOtherUserSession(circleID, email string, except *notificationSession) bool {
	email = NormalizeEmail(email)
	for _, session := range h.circleSessionsCopy(circleID) {
		if session != except && session.user != nil && NormalizeEmail(session.user.Email) == email {
			return true
		}
	}
	return false
}

func (h *hub) leaveCircle(circleID string, ns *notificationSession) {
	circleID = normalizeCircleID(circleID)
	email := ""
	if ns.user != nil {
		email = ns.user.Email
	}
	removed := false
	h.mu.Lock()
	if sessions := h.circleSessions[circleID]; sessions != nil {
		if _, ok := sessions[ns]; ok {
			delete(sessions, ns)
			removed = true
		}
		if len(sessions) == 0 {
			delete(h.circleSessions, circleID)
		}
	}
	h.mu.Unlock()
	if !removed || email == "" {
		return
	}
	if !h.circleHasUser(circleID, email) {
		h.broadcastCirclePresence(circleID, email)
	}
	h.broadcastCircleRoster(circleID)
}

func (h *hub) leaveCircleForUser(circleID, email string) {
	circleID = normalizeCircleID(circleID)
	email = NormalizeEmail(email)
	removed := false
	h.mu.Lock()
	if sessions := h.circleSessions[circleID]; sessions != nil {
		for session := range sessions {
			if session.user != nil && NormalizeEmail(session.user.Email) == email {
				delete(sessions, session)
				removed = true
			}
		}
		if len(sessions) == 0 {
			delete(h.circleSessions, circleID)
		}
	}
	h.mu.Unlock()
	if removed {
		h.broadcastCirclePresence(circleID, email)
	}
	h.broadcastCircleUserDeleted(circleID, email)
	h.broadcastCircleRoster(circleID)
}

func (h *hub) broadcastCircleUserDeleted(circleID, email string) {
	for _, viewer := range h.circleSessionsCopy(circleID) {
		if !h.circleViewerAccepted(circleID, viewer) {
			continue
		}
		viewer.sendPayload("NFY", []string{"DEL"}, circleDeletionNFYPayload(circleID, viewer.user.Email, email))
	}
}

func circlePresenceAddress(circleID, email string) string {
	return "1:" + NormalizeEmail(email) + ";via=9:" + circleGUID(circleID) + "@live.com"
}

func circleFLNArgs(circleID, email string, dialect int) []string {
	args := []string{circlePresenceAddress(circleID, email)}
	if dialect >= 14 {
		capabilities := "0"
		if dialect >= 16 {
			capabilities = "0:0"
		}
		args = append(args, capabilities)
	}
	return args
}

func (h *hub) circleViewerAccepted(circleID string, viewer *notificationSession) bool {
	if viewer == nil || viewer.user == nil {
		return false
	}
	membership, err := h.store.CircleMembership(circleID, viewer.user.Email)
	return err == nil && membership.State == circleStateAccepted
}

func (h *hub) sendCircleOnlinePresence(circleID, changedEmail string, viewer *notificationSession) {
	if !h.circleViewerAccepted(circleID, viewer) {
		return
	}
	changedEmail = NormalizeEmail(changedEmail)
	membership, err := h.store.CircleMembership(circleID, changedEmail)
	if err != nil || membership.Blocking {
		return
	}
	status, observed, online := h.presenceSession(changedEmail)
	if !online || !visibleStatus(status) {
		return
	}
	changedUser, err := h.store.GetUser(changedEmail)
	if err != nil {
		return
	}
	args := []string{status, circlePresenceAddress(circleID, changedUser.Email), changedUser.DisplayName}
	viewer.send("NLN", h.appendPresenceDetails(args, viewer.dialect, observed)...)
	if viewer.dialect >= 11 && observed != nil {
		if payload := h.composedUUXPayload(observed, viewer); len(payload) > 0 {
			viewer.sendPayload("UBX", []string{circlePresenceAddress(circleID, changedUser.Email)}, payload)
		}
	}
}

func (h *hub) broadcastCircleBlocked(circleID, changedEmail string) {
	changedEmail = NormalizeEmail(changedEmail)
	for _, viewer := range h.circleSessionsCopy(circleID) {
		if !h.circleViewerAccepted(circleID, viewer) || (viewer.user != nil && NormalizeEmail(viewer.user.Email) == changedEmail) {
			continue
		}
		viewer.send("FLN", circleFLNArgs(circleID, changedEmail, viewer.dialect)...)
	}
}

func (h *hub) broadcastCirclePresence(circleID, changedEmail string) {
	changedEmail = NormalizeEmail(changedEmail)
	membership, membershipErr := h.store.CircleMembership(circleID, changedEmail)
	if membershipErr != nil || membership.Blocking {
		return
	}
	if !h.circleHasUser(circleID, changedEmail) {
		for _, viewer := range h.circleSessionsCopy(circleID) {
			if !h.circleViewerAccepted(circleID, viewer) || (viewer.user != nil && NormalizeEmail(viewer.user.Email) == changedEmail) {
				continue
			}
			viewer.send("FLN", circleFLNArgs(circleID, changedEmail, viewer.dialect)...)
		}
		return
	}
	status, observed, online := h.presenceSession(changedEmail)
	changedUser, err := h.store.GetUser(changedEmail)
	if err != nil {
		return
	}
	for _, viewer := range h.circleSessionsCopy(circleID) {
		if !h.circleViewerAccepted(circleID, viewer) || (viewer.user != nil && NormalizeEmail(viewer.user.Email) == changedEmail) {
			continue
		}
		if online && visibleStatus(status) {
			args := []string{status, circlePresenceAddress(circleID, changedUser.Email), changedUser.DisplayName}
			viewer.send("NLN", h.appendPresenceDetails(args, viewer.dialect, observed)...)
			if viewer.dialect >= 11 && observed != nil {
				if payload := h.composedUUXPayload(observed, viewer); len(payload) > 0 {
					viewer.sendPayload("UBX", []string{circlePresenceAddress(circleID, changedUser.Email)}, payload)
				}
			}
		} else {
			viewer.send("FLN", circleFLNArgs(circleID, changedEmail, viewer.dialect)...)
		}
	}
}

func (h *hub) broadcastCircleRoster(circleID string) {
	for _, viewer := range h.circleSessionsCopy(circleID) {
		h.sendCircleRoster(circleID, viewer)
	}
}

func (h *hub) broadcastPresence(changedEmail string) {
	changedEmail = NormalizeEmail(changedEmail)
	status, observed, online := h.presenceSession(changedEmail)
	if !online {
		status = "FLN"
	}
	uuxPending := false
	if online && visibleStatus(status) && observed != nil {
		uuxPending = h.consumeUserUUXPending(changedEmail)
	}
	for _, viewer := range h.onlineSessions() {
		if NormalizeEmail(viewer.user.Email) == changedEmail {
			if viewer.dialect < 21 {
				continue
			}
			changedUser, err := h.store.GetUser(changedEmail)
			if err != nil {
				continue
			}
			ownerStatus, _, ownerOnline := h.presenceSessionIncludingHidden(changedEmail)
			h.sendMSNP21UserPresence(viewer, changedUser, ownerStatus, ownerOnline, "Partial")
			continue
		}
		flags, err := h.store.ContactFlags(viewer.user.Email, changedEmail)
		if err != nil || !flags.Forward {
			continue
		}
		allowed, err := h.store.AllowsContact(changedEmail, viewer.user.Email)
		if err != nil || !allowed {
			continue
		}
		changedUser, err := h.store.GetUser(changedEmail)
		if err != nil {
			continue
		}
		if viewer.dialect >= 21 {
			if viewer.serviceSubscribed(changedEmail) {
				h.sendMSNP21UserPresence(viewer, changedUser, status, online, "Partial")
			}
			continue
		}
		if allowed && visibleStatus(status) {
			args := append([]string{status}, presenceUserArgs(changedUser.Email, changedUser.DisplayName, viewer.dialect)...)
			viewer.send("NLN", h.appendPresenceDetails(args, viewer.dialect, observed)...)
			if viewer.dialect >= 11 && (uuxPending || viewer.dialect >= 16) {
				if payload := h.composedUUXPayload(observed, viewer); len(payload) > 0 {
					viewer.sendPayload("UBX", ubxArgs(changedUser.Email, viewer.dialect), payload)
				}
			}
		} else {
			sendFLN(viewer, changedUser.Email)
		}
	}
	for _, userCircle := range h.circleIDsForJoinedUser(changedEmail) {
		h.broadcastCirclePresence(userCircle, changedEmail)
		h.broadcastCircleRoster(userCircle)
	}
	if h.presenceBroadcastHook != nil {
		h.presenceBroadcastHook(changedEmail)
	}
}

func (h *hub) broadcastProperty(changedEmail, key, value string, revision int) {
	if key == "MBE" {
		return
	}
	for _, viewer := range h.onlineSessions() {
		if viewer.dialect < 5 {
			continue
		}
		if NormalizeEmail(viewer.user.Email) == NormalizeEmail(changedEmail) {
			continue
		}
		flags, err := h.store.ContactFlags(viewer.user.Email, changedEmail)
		if err != nil || !flags.Forward {
			continue
		}
		allowed, err := h.store.AllowsContact(changedEmail, viewer.user.Email)
		if err != nil || !allowed {
			continue
		}
		args := []string{fmt.Sprint(revision), NormalizeEmail(changedEmail), key}
		if viewer.dialect >= 10 {
			args = args[1:]
		}
		if value != "" {
			args = append(args, value)
		}
		viewer.send("BPR", args...)
	}
}

func (h *hub) validNotificationEndpoint(email, machineGUID string) bool {
	sessions := h.notificationSessions(email)
	if len(sessions) == 0 {
		return false
	}
	if machineGUID != "" {
		for _, ns := range sessions {
			if ns.machineGUID == machineGUID {
				return true
			}
		}
		return false
	}
	for _, ns := range sessions {
		if ns.dialect >= 16 {
			return false
		}
	}
	return true
}

func (h *hub) notificationDialectForEndpoint(email, machineGUID string) int {
	fallback := 0
	for _, ns := range h.notificationSessions(email) {
		if fallback == 0 {
			fallback = ns.dialect
		}
		if machineGUID != "" && ns.machineGUID == machineGUID {
			return ns.dialect
		}
	}
	return fallback
}

func (h *hub) switchboardCapabilitiesForEndpoint(email, machineGUID string, viewerDialect int) string {
	var selected *notificationSession
	for _, ns := range h.notificationSessions(email) {
		if machineGUID != "" && ns.machineGUID == machineGUID {
			selected = ns
			break
		}
		if selected == nil && visibleStatus(ns.currentStatus()) {
			selected = ns
		}
	}
	if selected == nil {
		_, selected, _ = h.presenceSession(email)
	}
	if selected == nil {
		return capabilitiesForDialect("0", viewerDialect)
	}
	capabilities := selected.endpointSnapshot().capabilities
	if capabilities == "" {
		_, capabilities, _ = selected.presenceDetails()
	}
	return capabilitiesForDialect(capabilities, viewerDialect)
}

func (h *hub) composedUUXPayload(observed, viewer *notificationSession) []byte {
	if observed == nil {
		// Federated presence carries no endpoint state: the account is
		// online on the Yahoo frontend only, so there is no UUX to compose.
		return nil
	}
	base := h.userUUXPayload(observed.user.Email)
	if viewer.dialect < 16 {
		return base
	}
	var endpointData strings.Builder
	for _, session := range h.notificationSessions(observed.user.Email) {
		snapshot := session.endpointSnapshot()
		if snapshot.machineGUID == "" {
			continue
		}
		endpointData.WriteString(`<EndpointData id="` + xmlEscape(snapshot.machineGUID) + `"><Capabilities>` + xmlEscape(capabilitiesForDialect(snapshot.capabilities, 16)) + `</Capabilities></EndpointData>`)
		if NormalizeEmail(viewer.user.Email) == NormalizeEmail(observed.user.Email) {
			privateData := ""
			if snapshot.nameSet {
				privateData += `<EpName>` + xmlEscape(snapshot.name) + `</EpName>`
			}
			if snapshot.idleSet {
				idle := "false"
				if snapshot.idle {
					idle = "true"
				}
				privateData += `<Idle>` + idle + `</Idle>`
			}
			if snapshot.clientTypeSet {
				privateData += `<ClientType>` + xmlEscape(snapshot.clientType) + `</ClientType>`
			}
			if snapshot.stateSet {
				privateData += `<State>` + xmlEscape(snapshot.state) + `</State>`
			}
			if privateData != "" {
				endpointData.WriteString(`<PrivateEndpointData id="` + xmlEscape(snapshot.machineGUID) + `">` + privateData + `</PrivateEndpointData>`)
			}
		}
	}
	if endpointData.Len() == 0 {
		return base
	}
	return insertIntoDataPayload(base, endpointData.String())
}

func insertIntoDataPayload(base []byte, addition string) []byte {
	if len(base) == 0 {
		return []byte(`<Data>` + addition + `</Data>`)
	}
	text := string(base)
	if idx := strings.LastIndex(text, `</Data>`); idx >= 0 {
		return []byte(text[:idx] + addition + text[idx:])
	}
	if idx := strings.LastIndex(text, `/>`); idx >= 0 {
		return []byte(text[:idx] + `>` + addition + `</Data>` + text[idx+2:])
	}
	return base
}

func (h *hub) broadcastUUX(changedEmail string) {
	changedEmail = NormalizeEmail(changedEmail)
	sessions := h.notificationSessions(changedEmail)
	if len(sessions) == 0 {
		return
	}
	observed := sessions[0]
	for _, session := range sessions[1:] {
		if session.notificationOrder < observed.notificationOrder {
			observed = session
		}
	}
	status, _, online := h.presenceSession(changedEmail)
	for _, viewer := range h.onlineSessions() {
		if viewer.dialect < 11 {
			continue
		}
		selfEndpoint := NormalizeEmail(viewer.user.Email) == changedEmail
		if selfEndpoint && viewer.dialect < 16 {
			continue
		}
		if !selfEndpoint {
			if !online {
				continue
			}
			flags, err := h.store.ContactFlags(viewer.user.Email, changedEmail)
			if err != nil || !flags.Forward {
				continue
			}
			allowed, err := h.store.AllowsContact(changedEmail, viewer.user.Email)
			if err != nil || !allowed {
				continue
			}
		}
		if viewer.dialect >= 21 {
			changedUser, err := h.store.GetUser(changedEmail)
			if err != nil {
				continue
			}
			viewerStatus, viewerOnline := status, online
			if selfEndpoint {
				viewerStatus, _, viewerOnline = h.presenceSessionIncludingHidden(changedEmail)
			}
			h.sendMSNP21UserPresence(viewer, changedUser, viewerStatus, viewerOnline, "Partial")
			continue
		}
		payload := h.composedUUXPayload(observed, viewer)
		if len(payload) == 0 {
			continue
		}
		viewer.sendPayload("UBX", ubxArgs(changedEmail, viewer.dialect), payload)
	}
	h.broadcastCircleUUX(changedEmail, observed)
}

func (h *hub) broadcastCircleUUX(changedEmail string, observed *notificationSession) {
	changedEmail = NormalizeEmail(changedEmail)
	status, _, online := h.presenceSession(changedEmail)
	if !online || !visibleStatus(status) {
		return
	}
	for _, circleID := range h.circleIDsForJoinedUser(changedEmail) {
		membership, err := h.store.CircleMembership(circleID, changedEmail)
		if err != nil || membership.Blocking {
			continue
		}
		address := circlePresenceAddress(circleID, changedEmail)
		for _, viewer := range h.circleSessionsCopy(circleID) {
			if viewer.dialect < 11 {
				continue
			}
			if NormalizeEmail(viewer.user.Email) == changedEmail && viewer.dialect < 16 {
				continue
			}
			payload := h.composedUUXPayload(observed, viewer)
			if len(payload) == 0 {
				continue
			}
			viewer.sendPayload("UBX", []string{address}, payload)
		}
	}
}

func (h *hub) notifyPrivacyPresence(observedEmail, viewerEmail string, allowed bool) {
	status, observed, online := h.presenceSession(observedEmail)
	if !online {
		return
	}
	observedUser, err := h.store.GetUser(observedEmail)
	if err != nil {
		return
	}
	for _, viewer := range h.notificationSessions(viewerEmail) {
		flags, err := h.store.ContactFlags(viewer.user.Email, observedEmail)
		if err != nil || !flags.Forward {
			continue
		}
		if viewer.dialect >= 21 {
			h.sendMSNP21UserPresence(viewer, observedUser, status, online && allowed, "Partial")
		} else if allowed {
			args := append([]string{status}, presenceUserArgs(observedUser.Email, observedUser.DisplayName, viewer.dialect)...)
			viewer.send("NLN", h.appendPresenceDetails(args, viewer.dialect, observed)...)
		} else {
			sendFLN(viewer, observedUser.Email)
		}
	}
	if h.privacyChangeHook != nil {
		h.privacyChangeHook(observedEmail, viewerEmail, allowed)
	}
}

func (h *hub) sendInitialPresence(ns *notificationSession, trid string) {
	contacts, err := h.store.Contacts(ns.user.Email, "FL")
	if err != nil {
		return
	}
	for _, contact := range contacts {
		if ns.dialect >= 21 && !ns.serviceSubscribed(contact.Email) {
			continue
		}
		h.sendContactPresence(ns, trid, contact.Email)
	}
}

func (h *hub) sendContactPresence(ns *notificationSession, trid, email string) {
	allowed, err := h.store.AllowsContact(email, ns.user.Email)
	if err != nil || !allowed {
		return
	}
	status, observed, online := h.presenceSession(email)
	if !online {
		return
	}
	contactUser, err := h.store.GetUser(email)
	if err != nil {
		return
	}
	if ns.dialect >= 21 {
		h.sendMSNP21UserPresence(ns, contactUser, status, online, "Full")
		return
	}
	if ns.dialect >= 18 {
		args := append([]string{status}, presenceUserArgs(contactUser.Email, contactUser.DisplayName, ns.dialect)...)
		ns.send("NLN", h.appendPresenceDetails(args, ns.dialect, observed)...)
	} else {
		args := append([]string{trid, status}, presenceUserArgs(contactUser.Email, contactUser.DisplayName, ns.dialect)...)
		ns.send("ILN", h.appendPresenceDetails(args, ns.dialect, observed)...)
	}
	if ns.dialect >= 11 && observed != nil {
		if payload := h.composedUUXPayload(observed, ns); len(payload) > 0 {
			ns.sendPayload("UBX", ubxArgs(contactUser.Email, ns.dialect), payload)
		}
	}
}

const authTokenBytes = 18

func randomToken() (string, error) {
	return randomTokenBytes(authTokenBytes)
}

func randomSwitchboardToken() (string, error) {
	return randomTokenBytes(10)
}

func randomTokenBytes(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func newChat(id uint64) *chat {
	wireID, err := randomTokenBytes(16)
	if err != nil {
		wireID = fmt.Sprintf("%032x", id)
	}
	if len(wireID) > 31 {
		wireID = wireID[:31]
	}
	return &chat{id: id, wireID: wireID, participants: make(map[*switchboardSession]struct{}), emptySince: time.Now()}
}

func (h *hub) createChat(email string) (*chat, string, error) {
	token, err := randomSwitchboardToken()
	if err != nil {
		return nil, "", err
	}
	id := h.nextChatID.Add(1)
	c := newChat(id)
	h.mu.Lock()
	h.chats[id] = c
	h.tokens[token] = chatToken{chat: c, email: NormalizeEmail(email), createdAt: time.Now()}
	h.mu.Unlock()
	return c, token, nil
}

func (h *hub) createBridgeChat() *chat {
	id := h.nextChatID.Add(1)
	c := newChat(id)
	h.mu.Lock()
	h.chats[id] = c
	h.mu.Unlock()
	return c
}

func (h *hub) findMultipartyBridgeChat(groupID string) *chat {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, c := range h.chats {
		if c.multipartyGroupID() == groupID {
			return c
		}
	}
	return nil
}

func (h *hub) ensureMultipartyBridgeChat(groupID string) *chat {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.chats {
		if c.multipartyGroupID() == groupID {
			return c
		}
	}
	id := h.nextChatID.Add(1)
	c := newChat(id)
	c.setMultipartyGroupID(groupID)
	h.chats[id] = c
	return c
}

func (h *hub) chatsCopy() []*chat {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]*chat, 0, len(h.chats))
	for _, c := range h.chats {
		out = append(out, c)
	}
	return out
}

func (h *hub) findBridgeChat(senderEmail, recipientEmail string) *chat {
	senderEmail = NormalizeEmail(senderEmail)
	recipientEmail = NormalizeEmail(recipientEmail)
	h.mu.RLock()
	chats := make([]*chat, 0, len(h.chats))
	for _, c := range h.chats {
		chats = append(chats, c)
	}
	h.mu.RUnlock()
	var selected *chat
	selectedScore := 0
	for _, c := range chats {
		if c.multipartyGroupID() != "" {
			continue
		}
		score := c.bridgeChatMatch(senderEmail, recipientEmail)
		if score > selectedScore || (score == selectedScore && score > 0 && selected != nil && c.id < selected.id) {
			selected = c
			selectedScore = score
		}
	}
	return selected
}

func (h *hub) createInvite(c *chat, email string) (string, error) {
	token, err := randomSwitchboardToken()
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	h.tokens[token] = chatToken{chat: c, email: NormalizeEmail(email), createdAt: time.Now()}
	h.mu.Unlock()
	c.mu.Lock()
	if c.invitedRealUsers == nil {
		c.invitedRealUsers = make(map[string]time.Time)
	}
	c.invitedRealUsers[NormalizeEmail(email)] = time.Now()
	if c.realParticipantsLocked() == 0 {
		c.emptySince = time.Now()
	}
	c.mu.Unlock()
	return token, nil
}

func (h *hub) bindInviteRecipient(token string, recipient *notificationSession) {
	if recipient == nil || recipient.user == nil {
		return
	}
	h.mu.Lock()
	entry, ok := h.tokens[token]
	if ok && strings.EqualFold(entry.email, NormalizeEmail(recipient.user.Email)) {
		entry.recipient = recipient
		h.tokens[token] = entry
	}
	h.mu.Unlock()
}

func (h *hub) consumeToken(token, email string, sessionID ...string) (*chat, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	entry, ok := h.tokens[token]
	if !ok || !strings.EqualFold(entry.email, NormalizeEmail(email)) || (len(sessionID) != 0 && !strings.EqualFold(entry.chat.wireID, sessionID[0])) {
		return nil, errors.New("invalid switchboard token")
	}
	delete(h.tokens, token)
	entry.chat.mu.Lock()
	entry.chat.pendingJoins++
	entry.chat.mu.Unlock()
	return entry.chat, nil
}

func (h *hub) peekToken(token, email string) (*chat, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	entry, ok := h.tokens[token]
	if !ok || !strings.EqualFold(entry.email, NormalizeEmail(email)) {
		return nil, errors.New("invalid switchboard token")
	}
	return entry.chat, nil
}

func (h *hub) outstandingInviteEmails(c *chat) []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	seen := make(map[string]bool)
	emails := make([]string, 0)
	for _, entry := range h.tokens {
		if entry.chat != c || seen[entry.email] {
			continue
		}
		seen[entry.email] = true
		emails = append(emails, entry.email)
	}
	sort.Strings(emails)
	return emails
}

func (c *chat) joinBridge(server *Server, user *User) *switchboardSession {
	return c.joinBridgeKind(server, user, "msnp21")
}

func (c *chat) joinBridgeKind(server *Server, user *User, kind string) *switchboardSession {
	email := NormalizeEmail(user.Email)
	c.mu.Lock()
	for participant := range c.participants {
		if participant.bridge && NormalizeEmail(participant.user.Email) == email {
			c.mu.Unlock()
			return participant
		}
	}
	participant := &switchboardSession{server: server, user: user, chat: c, bridge: true, bridgeKind: kind}
	participant.joinOrder = c.nextJoinOrder
	c.nextJoinOrder++
	c.participants[participant] = struct{}{}
	recipients := make([]*switchboardSession, 0, len(c.participants))
	for existing := range c.participants {
		if !existing.bridge {
			recipients = append(recipients, existing)
		}
	}
	c.mu.Unlock()
	for _, recipient := range recipients {
		viewerDialect := server.hub.notificationDialectForEndpoint(recipient.user.Email, recipient.machineGUID)
		args := []string{user.Email, user.DisplayName}
		if viewerDialect >= 12 {
			args = append(args, server.hub.switchboardCapabilitiesForEndpoint(user.Email, "", viewerDialect))
		}
		recipient.send("JOI", args...)
	}
	return participant
}

func (c *chat) bridgeParticipant(email string) *switchboardSession {
	email = NormalizeEmail(email)
	c.mu.Lock()
	defer c.mu.Unlock()
	for participant := range c.participants {
		if participant.bridge && NormalizeEmail(participant.user.Email) == email {
			return participant
		}
	}
	return nil
}

func (c *chat) bridgeChatMatch(senderEmail, recipientEmail string) int {
	senderEmail = NormalizeEmail(senderEmail)
	recipientEmail = NormalizeEmail(recipientEmail)
	c.mu.Lock()
	defer c.mu.Unlock()
	hasBridge := false
	hasRecipient := false
	for participant := range c.participants {
		email := NormalizeEmail(participant.user.Email)
		if participant.bridge && email == senderEmail {
			hasBridge = true
		}
		if !participant.bridge && email == recipientEmail {
			hasRecipient = true
		}
	}
	if !hasBridge {
		return 0
	}
	if hasRecipient {
		return 2
	}
	_, recipientJoined := c.joinedRealUsers[recipientEmail]
	_, recipientInvited := c.invitedRealUsers[recipientEmail]
	if recipientJoined || recipientInvited {
		return 1
	}
	return 0
}

func (c *chat) needsBridgeInvite(recipientEmail string) bool {
	recipientEmail = NormalizeEmail(recipientEmail)
	c.mu.Lock()
	defer c.mu.Unlock()
	for participant := range c.participants {
		if !participant.bridge && NormalizeEmail(participant.user.Email) == recipientEmail {
			return false
		}
	}
	invitedAt, invited := c.invitedRealUsers[recipientEmail]
	if !invited {
		return true
	}
	joinedAt, joined := c.joinedRealUsers[recipientEmail]
	if joined && !invitedAt.After(joinedAt) {
		return true
	}
	return time.Since(invitedAt) >= switchboardTokenTTL
}

func (c *chat) realParticipantsLocked() int {
	count := 0
	for participant := range c.participants {
		if !participant.bridge {
			count++
		}
	}
	return count
}

func (c *chat) takeQueuedBridgeMessagesLocked(recipientEmail string) []bridgeQueuedMessage {
	var messages []bridgeQueuedMessage
	remaining := c.bridgeMessages[:0]
	for _, message := range c.bridgeMessages {
		if message.recipientEmail == recipientEmail {
			messages = append(messages, message)
		} else {
			remaining = append(remaining, message)
		}
	}
	c.bridgeMessages = remaining
	return messages
}

func (c *chat) sendOrQueueBridgeMessage(senderEmail, recipientEmail, displayName string, payload []byte) bridgeSendStatus {
	senderEmail = NormalizeEmail(senderEmail)
	recipientEmail = NormalizeEmail(recipientEmail)
	c.bridgeMu.Lock()
	defer c.bridgeMu.Unlock()
	c.mu.Lock()
	recipientOnline := false
	for participant := range c.participants {
		if !participant.bridge && !participant.joining && NormalizeEmail(participant.user.Email) == recipientEmail {
			recipientOnline = true
			break
		}
	}
	if !recipientOnline {
		queuedForRecipient := 0
		queuedBytes := 0
		for _, message := range c.bridgeMessages {
			if message.recipientEmail == recipientEmail {
				queuedForRecipient++
				queuedBytes += len(message.payload)
			}
		}
		if queuedForRecipient >= bridgeQueuedMessageLimit || queuedBytes+len(payload) > bridgeQueuedByteLimit {
			c.mu.Unlock()
			return bridgeSendQueueFull
		}
		c.bridgeMessages = append(c.bridgeMessages, bridgeQueuedMessage{senderEmail: senderEmail, recipientEmail: recipientEmail, displayName: displayName, payload: append([]byte(nil), payload...)})
		c.mu.Unlock()
		return bridgeSendAccepted
	}
	queued := c.takeQueuedBridgeMessagesLocked(recipientEmail)
	c.mu.Unlock()
	for _, message := range queued {
		c.broadcastBridgeMessage(message.senderEmail, message.recipientEmail, message.displayName, message.payload)
	}
	if c.broadcastBridgeMessage(senderEmail, recipientEmail, displayName, payload) {
		return bridgeSendAccepted
	}
	return bridgeSendUnavailable
}

func (c *chat) broadcastBridgeMessage(senderEmail, recipientEmail, displayName string, payload []byte) bool {
	senderEmail = NormalizeEmail(senderEmail)
	recipientEmail = NormalizeEmail(recipientEmail)
	c.mu.Lock()
	recipients := make([]*switchboardSession, 0, len(c.participants))
	for participant := range c.participants {
		if !participant.bridge && !participant.joining && NormalizeEmail(participant.user.Email) == recipientEmail {
			recipients = append(recipients, participant)
		}
	}
	sort.Slice(recipients, func(i, j int) bool { return recipients[i].joinOrder < recipients[j].joinOrder })
	c.mu.Unlock()
	delivered := false
	for _, participant := range recipients {
		if err := participant.sendPayload("MSG", []string{senderEmail, displayName}, payload); err == nil {
			delivered = true
		}
	}
	return delivered
}

func (c *chat) completeJoin(ss *switchboardSession) {
	c.bridgeMu.Lock()
	c.mu.Lock()
	if ss.joining {
		ss.joining = false
		if c.joining > 0 {
			c.joining--
		}
	}
	messages := c.takeQueuedBridgeMessagesLocked(NormalizeEmail(ss.user.Email))
	c.mu.Unlock()
	for _, message := range messages {
		c.broadcastBridgeMessage(message.senderEmail, message.recipientEmail, message.displayName, message.payload)
	}
	c.bridgeMu.Unlock()
	if c.multipartyGroupID() != "" && !ss.bridge {
		ss.server.completeMultipartyLegacyJoin(c.multipartyGroupID(), ss.user.Email)
	}
}

func (c *chat) cancelJoin() {
	c.mu.Lock()
	if c.pendingJoins > 0 {
		c.pendingJoins--
	}
	c.noteEmptyLocked()
	c.mu.Unlock()
}

func (c *chat) hasEndpoint(email, machineGUID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for participant := range c.participants {
		if strings.EqualFold(participant.user.Email, email) && participant.machineGUID == machineGUID {
			return true
		}
	}
	return false
}

func (c *chat) join(ss *switchboardSession) {
	c.mu.Lock()
	if c.pendingJoins > 0 {
		c.pendingJoins--
	}
	ss.joinOrder = c.nextJoinOrder
	c.nextJoinOrder++
	ss.joining = true
	c.joining++
	c.participants[ss] = struct{}{}
	if c.joinedRealUsers == nil {
		c.joinedRealUsers = make(map[string]time.Time)
	}
	c.joinedRealUsers[NormalizeEmail(ss.user.Email)] = time.Now()
	c.emptySince = time.Time{}
	c.mu.Unlock()
}

func (c *chat) leave(ss *switchboardSession) {
	c.mu.Lock()
	_, existed := c.participants[ss]
	delete(c.participants, ss)
	if ss.joining {
		ss.joining = false
		if c.joining > 0 {
			c.joining--
		}
	}
	lastPop := true
	lastRealPop := true
	for participant := range c.participants {
		if strings.EqualFold(participant.user.Email, ss.user.Email) {
			lastPop = false
			if !participant.bridge {
				lastRealPop = false
			}
		}
	}
	c.noteEmptyLocked()
	remaining := make([]*switchboardSession, 0, len(c.participants))
	for participant := range c.participants {
		remaining = append(remaining, participant)
	}
	c.mu.Unlock()
	if !existed {
		return
	}
	for _, participant := range remaining {
		participantDialect := ss.server.hub.notificationDialectForEndpoint(participant.user.Email, participant.machineGUID)
		if participantDialect >= 16 && ss.machineGUID != "" {
			participant.send("BYE", endpointAddress(ss.user.Email, ss.machineGUID))
		}
		if lastPop {
			participant.send("BYE", ss.user.Email)
		}
	}
	if c.multipartyGroupID() != "" && !ss.bridge && lastRealPop {
		ss.server.leaveMultipartyLegacyMember(c.multipartyGroupID(), ss.user.Email)
	}
}

func (c *chat) noteEmptyLocked() {
	if c.realParticipantsLocked() == 0 && c.pendingJoins == 0 && c.emptySince.IsZero() {
		c.emptySince = time.Now()
	}
}

func (h *hub) expireLoop(ctx context.Context) {
	ticker := time.NewTicker(switchboardSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			h.expireSwitchboardState(now)
		}
	}
}

func (h *hub) expireSwitchboardState(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for token, entry := range h.tokens {
		if now.Sub(entry.createdAt) >= switchboardTokenTTL {
			delete(h.tokens, token)
		}
	}
	for id, c := range h.chats {
		c.mu.Lock()
		emptySince := c.emptySince
		expired := c.realParticipantsLocked() == 0 && c.pendingJoins == 0 && !emptySince.IsZero() && now.Sub(emptySince) >= switchboardTokenTTL
		c.mu.Unlock()
		if !expired {
			continue
		}
		delete(h.chats, id)
		for token, entry := range h.tokens {
			if entry.chat == c {
				delete(h.tokens, token)
			}
		}
		// Messages still queued for recipients who never joined would
		// vanish with the chat. Move them to the offline mailbox so they
		// surface at the recipient's next sign-in instead.
		c.bridgeMu.Lock()
		c.mu.Lock()
		queued := append([]bridgeQueuedMessage(nil), c.bridgeMessages...)
		c.bridgeMessages = nil
		c.mu.Unlock()
		c.bridgeMu.Unlock()
		for _, message := range queued {
			if headers, body, ok := parseLegacyMIME(message.payload); ok && legacyContentType(headers) == "text/plain" {
				if text := strings.TrimRight(string(body), "\r\n"); text != "" {
					_, _ = h.store.SaveOfflineMessage(message.senderEmail, message.displayName, message.recipientEmail, text, "msnp", 1)
				}
			}
		}
	}
}

func (c *chat) distinctUserEmails() (emails []string, hasBridge bool) {
	seen := make(map[string]bool)
	c.mu.Lock()
	for participant := range c.participants {
		email := NormalizeEmail(participant.user.Email)
		if participant.bridge {
			hasBridge = true
		}
		if !seen[email] {
			seen[email] = true
			emails = append(emails, email)
		}
	}
	c.mu.Unlock()
	sort.Strings(emails)
	return emails, hasBridge
}

func (c *chat) roster(except *switchboardSession) []*switchboardSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*switchboardSession, 0, len(c.participants))
	for participant := range c.participants {
		if participant != except {
			out = append(out, participant)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].joinOrder < out[j].joinOrder })
	return out
}

func publicAddress(publicHost, listenAddr string) string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return publicHost
	}
	return net.JoinHostPort(publicHost, port)
}
