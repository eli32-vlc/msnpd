package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var switchboardTokenTTL = 2 * time.Minute
var switchboardSweepInterval = 30 * time.Second

type hub struct {
	store *Store

	mu            sync.RWMutex
	notifications map[string]map[*notificationSession]struct{}
	chats         map[uint64]*chat
	tokens        map[string]chatToken
	nextChatID    atomic.Uint64
}

type chatToken struct {
	chat      *chat
	email     string
	createdAt time.Time
}

type chat struct {
	id uint64

	mu           sync.Mutex
	participants map[*switchboardSession]struct{}
	pendingJoins int
	emptySince   time.Time
}

func newHub(store *Store) *hub {
	h := &hub{
		store:         store,
		notifications: make(map[string]map[*notificationSession]struct{}),
		chats:         make(map[uint64]*chat),
		tokens:        make(map[string]chatToken),
	}
	h.nextChatID.Store(100000000)
	return h
}

func (h *hub) addNotification(ns *notificationSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	email := NormalizeEmail(ns.user.Email)
	if h.notifications[email] == nil {
		h.notifications[email] = make(map[*notificationSession]struct{})
	}
	h.notifications[email][ns] = struct{}{}
}

func (h *hub) removeNotification(ns *notificationSession) {
	h.mu.Lock()
	email := NormalizeEmail(ns.user.Email)
	stillOnline := false
	if sessions := h.notifications[email]; sessions != nil {
		delete(sessions, ns)
		for remaining := range sessions {
			if visibleStatus(remaining.currentStatus()) {
				stillOnline = true
				break
			}
		}
		if len(sessions) == 0 {
			delete(h.notifications, email)
		}
	}
	h.mu.Unlock()
	if !stillOnline {
		h.broadcastPresence(email)
	}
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
	h.notifications[email] = map[*notificationSession]struct{}{ns: {}}
	h.mu.Unlock()
	return oldSessions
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
	sessions := h.notificationSessions(email)
	for _, ns := range sessions {
		if status := ns.currentStatus(); visibleStatus(status) {
			return status, ns, true
		}
	}
	return "FLN", nil, false
}

func presenceUserArgs(email, displayName string, dialect int) []string {
	args := []string{email}
	if dialect >= 14 {
		args = append(args, "1")
	}
	return append(args, displayName)
}

func flnArgs(email string, dialect int) []string {
	args := []string{email}
	if dialect >= 14 {
		args = append(args, "1", "0")
	}
	return args
}

func sendFLN(session *notificationSession, email string) {
	session.send("FLN", flnArgs(email, session.dialect)...)
}

func ubxArgs(email string, dialect int) []string {
	args := []string{email}
	if dialect >= 14 {
		args = append(args, "1")
	}
	return args
}

func appendPresenceDetails(args []string, viewerDialect int, observed *notificationSession) []string {
	if viewerDialect < 8 {
		return args
	}
	capabilities := "0"
	msnobj := "<msnobj/>"
	if observed != nil {
		_, observedCapabilities, observedMSNObj := observed.presenceDetails()
		if observedCapabilities != "" {
			capabilities = observedCapabilities
		}
		if observedMSNObj != "" {
			msnobj = observedMSNObj
		}
	}
	args = append(args, capabilities)
	if viewerDialect >= 9 {
		args = append(args, msnobj)
	}
	return args
}

func (h *hub) broadcastPresence(changedEmail string) {
	changedEmail = NormalizeEmail(changedEmail)
	status, observed, online := h.presenceSession(changedEmail)
	if !online {
		status = "FLN"
	}
	var pendingUUX []byte
	if online && visibleStatus(status) && observed != nil {
		pendingUUX = observed.consumePendingUUX()
	}
	for _, viewer := range h.onlineSessions() {
		if NormalizeEmail(viewer.user.Email) == changedEmail {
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
		if allowed && visibleStatus(status) {
			args := append([]string{status}, presenceUserArgs(changedUser.Email, changedUser.DisplayName, viewer.dialect)...)
			viewer.send("NLN", appendPresenceDetails(args, viewer.dialect, observed)...)
			if viewer.dialect >= 11 && len(pendingUUX) > 0 {
				viewer.sendPayload("UBX", ubxArgs(changedUser.Email, viewer.dialect), pendingUUX)
			}
		} else {
			sendFLN(viewer, changedUser.Email)
		}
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
		if value != "" {
			args = append(args, value)
		}
		viewer.send("BPR", args...)
	}
}

func (h *hub) notificationDialect(email string) int {
	for _, ns := range h.notificationSessions(email) {
		return ns.dialect
	}
	return 0
}

func (h *hub) switchboardCapabilities(email string) string {
	_, ns, online := h.presenceSession(email)
	if !online || ns == nil {
		return "0"
	}
	_, capabilities, _ := ns.presenceDetails()
	if capabilities == "" {
		return "0"
	}
	return capabilities
}

func (h *hub) broadcastUUX(changedEmail string) {
	changedEmail = NormalizeEmail(changedEmail)
	_, observed, online := h.presenceSession(changedEmail)
	if !online || observed == nil {
		return
	}
	payload := observed.uuxPayload()
	if len(payload) == 0 {
		return
	}
	for _, viewer := range h.onlineSessions() {
		if viewer.dialect < 11 || NormalizeEmail(viewer.user.Email) == changedEmail {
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
		viewer.sendPayload("UBX", ubxArgs(changedEmail, viewer.dialect), payload)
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
		if allowed {
			args := append([]string{status}, presenceUserArgs(observedUser.Email, observedUser.DisplayName, viewer.dialect)...)
			viewer.send("NLN", appendPresenceDetails(args, viewer.dialect, observed)...)
		} else {
			sendFLN(viewer, observedUser.Email)
		}
	}
}

func (h *hub) sendInitialPresence(ns *notificationSession, trid string) {
	contacts, err := h.store.Contacts(ns.user.Email, "FL")
	if err != nil {
		return
	}
	for _, contact := range contacts {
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
	args := append([]string{trid, status}, presenceUserArgs(contactUser.Email, contactUser.DisplayName, ns.dialect)...)
	ns.send("ILN", appendPresenceDetails(args, ns.dialect, observed)...)
	if ns.dialect >= 11 && observed != nil {
		if payload := observed.uuxPayload(); len(payload) > 0 {
			ns.sendPayload("UBX", ubxArgs(contactUser.Email, ns.dialect), payload)
		}
	}
}

const authTokenBytes = 18

func randomToken() (string, error) {
	buf := make([]byte, authTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (h *hub) createChat(email string) (*chat, string, error) {
	secret, err := randomToken()
	if err != nil {
		return nil, "", err
	}
	id := h.nextChatID.Add(1)
	c := &chat{id: id, participants: make(map[*switchboardSession]struct{}), emptySince: time.Now()}
	token := fmt.Sprintf("%d.%s", id, secret)
	h.mu.Lock()
	h.chats[id] = c
	h.tokens[token] = chatToken{chat: c, email: NormalizeEmail(email), createdAt: time.Now()}
	h.mu.Unlock()
	return c, token, nil
}

func (h *hub) createInvite(c *chat, email string) (string, error) {
	secret, err := randomToken()
	if err != nil {
		return "", err
	}
	token := fmt.Sprintf("%d.%s", c.id, secret)
	h.mu.Lock()
	h.tokens[token] = chatToken{chat: c, email: NormalizeEmail(email), createdAt: time.Now()}
	h.mu.Unlock()
	return token, nil
}

func (h *hub) consumeToken(token, email string, sessionID uint64) (*chat, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	entry, ok := h.tokens[token]
	if !ok || !strings.EqualFold(entry.email, NormalizeEmail(email)) || entry.chat.id != sessionID {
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

func (c *chat) cancelJoin() {
	c.mu.Lock()
	if c.pendingJoins > 0 {
		c.pendingJoins--
	}
	c.noteEmptyLocked()
	c.mu.Unlock()
}

func (c *chat) join(ss *switchboardSession) {
	c.mu.Lock()
	if c.pendingJoins > 0 {
		c.pendingJoins--
	}
	c.participants[ss] = struct{}{}
	c.emptySince = time.Time{}
	c.mu.Unlock()
}

func (c *chat) leave(ss *switchboardSession) {
	c.mu.Lock()
	_, existed := c.participants[ss]
	delete(c.participants, ss)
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
		participant.send("BYE", ss.user.Email)
	}
}

func (c *chat) noteEmptyLocked() {
	if len(c.participants) == 0 && c.pendingJoins == 0 && c.emptySince.IsZero() {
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
		expired := len(c.participants) == 0 && c.pendingJoins == 0 && !emptySince.IsZero() && now.Sub(emptySince) >= switchboardTokenTTL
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
	}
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
	return out
}

func publicAddress(publicHost, listenAddr string) string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return publicHost
	}
	return net.JoinHostPort(publicHost, port)
}
