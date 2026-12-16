package server

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// YMSG (Yahoo Messenger) frontend. Implements the binary pager protocol for
// dialects 9-16: handshake, v1 challenge authentication, buddy list sync,
// presence, instant/offline messaging, typing notifications, contact and
// ignore-list management. Accounts are shared with the rest of msnpd: a
// user's Yahoo ID is the local part of their account email.

const (
	ymsgServiceLogOn             = 0x01
	ymsgServiceLogOff            = 0x02
	ymsgServiceIsAway            = 0x03
	ymsgServiceIsBack            = 0x04
	ymsgServiceMessage           = 0x06
	ymsgServiceUserStat          = 0x0a
	ymsgServiceContactNew        = 0x0f
	ymsgServiceAddIgnore         = 0x11
	ymsgServicePingConfiguration = 0x12
	ymsgServiceMassMessage       = 0x17
	ymsgServiceNotify            = 0x4b
	ymsgServiceHandshake         = 0x4c
	ymsgServiceAuthResp          = 0x54
	ymsgServiceList              = 0x55
	ymsgServiceAuth              = 0x57
	ymsgServiceFriendAdd         = 0x83
	ymsgServiceFriendRemove      = 0x84
	ymsgServiceIgnore            = 0x85
	ymsgServiceGroupRename       = 0x89
	ymsgServicePing              = 0x8a
	ymsgServiceChatInvite        = 0x0c
	ymsgServiceConfInvite        = 0x18
	ymsgServiceConfLogon         = 0x19
	ymsgServiceConfDecline       = 0x1a
	ymsgServiceConfLogoff        = 0x1b
	ymsgServiceConfAddInvite     = 0x1c
	ymsgServiceConfMsg           = 0x1d
	ymsgServiceChatMsg           = 0x20
	// Chat-room services per the pidgin Yahoo implementation. 0x1e/0x1f
	// (ChatLogon/ChatLogoff in early documentation) are buddy-status
	// notification services, NOT room join/part — the real room flow uses
	// the 0x96-0xa1 range.
	ymsgServiceChatOnline      = 0x96
	ymsgServiceChatGoto        = 0x97
	ymsgServiceChatJoin        = 0x98
	ymsgServiceChatLeave       = 0x99
	ymsgServiceChatExit        = 0x9b
	ymsgServiceChatAddInvite   = 0x9d
	ymsgServiceChatLogout      = 0xa0
	ymsgServiceChatPing        = 0xa1
	ymsgServiceIDActivate      = 0x07
	ymsgServiceIDDeactivate    = 0x08
	ymsgServiceFileTransfer    = 0x46
	ymsgServiceP2PFileXfer     = 0x4d
	ymsgServiceVideoChat       = 0x50
	ymsgServicePictureChecksum = 0xbd
	ymsgServicePicture         = 0xbe
	ymsgServicePictureUpdate   = 0xc1
	ymsgServicePictureUpload   = 0xc2
	ymsgServiceAvatarUpdate    = 0xc7
	ymsgServicePeerToPeer      = 0x4f
	ymsgServiceContactDeny     = 0x86
	// Era-15 services per the pidgin evidence: audibles are pure
	// peer-to-peer relays (keys 4/5=from/to, 230=id, 231=text, 232=swf
	// hash); the v15 file-transfer family is signaling the server relays
	// between peers (265=transfer id, 222=action 1send/2cancel/3accept/
	// 4reject, 27/28=filename/size, one 27 per file); AUTH_REQ_15 is the
	// v15 buddy-authorization flow.
	ymsgServiceAudible         = 0xd0
	ymsgServiceAuthReq15       = 0xd6
	ymsgServiceFileTrans15     = 0xdc
	ymsgServiceFileTransInfo15 = 0xdd
	ymsgServiceFileTransAcc15  = 0xde
)

const (
	ymsgStatusAvailable  = 0x00000000
	ymsgStatusBRB        = 0x00000001
	ymsgStatusBusy       = 0x00000002
	ymsgStatusNotAtHome  = 0x00000003
	ymsgStatusNotAtDesk  = 0x00000004
	ymsgStatusOfflineMsg = 0x00000005
	ymsgStatusInvisible  = 0x0000000c
	ymsgStatusBad        = 0x0000000d
	ymsgStatusCustom     = 0x00000063
	ymsgStatusOnVacation = 0x00000007
	ymsgStatusWebLogin   = 0x5a55aa55
	ymsgStatusOffline    = 0x5a55aa56
	ymsgStatusLoginError = 0xffffffff
)

var ymsgSeparator = []byte{0xc0, 0x80}

type ymsgKeyValues struct {
	keys   []string
	values map[string][]string
}

func newYmsgKeyValues() *ymsgKeyValues {
	return &ymsgKeyValues{values: make(map[string][]string)}
}

func (kv *ymsgKeyValues) add(key, value string) {
	if _, exists := kv.values[key]; !exists {
		kv.keys = append(kv.keys, key)
	}
	kv.values[key] = append(kv.values[key], value)
}

func (kv *ymsgKeyValues) get(key string) string {
	values := kv.values[key]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func (kv *ymsgKeyValues) getAll(key string) []string {
	return kv.values[key]
}

func (kv *ymsgKeyValues) has(key string) bool {
	return len(kv.values[key]) > 0
}

func (kv *ymsgKeyValues) encode() []byte {
	var out []byte
	for _, key := range kv.keys {
		for _, value := range kv.values[key] {
			out = append(out, []byte(key)...)
			out = append(out, ymsgSeparator...)
			out = append(out, []byte(value)...)
			out = append(out, ymsgSeparator...)
		}
	}
	return out
}

func parseYmsgKeyValues(payload []byte) *ymsgKeyValues {
	kv := newYmsgKeyValues()
	if len(payload) == 0 {
		return kv
	}
	parts := splitBytes(payload, ymsgSeparator)
	if len(parts) > 0 && len(parts[len(parts)-1]) == 0 {
		parts = parts[:len(parts)-1]
	}
	for i := 0; i+1 < len(parts); i += 2 {
		kv.add(string(parts[i]), string(parts[i+1]))
	}
	return kv
}

func splitBytes(data, sep []byte) [][]byte {
	var out [][]byte
	for {
		idx := indexBytes(data, sep)
		if idx < 0 {
			out = append(out, data)
			return out
		}
		out = append(out, data[:idx])
		data = data[idx+len(sep):]
	}
}

func indexBytes(data, sep []byte) int {
	if len(sep) == 0 || len(data) < len(sep) {
		return -1
	}
	for i := 0; i+len(sep) <= len(data); i++ {
		match := true
		for j := range sep {
			if data[i+j] != sep[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

type ymsgPresence struct {
	status      uint32
	message     string
	awayMessage bool
}

type ymsgState struct {
	mu          sync.Mutex
	sessions    map[string][]*ymsgSession // keyed by lowercase yahoo id
	confs       map[string]map[string]*ymsgSession
	confInvites map[string]map[string]bool
	chatRooms   map[string]map[*ymsgSession]bool
	picChecksum map[string]string
}

func newYmsgState() *ymsgState {
	return &ymsgState{
		sessions:    make(map[string][]*ymsgSession),
		confs:       make(map[string]map[string]*ymsgSession),
		confInvites: make(map[string]map[string]bool),
		chatRooms:   make(map[string]map[*ymsgSession]bool),
		picChecksum: make(map[string]string),
	}
}

// confAdmit records that id may join the conference. Inviters admit themselves
// and each invitee when sending invitations.
func (st *ymsgState) confAdmit(confID, yahooID string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	allowed := st.confInvites[confID]
	if allowed == nil {
		allowed = make(map[string]bool)
		st.confInvites[confID] = allowed
	}
	allowed[strings.ToLower(yahooID)] = true
}

// confJoinable reports whether the session may join: creators of new
// conferences, admitted users, and existing members rejoining.
func (st *ymsgState) confJoinable(confID string, session *ymsgSession) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	id := strings.ToLower(session.yahooID)
	if members := st.confs[confID]; members != nil {
		if _, ok := members[id]; ok {
			return true
		}
	}
	if len(st.confs[confID]) == 0 && len(st.confInvites[confID]) == 0 {
		return true
	}
	return st.confInvites[confID][id]
}

func (st *ymsgState) conf(id string) map[string]*ymsgSession {
	st.mu.Lock()
	defer st.mu.Unlock()
	members := st.confs[id]
	out := make(map[string]*ymsgSession, len(members))
	for k, v := range members {
		out[k] = v
	}
	return out
}

func (st *ymsgState) confJoin(id string, session *ymsgSession) {
	st.mu.Lock()
	members := st.confs[id]
	if members == nil {
		members = make(map[string]*ymsgSession)
		st.confs[id] = members
	}
	members[strings.ToLower(session.yahooID)] = session
	st.mu.Unlock()
}

func (st *ymsgState) confLeave(id, yahooID string) {
	st.mu.Lock()
	if members := st.confs[id]; members != nil {
		delete(members, strings.ToLower(yahooID))
		if len(members) == 0 {
			delete(st.confs, id)
			delete(st.confInvites, id)
		}
	}
	st.mu.Unlock()
}

func (st *ymsgState) confRemoveAll(session *ymsgSession) {
	st.mu.Lock()
	id := strings.ToLower(session.yahooID)
	for confID, members := range st.confs {
		if _, ok := members[id]; ok {
			delete(members, id)
			if len(members) == 0 {
				delete(st.confs, confID)
				delete(st.confInvites, confID)
			}
		}
	}
	st.mu.Unlock()
}

func (st *ymsgState) add(id string, session *ymsgSession) {
	st.mu.Lock()
	st.sessions[id] = append(st.sessions[id], session)
	st.mu.Unlock()
}

func (st *ymsgState) remove(id string, session *ymsgSession) {
	st.mu.Lock()
	remaining := st.sessions[id][:0]
	for _, other := range st.sessions[id] {
		if other != session {
			remaining = append(remaining, other)
		}
	}
	if len(remaining) == 0 {
		delete(st.sessions, id)
	} else {
		st.sessions[id] = remaining
	}
	st.mu.Unlock()
}

func (st *ymsgState) lookup(id string) []*ymsgSession {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]*ymsgSession(nil), st.sessions[strings.ToLower(id)]...)
}

func (st *ymsgState) onlineIDs() map[string]bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make(map[string]bool, len(st.sessions))
	for id := range st.sessions {
		out[id] = true
	}
	return out
}

func (st *ymsgState) setPictureChecksum(yahooID, checksum string) {
	st.mu.Lock()
	st.picChecksum[strings.ToLower(yahooID)] = checksum
	st.mu.Unlock()
}

func (st *ymsgState) pictureChecksum(yahooID string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.picChecksum[strings.ToLower(yahooID)]
}

func (st *ymsgState) presenceOf(id string) (ymsgPresence, bool) {
	sessions := st.lookup(id)
	if len(sessions) == 0 {
		return ymsgPresence{}, false
	}
	// Most-available session wins: the lowest status value is the most online.
	best := sessions[0].presence()
	for _, session := range sessions[1:] {
		candidate := session.presence()
		if best.status == ymsgStatusInvisible || candidate.status < best.status {
			best = candidate
		}
	}
	if best.status == ymsgStatusInvisible {
		return ymsgPresence{}, false
	}
	return best, true
}

type ymsgSession struct {
	server    *Server
	state     *ymsgState
	conn      net.Conn
	writeMu   sync.Mutex
	closeOnce sync.Once

	dialect   int
	sessID    uint32
	challenge []byte
	user      *User
	yahooID   string

	presenceMu      sync.RWMutex
	pres            ymsgPresence
	roomsMu         sync.Mutex
	chatRoomsJoined map[string]bool
}

func (s *ymsgSession) presence() ymsgPresence {
	s.presenceMu.RLock()
	defer s.presenceMu.RUnlock()
	return s.pres
}

func (s *ymsgSession) setPresence(p ymsgPresence) {
	s.presenceMu.Lock()
	s.pres = p
	s.presenceMu.Unlock()
}

func (s *ymsgSession) send(service uint16, status uint32, sessionID uint32, kv *ymsgKeyValues) error {
	var payload []byte
	if kv != nil {
		payload = kv.encode()
	}
	if len(payload) > 0xffff {
		payload = payload[:0xffff]
	}
	buf := make([]byte, 0, 20+len(payload))
	buf = append(buf, 'Y', 'M', 'S', 'G')
	buf = append(buf, 0, 0, 0, 0) // version + vendor zeroed, matching the reference implementation
	var header [12]byte
	binary.BigEndian.PutUint16(header[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(header[2:4], service)
	binary.BigEndian.PutUint32(header[4:8], uint32(status))
	binary.BigEndian.PutUint32(header[8:12], sessionID)
	buf = append(buf, header[:]...)
	buf = append(buf, payload...)
	s.writeMu.Lock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := s.conn.Write(buf)
	_ = s.conn.SetWriteDeadline(time.Time{})
	s.writeMu.Unlock()
	return err
}

func (s *ymsgSession) close() {
	s.leaveAllChatRooms()
	s.closeOnce.Do(func() {
		_ = s.conn.Close()
		if s.yahooID != "" {
			s.state.confRemoveAll(s)
			s.state.remove(strings.ToLower(s.yahooID), s)
			if len(s.state.lookup(s.yahooID)) == 0 {
				s.broadcastPresenceToContacts(ymsgPresence{status: ymsgStatusOffline}, false)
				if s.user != nil {
					s.server.hub.broadcastPresence(s.user.Email)
				}
			}
		}
	})
}

// broadcastPresenceToContacts notifies every signed-in YMSG user whose forward
// list contains this user about a presence change.
// broadcastPresenceToContacts mirrors Escargot's presence notification wiring:
// sign-on uses LogOn, sign-out uses LogOff, and status changes while online
// use IsAway/IsBack. Real clients key presence rendering off the service id.
func (s *ymsgSession) broadcastPresenceToContacts(p ymsgPresence, online bool) {
	broadcastPresenceToWatchers(s, p, online, 0)
}

func broadcastPresenceToWatchers(s *ymsgSession, p ymsgPresence, online bool, changeService uint16) {
	for _, watcherID := range s.watchersOf(s.yahooID) {
		for _, watcher := range s.state.lookup(watcherID) {
			kv := newYmsgKeyValues()
			service := changeService
			if online && service == 0 {
				service = ymsgServiceLogOn
				kv.add("0", watcherID)
			}
			kv.add("7", s.yahooID)
			if online {
				kv.add("13", "1")
				// Display-picture checksum, so watchers re-fetch when it
				// changes (pidgin reads key 192 out of status frames).
				if checksum := s.state.pictureChecksum(s.yahooID); checksum != "" {
					kv.add("192", checksum)
				}
				if p.status == ymsgStatusCustom && p.message != "" {
					kv.add("10", strconv.Itoa(ymsgStatusCustom))
					kv.add("11", "0")
					kv.add("19", p.message)
					if p.awayMessage {
						kv.add("47", "1")
					} else {
						kv.add("47", "0")
					}
				} else {
					kv.add("10", strconv.Itoa(int(p.status)))
					kv.add("11", "0")
				}
			} else {
				service = ymsgServiceLogOff
				kv.add("10", strconv.Itoa(ymsgStatusAvailable))
				kv.add("11", "0")
			}
			watcher.send(service, ymsgStatusBRB, watcher.sessID, kv)
		}
	}
}

// watchersOf returns the Yahoo IDs of online YMSG users who have id on their
// forward contact list.
func (s *ymsgSession) watchersOf(id string) []string {
	online := s.state.onlineIDs()
	out := make([]string, 0, 4)
	email := s.emailForYahooID(id)
	if email == "" {
		return out
	}
	for watcherID := range online {
		watcherEmail := s.emailForYahooID(watcherID)
		if watcherEmail == "" || strings.EqualFold(watcherEmail, email) {
			continue
		}
		contacts, err := s.server.store.Contacts(watcherEmail, "FL")
		if err != nil {
			continue
		}
		for _, contact := range contacts {
			if strings.EqualFold(contact.Email, email) && !contact.Block {
				out = append(out, watcherID)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func (s *ymsgSession) emailForYahooID(id string) string {
	emails, err := s.server.store.EmailsByLocalPart(id, 1)
	if err != nil || len(emails) == 0 {
		return ""
	}
	return emails[0]
}

func ymsgEmailToID(email string) string {
	localPart, _, _ := strings.Cut(email, "@")
	return localPart
}

func generateYmsgChallenge() []byte {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return []byte(y64Encode(buf))
}

// verifyYmsgChallengeV1 implements the YMSG9/10 challenge-response verification
// documented in the protocol references: seed-derived byte ordering over the
// Y64-encoded unsalted MD5 and MD5-crypt password hashes.
func verifyYmsgChallengeV1(yahooID string, challenge, passMD5, passMD5Crypt, resp6, resp96 []byte) bool {
	if len(challenge) == 0 || len(resp6) == 0 || len(resp96) == 0 {
		return false
	}
	seedVal := (int(challenge[15]) % 8) % 5
	var checksumIdx int
	switch seedVal {
	case 0:
		checksumIdx = 7
	case 1:
		checksumIdx = 9
	case 2:
		checksumIdx = 15
	case 3:
		checksumIdx = 1
	default:
		checksumIdx = 3
	}
	checksum := challenge[int(challenge[checksumIdx])%16 : int(challenge[checksumIdx])%16+1]
	id := []byte(yahooID)
	var hashP, hashC []byte
	switch seedVal {
	case 0:
		hashP = concat(checksum, passMD5, id, challenge)
		hashC = concat(checksum, passMD5Crypt, id, challenge)
	case 1:
		hashP = concat(checksum, id, challenge, passMD5)
		hashC = concat(checksum, id, challenge, passMD5Crypt)
	case 2:
		hashP = concat(checksum, challenge, passMD5, id)
		hashC = concat(checksum, challenge, passMD5Crypt, id)
	case 3:
		hashP = concat(checksum, id, passMD5, challenge)
		hashC = concat(checksum, id, passMD5Crypt, challenge)
	default:
		hashP = concat(checksum, passMD5, challenge, id)
		hashC = concat(checksum, passMD5Crypt, challenge, id)
	}
	sumP := md5.Sum(hashP)
	sumC := md5.Sum(hashC)
	return string(resp6) == y64Encode(sumP[:]) && string(resp96) == y64Encode(sumC[:])
}

func concat(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func (s *ymsgSession) handleHandshake(kv *ymsgKeyValues) {
	s.send(ymsgServiceHandshake, ymsgStatusBRB, 0, nil)
}

func (s *ymsgSession) handleAuth(kv *ymsgKeyValues) {
	yahooID := kv.get("1")
	if yahooID == "" || len(yahooID) > 256 {
		s.close()
		return
	}
	s.challenge = generateYmsgChallenge()
	reply := newYmsgKeyValues()
	reply.add("1", yahooID)
	reply.add("94", string(s.challenge))
	if s.dialect >= 11 {
		reply.add("13", "1")
	}
	s.send(ymsgServiceAuth, ymsgStatusBRB, s.sessID, reply)
}

func (s *ymsgSession) authError(activeID, yahooID string, code int) {
	reply := newYmsgKeyValues()
	reply.add("1", activeID)
	reply.add("66", strconv.Itoa(code))
	reply.add("0", yahooID)
	s.send(ymsgServiceAuthResp, ymsgStatusLoginError, s.sessID, reply)
	s.close()
}

func (s *ymsgSession) handleAuthResp(kv *ymsgKeyValues) {
	yahooID := kv.get("0")
	activeID := kv.get("1")
	if yahooID == "" {
		yahooID = activeID
	}
	if yahooID == "" || activeID == "" {
		s.authError(activeID, yahooID, ymsgStatusNotAtHome)
		return
	}
	user, passMD5, passCrypt, err := s.server.store.yahooLoginMaterial(yahooID)
	if err != nil || user == nil {
		s.authError(activeID, yahooID, ymsgStatusNotAtHome)
		return
	}
	y64MD5 := y64Encode(passMD5)
	cryptSum := md5.Sum([]byte(passCrypt))
	y64Crypt := y64Encode(cryptSum[:])
	if !verifyYmsgChallengeV1(yahooID, s.challenge, []byte(y64MD5), []byte(y64Crypt), []byte(kv.get("6")), []byte(kv.get("96"))) {
		s.authError(activeID, yahooID, ymsgStatusBad)
		return
	}
	s.user = user
	s.yahooID = yahooUsernameForEmail(user.Email)
	if s.yahooID == "" {
		s.yahooID = yahooID
	}
	s.setPresence(ymsgPresence{status: ymsgStatusAvailable})
	for _, previous := range s.state.lookup(s.yahooID) {
		previous.send(ymsgServiceLogOff, ymsgStatusLoginError, previous.sessID, nil)
		previous.close()
	}
	s.state.add(strings.ToLower(s.yahooID), s)
	defer s.server.hub.broadcastPresence(s.user.Email)
	s.sendBuddyList()
	if s.dialect >= 10 {
		pingConfig := newYmsgKeyValues()
		pingConfig.add("143", "60")
		pingConfig.add("144", "13")
		s.send(ymsgServicePingConfiguration, ymsgStatusAvailable, s.sessID, pingConfig)
	}
	s.sendOfflineMessages()
}

// federatedPresenceOf reports a contact's effective presence across both
// frontends: Yahoo sessions first, then Messenger presence mapped into the
// pager status space, so federated contacts render online in the roster.
func (s *ymsgSession) federatedPresenceOf(contactEmail, contactID string) (ymsgPresence, bool) {
	if p, online := s.state.presenceOf(contactID); online {
		return p, true
	}
	if allowed, err := s.server.store.AllowsContact(contactEmail, s.user.Email); err != nil || !allowed {
		return ymsgPresence{}, false
	}
	status, online := s.server.hub.presence(contactEmail)
	if !online {
		return ymsgPresence{}, false
	}
	switch status {
	case "NLN":
		return ymsgPresence{status: ymsgStatusAvailable}, true
	case "BSY":
		return ymsgPresence{status: ymsgStatusBusy}, true
	default:
		return ymsgPresence{status: ymsgStatusBRB, awayMessage: true}, true
	}
}

func (s *ymsgSession) sendBuddyList() {
	store := s.server.store
	contacts, err := store.Contacts(s.user.Email, "FL")
	if err != nil {
		contacts = nil
	}
	groups, _ := store.Groups(s.user.Email)
	groupNames := make(map[int]string)
	for _, group := range groups {
		groupNames[group.ID] = group.Name
	}
	membersByGroup := make(map[int][]string)
	var groupless []string
	online := s.state.onlineIDs()
	_ = online
	for _, contact := range contacts {
		if contact.Block || contact.Deleted {
			continue
		}
		contactID := ymsgEmailToID(contact.Email)
		if contactID == "" {
			continue
		}
		groupIDs, err := store.ContactGroups(s.user.Email, contact.Email)
		if err != nil || len(groupIDs) == 0 {
			groupless = append(groupless, contactID)
			continue
		}
		for _, groupID := range groupIDs {
			membersByGroup[groupID] = append(membersByGroup[groupID], contactID)
		}
	}
	var listFormat strings.Builder
	groupIDsSorted := make([]int, 0, len(membersByGroup))
	for groupID := range membersByGroup {
		groupIDsSorted = append(groupIDsSorted, groupID)
	}
	sort.Ints(groupIDsSorted)
	for _, groupID := range groupIDsSorted {
		name := groupNames[groupID]
		if name == "" {
			continue
		}
		members := membersByGroup[groupID]
		sort.Strings(members)
		listFormat.WriteString(name + ":" + strings.Join(members, ",") + "\n")
	}
	if len(groupless) > 0 {
		sort.Strings(groupless)
		listFormat.WriteString("(No Group):" + strings.Join(groupless, ",") + "\n")
	}
	blocked, _ := store.Contacts(s.user.Email, "BL")
	ignoreIDs := make([]string, 0, len(blocked))
	for _, contact := range blocked {
		if id := ymsgEmailToID(contact.Email); id != "" && !contact.Deleted {
			ignoreIDs = append(ignoreIDs, id)
		}
	}
	sort.Strings(ignoreIDs)

	kv := newYmsgKeyValues()
	kv.add("87", listFormat.String())
	kv.add("88", strings.Join(ignoreIDs, ","))
	kv.add("89", s.yahooID)
	token, _ := s.server.store.CreateAuthTokenWithSecret(s.user.Email, 24*time.Hour, tokenDomainYmsgCookie, "")
	if token == "" {
		token = strings.Repeat("x", 32)
	}
	domain := s.server.cfg.PublicHost
	expiry := time.Now().Add(24 * time.Hour).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	kv.add("59", fmt.Sprintf("Y\tv=1&n=&l=%s&p=&r=&lg=&intl=&np=; expires=%s; path=/; domain=%s", ymsgEncodeIDCookie(s.yahooID), expiry, domain))
	kv.add("59", fmt.Sprintf("T\tz=%s&a=&sk=%s&ks=%s&kt=&ku=&d=%s; expires=%s; path=/; domain=%s", token, token, token, token, expiry, domain))
	kv.add("59", "C\tmg=1")
	kv.add("3", s.yahooID)
	kv.add("90", "1")
	kv.add("100", "0")
	kv.add("101", "")
	kv.add("102", "")
	kv.add("93", "86400")
	s.send(ymsgServiceList, ymsgStatusAvailable, s.sessID, kv)

	// LogOn carries the presence of every online contact on the buddy list.
	logon := newYmsgKeyValues()
	logon.add("0", s.yahooID)
	logon.add("1", s.yahooID)
	onlineContacts := make([]string, 0)
	for _, contact := range contacts {
		if contact.Block || contact.Deleted {
			continue
		}
		contactID := ymsgEmailToID(contact.Email)
		if contactID == "" {
			continue
		}
		if _, ok := s.federatedPresenceOf(contact.Email, contactID); ok {
			onlineContacts = append(onlineContacts, contactID)
		}
	}
	sort.Strings(onlineContacts)
	logon.add("8", strconv.Itoa(len(onlineContacts)))
	for _, contactID := range onlineContacts {
		contactEmail := s.emailForYahooID(contactID)
		presence, _ := s.federatedPresenceOf(contactEmail, contactID)
		logon.add("7", contactID)
		logon.add("13", "1")
		if presence.status == ymsgStatusCustom && presence.message != "" {
			logon.add("10", strconv.Itoa(ymsgStatusCustom))
			logon.add("11", "0")
			logon.add("19", presence.message)
			if presence.awayMessage {
				logon.add("47", "1")
			} else {
				logon.add("47", "0")
			}
		} else {
			logon.add("10", strconv.Itoa(int(presence.status)))
			logon.add("11", "0")
		}
	}
	s.send(ymsgServiceLogOn, ymsgStatusAvailable, s.sessID, logon)

	// Tell contacts watching this user that they are now online.
	s.broadcastPresenceToContacts(s.presence(), true)
}

func ymsgEncodeIDCookie(id string) string {
	// Yahoo obfuscates the ID in the Y cookie by swapping letter pairs; the
	// exact substitution is cosmetic for server operation, keep it simple.
	return strings.ReplaceAll(id, "/", "%2F")
}

func (s *ymsgSession) sendOfflineMessages() {
	messages, err := s.server.store.OfflineMessages(s.user.Email)
	if err != nil || len(messages) == 0 {
		return
	}
	// Pack messages into frames that fit the 16-bit length field and delete
	// only the ones written successfully; anything unsent stays in the
	// mailbox for the next sign-in.
	kv := newYmsgKeyValues()
	ids := make([]string, 0, len(messages))
	flush := func() {
		if len(ids) == 0 {
			return
		}
		if err := s.send(ymsgServiceMessage, ymsgStatusOfflineMsg, s.sessID, kv); err == nil {
			_, _ = s.server.store.DeleteOfflineMessages(s.user.Email, ids)
		}
		kv = newYmsgKeyValues()
		ids = ids[:0]
	}
	for _, message := range messages {
		senderID := ymsgEmailToID(message.SenderEmail)
		if senderID == "" {
			continue
		}
		trial := newYmsgKeyValues()
		trial.add("31", "6")
		trial.add("32", "6")
		trial.add("4", senderID)
		trial.add("5", s.yahooID)
		trial.add("14", message.Body)
		trial.add("15", strconv.FormatInt(message.SentAt.Unix(), 10))
		trial.add("97", "1")
		if len(kv.encode())+len(trial.encode()) > 0xff00 && len(ids) > 0 {
			flush()
		}
		ids = append(ids, message.ID)
		kv.add("31", "6")
		kv.add("32", "6")
		kv.add("4", senderID)
		kv.add("5", s.yahooID)
		kv.add("14", message.Body)
		kv.add("15", strconv.FormatInt(message.SentAt.Unix(), 10))
		kv.add("97", "1")
	}
	flush()
}

func validYmsgStatus(status uint32) bool {
	switch status {
	case ymsgStatusAvailable, ymsgStatusBRB, ymsgStatusBusy, ymsgStatusNotAtHome,
		0x04, 0x05, 0x06, 0x07, 0x08, 0x09, ymsgStatusInvisible, ymsgStatusCustom, 0x3e7:
		return true
	}
	return false
}

func (s *ymsgSession) propagatePresence() {
	if s.user != nil {
		defer s.server.hub.broadcastPresence(s.user.Email)
	}
	p := s.presence()
	if p.status == ymsgStatusInvisible {
		s.broadcastPresenceToContacts(p, false)
		return
	}
	changeService := uint16(ymsgServiceIsBack)
	if p.status != ymsgStatusAvailable || p.message != "" {
		changeService = ymsgServiceIsAway
	}
	broadcastPresenceToWatchers(s, p, true, changeService)
}

func (s *ymsgSession) handleIsAway(kv *ymsgKeyValues) {
	status, err := strconv.Atoi(kv.get("10"))
	if err != nil || !validYmsgStatus(uint32(status)) {
		return
	}
	message := kv.get("19")
	if len(message) > 256 {
		message = message[:256]
	}
	p := ymsgPresence{status: uint32(status), message: message, awayMessage: kv.get("47") == "1"}
	s.setPresence(p)
	s.propagatePresence()
}

func (s *ymsgSession) handleIsBack(status uint32) {
	if !validYmsgStatus(status) {
		status = ymsgStatusAvailable
	}
	s.setPresence(ymsgPresence{status: status})
	s.propagatePresence()
}

func (s *ymsgSession) handleMessage(kv *ymsgKeyValues) {
	s.server.countMessageReceived()
	targets := kv.getAll("5")
	if len(targets) == 0 {
		if target := kv.get("5"); target != "" {
			targets = []string{target}
		}
	}
	text := kv.get("14")
	if text == "" || len(text) > 4000 {
		return
	}
	utf8 := kv.get("97")
	if utf8 == "" {
		utf8 = "1"
	}
	for _, target := range targets {
		s.deliverMessage(target, text, utf8)
	}
}

func (s *ymsgSession) deliverMessage(targetID, text, utf8 string) {
	targetEmail := s.emailForYahooID(targetID)
	if targetEmail == "" {
		return
	}
	if blocked, _ := s.server.store.Contacts(targetEmail, "BL"); len(blocked) > 0 {
		for _, entry := range blocked {
			if !entry.Deleted && strings.EqualFold(entry.Email, s.user.Email) {
				return
			}
		}
	}
	targetSessions := s.state.lookup(targetID)
	if len(targetSessions) == 0 {
		// Federation: the account may be online on the MSNP frontend — the
		// 2006-2009 Yahoo/Windows Live interoperability made cross-network
		// messaging real, and msnpd hosts both sides of it.
		if s.server.deliverYmsgMessageToMSNP(s.user, targetEmail, text) {
			return
		}
		_, _ = s.server.store.SaveOfflineMessage(s.user.Email, s.user.DisplayName, targetEmail, text, "ymsg", 1)
		return
	}
	for _, target := range targetSessions {
		s.server.countMessageSent()
		kv := newYmsgKeyValues()
		kv.add("5", targetID)
		kv.add("4", s.yahooID)
		kv.add("14", text)
		// IMVironment keys the official client needs to render the text.
		kv.add("63", ";0")
		kv.add("64", "0")
		kv.add("97", utf8)
		target.send(ymsgServiceMessage, ymsgStatusBRB, target.sessID, kv)
	}
}

// handleVideoChat answers service 0x50 with a webcam authentication token,
// reconstructing the flow documented in Escargot's (disabled) reference
// implementation: keys 1 and 5 echo the local Yahoo ID and key 61 carries a
// 24-hour token the client presents when it connects to the video relay.
// The relay media format itself is undecodable; the token flow is the
// observable, implementable part.
func (s *ymsgSession) handleVideoChat(kv *ymsgKeyValues) {
	if s.user == nil {
		return
	}
	yahooID := yahooUsernameForEmail(s.user.Email)
	if yahooID == "" {
		yahooID = kv.get("1")
	}
	token, err := s.server.store.CreateAuthTokenWithSecret(s.user.Email, 24*time.Hour, tokenDomainYmsgWebcam, "")
	if err != nil {
		return
	}
	reply := newYmsgKeyValues()
	reply.add("1", yahooID)
	reply.add("5", yahooID)
	reply.add("61", token)
	s.send(ymsgServiceVideoChat, ymsgStatusBRB, s.sessID, reply)
}

func (s *ymsgSession) handleNotify(kv *ymsgKeyValues) {
	targetID := kv.get("5")
	if targetID == "" {
		return
	}
	for _, target := range s.state.lookup(targetID) {
		reply := newYmsgKeyValues()
		reply.add("4", s.yahooID)
		reply.add("5", targetID)
		if v := kv.get("49"); v != "" {
			reply.add("49", v)
		}
		if v := kv.get("13"); v != "" {
			reply.add("13", v)
		}
		target.send(ymsgServiceNotify, ymsgStatusBRB, target.sessID, reply)
	}
}

func (s *ymsgSession) handleFriendAdd(kv *ymsgKeyValues) {
	contactID := kv.get("7")
	buddyGroup := kv.get("65")
	reply := newYmsgKeyValues()
	reply.add("1", s.yahooID)
	reply.add("7", contactID)
	reply.add("65", buddyGroup)
	if contactID == "" || len(contactID) > 256 || strings.EqualFold(contactID, s.yahooID) {
		reply.add("66", "1")
		s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
		return
	}
	contactEmail := s.emailForYahooID(contactID)
	if contactEmail == "" {
		reply.add("66", "3") // user does not exist
		s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
		return
	}
	existing, _ := s.server.store.Contacts(s.user.Email, "FL")
	already := false
	for _, contact := range existing {
		if strings.EqualFold(contact.Email, contactEmail) && !contact.Deleted {
			already = true
			break
		}
	}
	if already {
		reply.add("66", "2") // already on list
		s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
		return
	}
	if buddyGroup != "" && buddyGroup != "(No Group)" {
		groupID := 0
		groups, _ := s.server.store.Groups(s.user.Email)
		for _, group := range groups {
			if group.Name == buddyGroup {
				groupID = group.ID
				break
			}
		}
		if groupID == 0 {
			created, _, err := s.server.store.AddGroup(s.user.Email, buddyGroup)
			if err == nil && created != nil {
				groupID = created.ID
			}
		}
		if groupID != 0 {
			if _, err := s.server.store.AddContactToGroup(s.user.Email, contactEmail, contactID, groupID); err != nil {
				reply.add("66", "1")
				s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
				return
			}
		} else if _, err := s.server.store.AddContact(s.user.Email, "FL", contactEmail, contactID); err != nil {
			reply.add("66", "1")
			s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
			return
		}
	} else if _, err := s.server.store.AddContact(s.user.Email, "FL", contactEmail, contactID); err != nil {
		reply.add("66", "1")
		s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
		return
	}
	// Notify the client of the new contact's current presence.
	if presence, online := s.state.presenceOf(contactID); online {
		presenceKV := newYmsgKeyValues()
		presenceKV.add("0", s.yahooID)
		presenceKV.add("7", contactID)
		if presence.status == ymsgStatusCustom && presence.message != "" {
			presenceKV.add("10", strconv.Itoa(ymsgStatusCustom))
			presenceKV.add("11", "0")
			presenceKV.add("19", presence.message)
		} else {
			presenceKV.add("10", strconv.Itoa(int(presence.status)))
			presenceKV.add("11", "0")
		}
		s.send(ymsgServiceLogOn, ymsgStatusBRB, s.sessID, presenceKV)
	}
	reply.add("66", "0")
	s.send(ymsgServiceFriendAdd, ymsgStatusBRB, s.sessID, reply)
	s.sendBuddyList()
	// The added party gets a contact-request notification when online.
	for _, target := range s.state.lookup(contactID) {
		notify := newYmsgKeyValues()
		notify.add("1", contactID)
		notify.add("3", s.yahooID)
		if msg := kv.get("14"); msg != "" {
			notify.add("14", msg)
		}
		notify.add("15", strconv.FormatInt(time.Now().Unix(), 10))
		target.send(ymsgServiceContactNew, ymsgStatusNotAtHome, target.sessID, notify)
	}
}

func (s *ymsgSession) handleContactDeny(kv *ymsgKeyValues) {
	adderID := kv.get("7")
	denyMessage := kv.get("14")
	adderEmail := s.emailForYahooID(adderID)
	if adderEmail == "" {
		return
	}
	// Revoke the adder's forward relationship only while the request is
	// unanswered: once this user has added them back, the relationship is
	// established and denial packets no longer affect it.
	established := false
	if own, err := s.server.store.Contacts(s.user.Email, "FL"); err == nil {
		for _, contact := range own {
			if strings.EqualFold(contact.Email, adderEmail) && !contact.Deleted {
				established = true
			}
		}
	}
	if !established {
		_, _ = s.server.store.RemoveContact(adderEmail, "FL", s.user.Email)
	}
	for _, target := range s.state.lookup(adderID) {
		notify := newYmsgKeyValues()
		notify.add("1", adderID)
		notify.add("3", s.yahooID)
		if denyMessage != "" {
			notify.add("14", denyMessage)
		}
		target.send(ymsgServiceContactNew, ymsgStatusOnVacation, target.sessID, notify)
	}
}

func (s *ymsgSession) handleFriendRemove(kv *ymsgKeyValues) {
	contactID := kv.get("7")
	buddyGroup := kv.get("65")
	contactEmail := s.emailForYahooID(contactID)
	if contactEmail != "" {
		removedFromGroup := false
		if buddyGroup != "" && buddyGroup != "(No Group)" {
			groups, _ := s.server.store.Groups(s.user.Email)
			for _, group := range groups {
				if group.Name == buddyGroup {
					if _, err := s.server.store.RemoveContactFromGroup(s.user.Email, contactEmail, group.ID); err == nil {
						removedFromGroup = true
					}
					break
				}
			}
		}
		if !removedFromGroup {
			_, _ = s.server.store.RemoveContact(s.user.Email, "FL", contactEmail)
		} else {
			remaining, _ := s.server.store.ContactGroups(s.user.Email, contactEmail)
			if len(remaining) == 0 {
				_, _ = s.server.store.RemoveContact(s.user.Email, "FL", contactEmail)
			}
		}
	}
	reply := newYmsgKeyValues()
	reply.add("1", s.yahooID)
	reply.add("66", "0")
	reply.add("7", contactID)
	reply.add("65", buddyGroup)
	s.send(ymsgServiceFriendRemove, ymsgStatusBRB, s.sessID, reply)
	s.sendBuddyList()
}

func (s *ymsgSession) handleIgnore(kv *ymsgKeyValues) {
	targetID := kv.get("7")
	mode := kv.get("13")
	reply := newYmsgKeyValues()
	reply.add("0", s.yahooID)
	reply.add("7", targetID)
	reply.add("13", mode)
	targetEmail := s.emailForYahooID(targetID)
	if targetEmail == "" {
		reply.add("66", "3")
		s.send(ymsgServiceIgnore, ymsgStatusBRB, s.sessID, reply)
		return
	}
	switch mode {
	case "1":
		if _, err := s.server.store.AddContact(s.user.Email, "BL", targetEmail, targetID); err != nil {
			reply.add("66", "2")
			s.send(ymsgServiceIgnore, ymsgStatusBRB, s.sessID, reply)
			return
		}
	case "2":
		_, _ = s.server.store.RemoveContact(s.user.Email, "BL", targetEmail)
	default:
		return
	}
	s.send(ymsgServiceAddIgnore, ymsgStatusBRB, s.sessID, nil)
	reply.add("66", "0")
	s.send(ymsgServiceIgnore, ymsgStatusBRB, s.sessID, reply)
	s.sendBuddyList()
}

func (s *ymsgSession) handleGroupRename(kv *ymsgKeyValues) {
	oldName := kv.get("65")
	newName := kv.get("67")
	if oldName != "" && newName != "" && len(newName) <= 64 && oldName != "(No Group)" && newName != "(No Group)" {
		groups, _ := s.server.store.Groups(s.user.Email)
		for _, group := range groups {
			if group.Name == oldName {
				_, _ = s.server.store.RenameGroup(s.user.Email, group.ID, newName)
				break
			}
		}
	}
	reply := newYmsgKeyValues()
	reply.add("1", s.yahooID)
	reply.add("66", "0")
	reply.add("67", newName)
	reply.add("65", oldName)
	s.send(ymsgServiceGroupRename, ymsgStatusBRB, s.sessID, reply)
	s.sendBuddyList()
}

func (s *ymsgSession) handleUserStat() {
	p := s.presence()
	kv := newYmsgKeyValues()
	kv.add("0", s.yahooID)
	kv.add("1", s.yahooID)
	kv.add("8", "0")
	s.send(ymsgServiceUserStat, p.status, s.sessID, kv)
}

func (s *ymsgSession) handlePing() {
	kv := newYmsgKeyValues()
	kv.add("1", s.yahooID)
	s.send(ymsgServicePing, ymsgStatusAvailable, s.sessID, kv)
}

const ymsgHelperReply = "This is the msnpd Yahoo! Messenger server. I cannot help you with account issues, but you can message other users on this server normally."

func mustGroups(store *Store, email string) []Group {
	groups, _ := store.Groups(email)
	return groups
}

// handleAuthReq15 implements the v15 buddy-authorization flow (service
// 0xd6) from the pidgin evidence:
//
//   - A client answers an add request with keys 1=me, 5=who, 13=1
//     (authorize) or 13=2 (decline, with optional 97/14 message), 334=0.
//     The server rewrites the frame to the response shape — status 1,
//     key 4 carrying the responder — and relays it to the requester.
//   - When the response is an authorization, both sides become contacts
//     (mirroring the era's mutual-add semantics), as with the legacy
//     authorization flow.
func (s *ymsgSession) handleAuthReq15(service uint16, kv *ymsgKeyValues) {
	if s.user == nil {
		return
	}
	who := kv.get("5")
	if who == "" {
		return
	}
	response := kv.get("13")
	yahooID := yahooUsernameForEmail(s.user.Email)
	out := newYmsgKeyValues()
	// Response frames carry key 4 = the responding party, key 13 = the
	// answer, and the decline message in 14 with 97=utf8.
	out.add("4", yahooID)
	out.add("13", response)
	if response == "2" {
		if v := kv.get("97"); v != "" {
			out.add("97", v)
		}
		out.add("14", kv.get("14"))
	}
	// Bind the response to a real pending request: the requester must
	// already carry the responder on their forward list, or anyone could
	// mint mutual contacts with accounts that never asked. On a decline
	// the pending edge comes out again so it cannot reappear at the
	// requester's next sign-in.
	if targetUser, _, _, err := s.server.store.yahooLoginMaterial(who); err == nil && targetUser != nil {
		pending := false
		if forward, ferr := s.server.store.Contacts(targetUser.Email, "FL"); ferr == nil {
			for _, entry := range forward {
				if !entry.Deleted && strings.EqualFold(entry.Email, s.user.Email) {
					pending = true
					break
				}
			}
		}
		switch {
		case response == "1" && pending:
			_, _ = s.server.store.AddContact(s.user.Email, "FL", targetUser.Email, "")
		case response == "2" && pending:
			// A decline only revokes the pending edge while the responder
			// has not independently added the requester.
			mutual := false
			if reverse, rerr := s.server.store.Contacts(s.user.Email, "FL"); rerr == nil {
				for _, entry := range reverse {
					if !entry.Deleted && strings.EqualFold(entry.Email, targetUser.Email) {
						mutual = true
						break
					}
				}
			}
			if !mutual {
				for _, group := range mustGroups(s.server.store, targetUser.Email) {
					_, _ = s.server.store.RemoveContactFromGroup(targetUser.Email, s.user.Email, group.ID)
				}
				_, _ = s.server.store.RemoveContact(targetUser.Email, "FL", s.user.Email)
			}
		}
	}
	for _, target := range s.state.lookup(who) {
		target.send(service, 1, target.sessID, out)
	}
}

func (s *ymsgSession) forwardToID(service uint16, kv *ymsgKeyValues) {
	targetID := kv.get("5")
	if targetID == "" {
		return
	}
	// Server-to-client frames identify the sender in key 4 — clients
	// transmit with key 1 and read key 4, so an unmodified relay both
	// drops in pidgin and lets a forger impersonate anyone. Rewrite the
	// sender keys, bound to the authenticated session identity.
	out := newYmsgKeyValues()
	for _, key := range kv.keys {
		if key == "1" || key == "4" {
			continue
		}
		for _, value := range kv.values[key] {
			out.add(key, value)
		}
	}
	out.add("1", kv.get("5"))
	out.add("4", s.yahooID)
	for _, target := range s.state.lookup(targetID) {
		target.send(service, ymsgStatusBRB, target.sessID, out)
	}
}

func (s *ymsgSession) handleConfInvite(kv *ymsgKeyValues) {
	s.server.logf("ymsg conf invite from %s: keys=%v", s.yahooID, kv.values)
	confID := kv.get("57")
	if confID == "" || len(confID) > 64 {
		return
	}
	s.state.confAdmit(confID, s.yahooID)
	for _, admitted := range append(append([]string(nil), kv.getAll("52")...), strings.Split(kv.get("51"), ",")...) {
		if strings.TrimSpace(admitted) != "" {
			s.state.confAdmit(confID, strings.TrimSpace(admitted))
		}
	}
	s.state.confJoin(confID, s)
	inviteMsg := kv.get("58")
	voice := kv.get("13")
	if voice == "" {
		voice = "0"
	}
	invitees := append([]string(nil), kv.getAll("52")...)
	if extra := kv.get("51"); extra != "" {
		invitees = append(invitees, strings.Split(extra, ",")...)
	}
	members := s.state.conf(confID)
	for _, inviteeID := range invitees {
		inviteeID = strings.TrimSpace(inviteeID)
		if inviteeID == "" || strings.EqualFold(inviteeID, s.yahooID) {
			continue
		}
		for _, target := range s.state.lookup(inviteeID) {
			invite := newYmsgKeyValues()
			invite.add("1", inviteeID)
			invite.add("57", confID)
			invite.add("50", s.yahooID)
			invite.add("58", inviteMsg)
			for memberID := range members {
				invite.add("52", memberID)
				invite.add("53", memberID)
			}
			invite.add("13", voice)
			service := uint16(ymsgServiceConfInvite)
			if len(members) > 1 {
				service = ymsgServiceConfAddInvite
			}
			target.send(service, ymsgStatusBRB, target.sessID, invite)
		}
	}
}

func (s *ymsgSession) handleConfLogon(kv *ymsgKeyValues) {
	confID := kv.get("57")
	if confID == "" {
		return
	}
	if !s.state.confJoinable(confID, s) {
		return
	}
	s.state.confJoin(confID, s)
	for memberID, member := range s.state.conf(confID) {
		if member == s {
			continue
		}
		notify := newYmsgKeyValues()
		notify.add("1", memberID)
		notify.add("57", confID)
		notify.add("53", s.yahooID)
		member.send(ymsgServiceConfLogon, ymsgStatusBRB, member.sessID, notify)
	}
}

func (s *ymsgSession) handleConfDecline(kv *ymsgKeyValues) {
	confID := kv.get("57")
	denyMsg := kv.get("14")
	for _, inviterID := range kv.getAll("3") {
		for _, target := range s.state.lookup(inviterID) {
			notify := newYmsgKeyValues()
			notify.add("1", inviterID)
			notify.add("57", confID)
			notify.add("54", s.yahooID)
			if denyMsg != "" {
				notify.add("14", denyMsg)
			}
			target.send(ymsgServiceConfDecline, ymsgStatusBRB, target.sessID, notify)
		}
	}
}

func (s *ymsgSession) handleConfLogoff(kv *ymsgKeyValues) {
	confID := kv.get("57")
	if confID == "" {
		return
	}
	s.state.confLeave(confID, s.yahooID)
	for memberID, member := range s.state.conf(confID) {
		notify := newYmsgKeyValues()
		notify.add("1", memberID)
		notify.add("57", confID)
		notify.add("56", s.yahooID)
		member.send(ymsgServiceConfLogoff, ymsgStatusBRB, member.sessID, notify)
	}
}

func (s *ymsgSession) handleConfMsg(kv *ymsgKeyValues) {
	s.server.countMessageReceived()
	confID := kv.get("57")
	text := kv.get("14")
	if confID == "" || text == "" || len(text) > 4000 {
		return
	}
	utf8 := kv.get("97")
	if utf8 == "" {
		utf8 = "1"
	}
	for memberID, member := range s.state.conf(confID) {
		if member == s {
			continue
		}
		msg := newYmsgKeyValues()
		msg.add("1", memberID)
		msg.add("57", confID)
		msg.add("3", s.yahooID)
		msg.add("14", text)
		msg.add("97", utf8)
		s.server.countMessageSent()
		member.send(ymsgServiceConfMsg, ymsgStatusBRB, member.sessID, msg)
	}
}

func (s *ymsgSession) dispatch(version, service uint16, status uint32, kv *ymsgKeyValues) {
	if s.user == nil {
		switch service {
		case ymsgServiceHandshake:
			if version >= 8 && version <= 16 {
				s.dialect = int(version)
			}
			s.handleHandshake(kv)
		case ymsgServiceAuth:
			s.handleAuth(kv)
		case ymsgServiceAuthResp:
			s.handleAuthResp(kv)
		default:
			s.close()
		}
		return
	}
	switch service {
	case ymsgServiceIsAway:
		s.handleIsAway(kv)
	case ymsgServiceIsBack:
		s.handleIsBack(status)
	case ymsgServiceMessage, ymsgServiceMassMessage:
		if strings.EqualFold(kv.get("5"), "yahoohelper") {
			reply := newYmsgKeyValues()
			reply.add("5", s.yahooID)
			reply.add("4", "YahooHelper")
			reply.add("14", ymsgHelperReply)
			reply.add("63", ";0")
			reply.add("64", "0")
			reply.add("97", "1")
			s.send(ymsgServiceMessage, ymsgStatusBRB, s.sessID, reply)
			return
		}
		s.handleMessage(kv)
	case ymsgServiceConfInvite, ymsgServiceConfAddInvite:
		s.server.logf("ymsg service %#x from %s keys=%v", service, s.yahooID, kv.values)
		s.handleConfInvite(kv)
	case ymsgServiceConfLogon:
		s.handleConfLogon(kv)
	case ymsgServiceConfDecline:
		s.handleConfDecline(kv)
	case ymsgServiceConfLogoff:
		s.handleConfLogoff(kv)
	case ymsgServiceConfMsg:
		s.handleConfMsg(kv)
	case ymsgServiceContactDeny:
		s.handleContactDeny(kv)
	case ymsgServicePeerToPeer, ymsgServiceP2PFileXfer:
		s.forwardToID(service, kv)
	case ymsgServiceVideoChat:
		s.handleVideoChat(kv)
	case ymsgServicePicture:
		s.forwardToID(service, kv)
	case ymsgServiceAudible, ymsgServiceFileTrans15, ymsgServiceFileTransInfo15, ymsgServiceFileTransAcc15:
		s.forwardToID(service, kv)
	case ymsgServiceAuthReq15:
		s.handleAuthReq15(service, kv)
	case ymsgServicePictureUpdate, ymsgServiceAvatarUpdate:
		s.relayYmsgAvatarUpdate(service, kv)
	case ymsgServicePictureChecksum:
		s.server.distributeYmsgPictureChecksum(s, kv)
	case ymsgServiceIDActivate, ymsgServiceIDDeactivate:
		// aliases are not supported; accept and ignore
	case ymsgServiceNotify:
		s.handleNotify(kv)
	case ymsgServiceList:
		s.sendBuddyList()
	case ymsgServiceFriendAdd:
		s.handleFriendAdd(kv)
	case ymsgServiceFriendRemove:
		s.handleFriendRemove(kv)
	case ymsgServiceIgnore:
		s.handleIgnore(kv)
	case ymsgServiceGroupRename:
		s.handleGroupRename(kv)
	case ymsgServiceUserStat:
		s.handleUserStat()
	case ymsgServicePing:
		s.handlePing()
	case ymsgServicePingConfiguration:
		pingConfig := newYmsgKeyValues()
		pingConfig.add("143", "60")
		pingConfig.add("144", "13")
		s.send(ymsgServicePingConfiguration, ymsgStatusAvailable, s.sessID, pingConfig)
	case ymsgServiceChatOnline:
		s.handleChatOnline(kv)
	case ymsgServiceChatJoin:
		s.handleChatJoin(kv)
	case ymsgServiceChatLeave:
		s.handleChatLeave(kv)
	case ymsgServiceChatLogout:
		s.leaveAllChatRooms()
	case ymsgServiceChatGoto, ymsgServiceChatPing:
		// keepalive/navigation services; accept and ignore
	case ymsgServiceChatMsg:
		s.handleChatMsg(kv)
	case ymsgServiceLogOff:
		s.close()
	}
}

func (s *Server) serveYMSG(wc *wireConn) {
	session := &ymsgSession{
		server: s,
		state:  s.ymsg,
		conn:   wc.conn,
		pres:   ymsgPresence{status: ymsgStatusAvailable},
	}
	defer session.close()
	buf := make([]byte, 0, 64*1024)
	tmp := make([]byte, 8192)
	for {
		n, err := wc.conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > 512*1024 {
				return
			}
			for {
				frame, consumed, ok := parseYmsgFrame(buf)
				if !ok {
					break
				}
				buf = buf[consumed:]
				session.dispatch(frame.version, frame.service, frame.status, frame.kv)
				if session.user == nil && frame.service != ymsgServiceHandshake && frame.service != ymsgServiceAuth && frame.service != ymsgServiceAuthResp {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

type ymsgFrame struct {
	version uint16
	service uint16
	status  uint32
	kv      *ymsgKeyValues
}

func parseYmsgFrame(buf []byte) (ymsgFrame, int, bool) {
	var frame ymsgFrame
	if len(buf) < 20 {
		return frame, 0, false
	}
	if string(buf[:4]) != "YMSG" {
		return frame, 0, false
	}
	payloadLen := int(binary.BigEndian.Uint16(buf[8:10]))
	if len(buf) < 20+payloadLen {
		return frame, 0, false
	}
	version := binary.BigEndian.Uint16(buf[4:6])
	if version > 16 {
		// dialects 8-10 used little-endian version fields
		version = binary.LittleEndian.Uint16(buf[4:6])
	}
	service := binary.BigEndian.Uint16(buf[10:12])
	status := binary.BigEndian.Uint32(buf[12:16])
	frame.version = version
	frame.service = service
	frame.status = status
	if payloadLen > 0 {
		frame.kv = parseYmsgKeyValues(buf[20 : 20+payloadLen])
	} else {
		frame.kv = newYmsgKeyValues()
	}
	return frame, 20 + payloadLen, true
}

// ymsgFallbackPorts are the fallback ports the official clients try when the
// primary pager port fails, matching the reference implementation's binds.
var ymsgFallbackPorts = []string{"20", "23", "25", "119", "8001", "8002"}

func (s *Server) listenYMSG(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.YMSGAddr)
	if err != nil {
		return err
	}
	s.setBoundAddr("ymsg", ln.Addr().String())
	defer ln.Close()
	host, port, splitErr := net.SplitHostPort(s.cfg.YMSGAddr)
	if splitErr == nil {
		for _, fallback := range ymsgFallbackPorts {
			if fallback == port {
				continue
			}
			fln, ferr := lc.Listen(ctx, "tcp", net.JoinHostPort(host, fallback))
			if ferr != nil {
				continue
			}
			go func(fln net.Listener) {
				go func() {
					<-ctx.Done()
					fln.Close()
				}()
				for {
					nc, aerr := fln.Accept()
					if aerr != nil {
						return
					}
					go s.serveYMSGorYCHT(nc)
				}
			}(fln)
		}
	}
	// Voice (5000/5001) and video (5100) relay listeners. The media formats
	// themselves are undecodable, but the historical clients probe these
	// ports when a voice/video session is offered; accepting and holding the
	// connections is the implementable surface, matching what Escargot
	// deploys. Non-fatal: ports that cannot be bound are skipped.
	host, _, splitErr2 := net.SplitHostPort(s.cfg.YMSGAddr)
	if splitErr2 == nil {
		// Voice control/audio probing historically used TCP 5000-5001 with
		// UDP 5000-5010 for the media itself (imfreedom network notes);
		// 5100 is the webcam relay and 5101 the peer-to-peer chat port.
		for udpPort := 5000; udpPort <= 5010; udpPort++ {
			addr, aerr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(udpPort)))
			if aerr != nil {
				continue
			}
			uc, uerr := net.ListenUDP("udp", addr)
			if uerr != nil {
				continue
			}
			go func(uc *net.UDPConn) {
				go func() {
					<-ctx.Done()
					uc.Close()
				}()
				buf := make([]byte, 2048)
				for {
					if _, _, err := uc.ReadFromUDP(buf); err != nil {
						return
					}
				}
			}(uc)
		}
		for _, mediaPort := range []string{"5000", "5001", "5100", "5101"} {
			mln, merr := lc.Listen(ctx, "tcp", net.JoinHostPort(host, mediaPort))
			if merr != nil {
				continue
			}
			go func(mln net.Listener) {
				go func() {
					<-ctx.Done()
					mln.Close()
				}()
				for {
					nc, aerr := mln.Accept()
					if aerr != nil {
						return
					}
					go func(nc net.Conn) {
						go func() {
							<-ctx.Done()
							nc.Close()
						}()
						_, _ = io.Copy(io.Discard, nc)
						nc.Close()
					}(nc)
				}
			}(mln)
		}
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serveYMSGorYCHT(nc)
	}
}
