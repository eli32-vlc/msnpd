package server

// Yahoo chat rooms, implemented from the pidgin Yahoo protocol implementation
// (retro-prpl yahoochat.c / ycht.c), the most complete surviving evidence of
// the real protocol.
//
// Two transports exist:
//
//  1. Pager-mode chat: services 0x96-0xa1 over the main YMSG connection.
//     The client first goes "chat online" (0x96), joins rooms with CHATJOIN
//     (0x98, keys 1=id 104=room 129=join-id 62=2), and the server confirms
//     with a roster frame carrying 104=room, 105=topic, 108=count and one
//     109=<yahoo id> per member. Messages (service 0x20) use 109=who,
//     117=text, 104=room, 124=type (2/3 = emote), 97=utf8. Departures are
//     service 0x9b with 104=room, 109=who.
//
//  2. YCHT: a dedicated binary transport era-6+ clients use for chat rooms
//     (historically jcs*.chat.dcn.yahoo.com:8002). Framing follows pidgin's
//     ycht.c: 16-byte header "YCHT" + u32 version + u32 service +
//     u16 status + u16 payload length; payload fields joined by 0xc0 0x80,
//     with 0x01/0x02 as intra-field separators.

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- shared pager-mode room state --------------------------------------

func (st *ymsgState) chatJoin(room string, s *ymsgSession) []*ymsgSession {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.chatRooms[room] == nil {
		st.chatRooms[room] = make(map[*ymsgSession]bool)
	}
	st.chatRooms[room][s] = true
	members := make([]*ymsgSession, 0, len(st.chatRooms[room]))
	for member := range st.chatRooms[room] {
		members = append(members, member)
	}
	return members
}

func (st *ymsgState) chatPart(room string, s *ymsgSession) []*ymsgSession {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.chatRooms[room], s)
	if len(st.chatRooms[room]) == 0 {
		delete(st.chatRooms, room)
		return nil
	}
	members := make([]*ymsgSession, 0, len(st.chatRooms[room]))
	for member := range st.chatRooms[room] {
		members = append(members, member)
	}
	return members
}

func (st *ymsgState) chatPartAll(s *ymsgSession) map[string][]*ymsgSession {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make(map[string][]*ymsgSession)
	for room, members := range st.chatRooms {
		if !members[s] {
			continue
		}
		delete(members, s)
		if len(members) == 0 {
			delete(st.chatRooms, room)
			continue
		}
		rest := make([]*ymsgSession, 0, len(members))
		for member := range members {
			rest = append(rest, member)
		}
		out[room] = rest
	}
	return out
}

func (st *ymsgState) chatMembers(room string) []*ymsgSession {
	st.mu.Lock()
	defer st.mu.Unlock()
	members := make([]*ymsgSession, 0, len(st.chatRooms[room]))
	for member := range st.chatRooms[room] {
		members = append(members, member)
	}
	return members
}

// ---- pager-mode chat ---------------------------------------------------

// handleChatOnline confirms the chat-online handshake (service 0x96). The
// client sends 109=id, 1=id, 6="abcde", 98=locale, 135=client version and
// expects a status-1 confirmation before it will join rooms.
func (s *ymsgSession) handleChatOnline(kv *ymsgKeyValues) {
	if s.user == nil {
		return
	}
	yahooID := yahooUsernameForEmail(s.user.Email)
	reply := newYmsgKeyValues()
	reply.add("0", yahooID)
	reply.add("1", yahooID)
	s.send(ymsgServiceChatOnline, 1, s.sessID, reply)
}

func (s *ymsgSession) handleChatJoin(kv *ymsgKeyValues) {
	if s.user == nil {
		return
	}
	room := kv.get("104")
	if room == "" || len(room) > 200 {
		// pidgin documents negative error codes in the first pair: -6 is
		// unknown room.
		reply := newYmsgKeyValues()
		reply.add("1", "-6")
		s.send(ymsgServiceChatJoin, 0xffffffff, s.sessID, reply)
		return
	}
	yahooID := yahooUsernameForEmail(s.user.Email)
	// A Yahoo client is in at most one room per connection.
	s.leaveAllChatRooms()
	members := s.state.chatJoin(room, s)
	s.trackChatRoom(room)

	// Roster confirmation to the joiner: 104=room, 105=topic, 108=count,
	// then one 109 per member including the joiner.
	roster := newYmsgKeyValues()
	roster.add("1", yahooID)
	roster.add("104", room)
	roster.add("105", "")
	count := 0
	for _, member := range members {
		if member.user == nil {
			continue
		}
		roster.add("109", yahooUsernameForEmail(member.user.Email))
		count++
	}
	roster.add("108", strconv.Itoa(count))
	roster.add("13", "1")
	s.send(ymsgServiceChatJoin, 1, s.sessID, roster)

	// Incremental join notice to everyone already inside.
	notice := newYmsgKeyValues()
	notice.add("104", room)
	notice.add("109", yahooID)
	for _, member := range members {
		if member != s {
			member.send(ymsgServiceChatJoin, 1, member.sessID, notice)
		}
	}
}

func (s *ymsgSession) handleChatLeave(kv *ymsgKeyValues) {
	room := kv.get("104")
	if room == "" {
		s.leaveAllChatRooms()
		return
	}
	// Same charset tolerance as handleChatMsg: the departure bytes may not
	// match the join-time encoding in accented rooms.
	if !s.isChatMember(room) {
		if joined := s.currentChatRoom(); joined != "" {
			room = joined
		}
	}
	s.partChatRoom(room)
}

// partChatRoom removes the session from one room and broadcasts the exit
// notice (service 0x9b, keys 104=room 109=who) to the remaining members.
func (s *ymsgSession) partChatRoom(room string) {
	if s.user == nil {
		return
	}
	yahooID := yahooUsernameForEmail(s.user.Email)
	members := s.state.chatPart(room, s)
	s.untrackChatRoom(room)
	if len(members) == 0 {
		return
	}
	notice := newYmsgKeyValues()
	notice.add("104", room)
	notice.add("109", yahooID)
	for _, member := range members {
		member.send(ymsgServiceChatExit, 1, member.sessID, notice)
	}
}

func (s *ymsgSession) leaveAllChatRooms() {
	if s.user == nil {
		return
	}
	yahooID := yahooUsernameForEmail(s.user.Email)
	for room, members := range s.state.chatPartAll(s) {
		s.untrackChatRoom(room)
		notice := newYmsgKeyValues()
		notice.add("104", room)
		notice.add("109", yahooID)
		for _, member := range members {
			member.send(ymsgServiceChatExit, 1, member.sessID, notice)
		}
	}
}

func (s *ymsgSession) handleChatMsg(kv *ymsgKeyValues) {
	if s.user == nil {
		return
	}
	room := kv.get("104")
	if room == "" {
		room = s.currentChatRoom()
	}
	text := kv.get("117")
	if text == "" {
		text = kv.get("14")
	}
	if room == "" || text == "" || len(text) > 2000 {
		return
	}
	// Era clients join with the room name in UTF-8 but send messages with
	// it in their legacy charset, so the raw bytes can differ in accented
	// rooms. A pager connection is in at most one room, so fall back to the
	// joined room's canonical name when the exact bytes don't match.
	if !s.isChatMember(room) {
		if joined := s.currentChatRoom(); joined != "" {
			room = joined
		}
	}
	yahooID := yahooUsernameForEmail(s.user.Email)
	s.state.mu.Lock()
	member := s.state.chatRooms[room][s]
	s.state.mu.Unlock()
	if !member {
		return
	}
	out := newYmsgKeyValues()
	out.add("109", yahooID)
	out.add("117", text)
	out.add("104", room)
	if msgType := kv.get("124"); msgType != "" {
		out.add("124", msgType)
	}
	if utf8 := kv.get("97"); utf8 != "" {
		out.add("97", utf8)
	}
	for _, member := range s.state.chatMembers(room) {
		member.send(ymsgServiceChatMsg, 1, member.sessID, out)
	}
}

// ---- per-session room tracking -----------------------------------------

func (s *ymsgSession) trackChatRoom(room string) {
	s.roomsMu.Lock()
	if s.chatRoomsJoined == nil {
		s.chatRoomsJoined = make(map[string]bool)
	}
	s.chatRoomsJoined[room] = true
	s.roomsMu.Unlock()
}

func (s *ymsgSession) untrackChatRoom(room string) {
	s.roomsMu.Lock()
	delete(s.chatRoomsJoined, room)
	s.roomsMu.Unlock()
}

func (s *ymsgSession) currentChatRoom() string {
	s.roomsMu.Lock()
	defer s.roomsMu.Unlock()
	for room := range s.chatRoomsJoined {
		return room
	}
	return ""
}

// isChatMember reports whether the session holds a membership in room.
func (s *ymsgSession) isChatMember(room string) bool {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	return s.state.chatRooms[room][s]
}

// ---- YCHT transport ----------------------------------------------------

const (
	ychtServiceLogin        = 0x01
	ychtServiceLogout       = 0x02
	ychtServiceChatJoin     = 0x11
	ychtServiceChatPart     = 0x12
	ychtServiceChatMsg      = 0x41
	ychtServiceChatMsgEmote = 0x43
	ychtServicePing         = 0x62
	ychtVersion             = 0xae
	ychtHeaderLen           = 0x10
)

var ychtSeparator = []byte{0xc0, 0x80}

func encodeYchtPacket(service uint32, status uint16, fields []string) []byte {
	payloadLen := 0
	for i, field := range fields {
		payloadLen += len(field)
		if i+1 < len(fields) {
			payloadLen += len(ychtSeparator)
		}
	}
	buf := make([]byte, 0, ychtHeaderLen+payloadLen)
	buf = append(buf, 'Y', 'C', 'H', 'T')
	var tmp4 [4]byte
	binary.BigEndian.PutUint32(tmp4[:], ychtVersion)
	buf = append(buf, tmp4[:]...)
	binary.BigEndian.PutUint32(tmp4[:], service)
	buf = append(buf, tmp4[:]...)
	var tmp2 [2]byte
	binary.BigEndian.PutUint16(tmp2[:], status)
	buf = append(buf, tmp2[:]...)
	binary.BigEndian.PutUint16(tmp2[:], uint16(payloadLen))
	buf = append(buf, tmp2[:]...)
	for i, field := range fields {
		buf = append(buf, field...)
		if i+1 < len(fields) {
			buf = append(buf, ychtSeparator...)
		}
	}
	return buf
}

// ychtSession is one chat-server connection. The original architecture ran
// chat on entirely separate machines from the pager, so YCHT room state is
// independent of pager-mode rooms.
type ychtSession struct {
	server   *Server
	conn     net.Conn
	mu       sync.Mutex
	yahooID  string
	room     string
	loggedIn bool
}

func encodeYchtMemberList(ids []string) string {
	// Members inside field 4 are separated by 0x01; each member entry is the
	// id followed by 0x02-delimited attributes (pidgin truncates at the
	// first 0x02, so the exact attribute values are cosmetic).
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, id+"\x020\x02 \x020\x020\x02")
	}
	return strings.Join(parts, "\x01")
}

func (s *Server) serveYCHT(conn net.Conn) {
	defer conn.Close()
	session := &ychtSession{server: s, conn: conn}
	defer session.leaveAll()
	buf := make([]byte, 0, 64*1024)
	tmp := make([]byte, 8192)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Minute))
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		for len(buf) >= ychtHeaderLen {
			if string(buf[:4]) != "YCHT" {
				return
			}
			service := binary.BigEndian.Uint32(buf[4+4 : 4+8])
			payloadLen := int(binary.BigEndian.Uint16(buf[14:16]))
			if payloadLen > 32*1024 {
				return
			}
			if len(buf) < ychtHeaderLen+payloadLen {
				break
			}
			payload := string(buf[ychtHeaderLen : ychtHeaderLen+payloadLen])
			buf = buf[ychtHeaderLen+payloadLen:]
			fields := strings.Split(payload, string(ychtSeparator))
			if !session.handle(service, fields) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *ychtSession) send(service uint32, status uint16, fields []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.conn.Write(encodeYchtPacket(service, status, fields))
}

func (s *ychtSession) handle(service uint32, fields []string) bool {
	switch service {
	case ychtServiceLogin:
		// fields[0] is "<id>\x01Y=<cookie_y>; T=<cookie_t>".
		if len(fields) == 0 || fields[0] == "" {
			return false
		}
		parts := strings.SplitN(fields[0], "\x01", 2)
		yahooID := parts[0]
		user, _, _, lerr := s.server.store.yahooLoginMaterial(yahooID)
		if lerr != nil || user == nil {
			return false
		}
		// Require the T cookie the client received at pager login and
		// bind it to the claimed identity: without it anyone could join
		// rooms under an existing Yahoo ID.
		if len(parts) != 2 {
			return false
		}
		token := parseYmsgCookieToken(parts[1], "T")
		if token == "" {
			return false
		}
		tokUser, err := s.server.store.AuthenticateTokenIdentity(token, tokenDomainYmsgCookie)
		if err != nil || tokUser == nil || !strings.EqualFold(tokUser.Email, user.Email) {
			return false
		}
		s.yahooID = yahooUsernameForEmail(user.Email)
		s.loggedIn = true
		s.send(ychtServiceLogin, 0, nil)
		return true
	case ychtServiceLogout:
		return false
	case ychtServiceChatJoin:
		if !s.loggedIn || len(fields) == 0 || fields[0] == "" {
			return true
		}
		room := fields[0]
		if len(room) > 200 {
			return true
		}
		s.leaveAll()
		s.server.ychtJoin(room, s)
		s.room = room
		members := s.server.ychtMemberIDs(room)
		// fields: 0=room, 1=topic, 2="", 3="0", 4=members, 5 present marks
		// a full roster (per pidgin's length check).
		s.send(ychtServiceChatJoin, 0, []string{room, "", "", "0", encodeYchtMemberList(members), "1"})
		joinNotice := encodeYchtMemberList([]string{s.yahooID})
		for _, member := range s.server.ychtMembers(room) {
			if member != s {
				member.send(ychtServiceChatJoin, 0, []string{room, "", "", "0", joinNotice})
			}
		}
		return true
	case ychtServiceChatMsg, ychtServiceChatMsgEmote:
		if !s.loggedIn || len(fields) == 0 {
			return true
		}
		parts := strings.SplitN(fields[0], "\x01", 2)
		if len(parts) != 2 {
			return true
		}
		room, text := parts[0], parts[1]
		if room == "" || text == "" || len(text) > 2000 {
			return true
		}
		if !s.server.ychtIsMember(room, s) {
			return true
		}
		for _, member := range s.server.ychtMembers(room) {
			member.send(service, 0, []string{room, s.yahooID, text})
		}
		return true
	case ychtServicePing:
		return true
	default:
		return true
	}
}

func (s *ychtSession) leaveAll() {
	if s.room == "" {
		return
	}
	room := s.room
	s.room = ""
	for _, member := range s.server.ychtPart(room, s) {
		member.send(ychtServiceChatPart, 0, []string{room, s.yahooID})
	}
}

// ---- YCHT server-side room state ---------------------------------------

type ychtState struct {
	mu    sync.Mutex
	rooms map[string]map[*ychtSession]bool
}

func newYchtState() *ychtState {
	return &ychtState{rooms: make(map[string]map[*ychtSession]bool)}
}

func (s *Server) ychtJoin(room string, session *ychtSession) {
	s.ycht.mu.Lock()
	defer s.ycht.mu.Unlock()
	if s.ycht.rooms[room] == nil {
		s.ycht.rooms[room] = make(map[*ychtSession]bool)
	}
	s.ycht.rooms[room][session] = true
}

func (s *Server) ychtPart(room string, session *ychtSession) []*ychtSession {
	s.ycht.mu.Lock()
	defer s.ycht.mu.Unlock()
	delete(s.ycht.rooms[room], session)
	if len(s.ycht.rooms[room]) == 0 {
		delete(s.ycht.rooms, room)
		return nil
	}
	members := make([]*ychtSession, 0, len(s.ycht.rooms[room]))
	for member := range s.ycht.rooms[room] {
		members = append(members, member)
	}
	return members
}

func (s *Server) ychtMembers(room string) []*ychtSession {
	s.ycht.mu.Lock()
	defer s.ycht.mu.Unlock()
	members := make([]*ychtSession, 0, len(s.ycht.rooms[room]))
	for member := range s.ycht.rooms[room] {
		members = append(members, member)
	}
	return members
}

func (s *Server) ychtMemberIDs(room string) []string {
	ids := make([]string, 0)
	for _, member := range s.ychtMembers(room) {
		ids = append(ids, member.yahooID)
	}
	return ids
}

func (s *Server) ychtIsMember(room string, session *ychtSession) bool {
	s.ycht.mu.Lock()
	defer s.ycht.mu.Unlock()
	return s.ycht.rooms[room][session]
}

// serveYMSGorYCHT peeks at the first bytes of a connection on the shared
// pager/chat ports: YCHT chat-room transport frames start with the "YCHT"
// magic, pager frames with "YMSG". Historically both services shared the
// same fallback ports (8002 in particular).
func (s *Server) serveYMSGorYCHT(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	magic := make([]byte, 4)
	if _, err := io.ReadFull(conn, magic); err != nil {
		conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if string(magic) == "YCHT" {
		s.serveYCHT(&preloadedConn{Conn: conn, preload: magic})
		return
	}
	s.serveYMSG(newWireConn(&preloadedConn{Conn: conn, preload: magic}))
}

// preloadedConn replays bytes already consumed by the protocol sniffer
// before the underlying connection's data.
type preloadedConn struct {
	net.Conn
	preload []byte
}

func (c *preloadedConn) Read(b []byte) (int, error) {
	if len(c.preload) > 0 {
		n := copy(b, c.preload)
		c.preload = c.preload[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}
