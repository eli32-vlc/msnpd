package server

import (
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	gatewaySessionTimeout = 120 * time.Second
	gatewayMaxRequestBody = 128 * 1024
	gatewayMaxInputBytes  = 4*1024*1024 + 64*1024
	gatewayMaxOutputBytes = 4*1024*1024 + 64*1024
	gatewayMaxSessions    = 1024
)

type gatewayManager struct {
	mu       sync.Mutex
	sessions map[string]*gatewaySession
}

type gatewaySession struct {
	id         string
	serverType string
	conn       *gatewayConn

	activityMu   sync.Mutex
	lastActivity time.Time
}

func (s *gatewaySession) touch() {
	s.activityMu.Lock()
	s.lastActivity = time.Now()
	s.activityMu.Unlock()
}

func (s *gatewaySession) idleDuration(now time.Time) time.Duration {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	return now.Sub(s.lastActivity)
}

type gatewayCredentials struct {
	mode         string
	sslAuthToken string
	mspAuth      string
	wlssc        string
	rpstAuth     string
}

type gatewayConn struct {
	mu     sync.Mutex
	cond   sync.Cond
	notify chan struct{}

	in     []byte
	out    []byte
	closed bool

	credsMu sync.RWMutex
	creds   gatewayCredentials

	authMu        sync.Mutex
	authenticated bool
	evicted       bool

	remoteMu sync.RWMutex
	remote   *net.TCPAddr
}

func (c *gatewayConn) markAuthenticated() bool {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if c.evicted {
		return false
	}
	c.authenticated = true
	return true
}

func (c *gatewayConn) evictionCandidate() bool {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	return !c.authenticated && !c.evicted
}

func (c *gatewayConn) tryEvict() bool {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if c.authenticated || c.evicted {
		return false
	}
	c.evicted = true
	return true
}

func newGatewayConn() *gatewayConn {
	c := &gatewayConn{notify: make(chan struct{}, 1)}
	c.cond.L = &c.mu
	return c
}

func (c *gatewayConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.in) == 0 && !c.closed {
		c.cond.Wait()
	}
	if len(c.in) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.in)
	c.in = c.in[n:]
	return n, nil
}

func (c *gatewayConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(c.out)+len(p) > gatewayMaxOutputBytes {
		c.closed = true
		c.cond.Broadcast()
		c.mu.Unlock()
		c.signal()
		return 0, errors.New("gateway output buffer full")
	}
	c.out = append(c.out, p...)
	c.mu.Unlock()
	c.signal()
	return len(p), nil
}

func (c *gatewayConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.cond.Broadcast()
	}
	c.mu.Unlock()
	c.signal()
	return nil
}

func (c *gatewayConn) feed(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if len(c.in)+len(p) > gatewayMaxInputBytes {
		c.closed = true
		c.cond.Broadcast()
		c.mu.Unlock()
		c.signal()
		return errors.New("gateway input buffer full")
	}
	c.in = append(c.in, p...)
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *gatewayConn) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *gatewayConn) waitOutput(wait time.Duration, done <-chan struct{}) ([]byte, bool, bool) {
	var deadline *time.Timer
	var deadlineC <-chan time.Time
	if wait > 0 {
		deadline = time.NewTimer(wait)
		deadlineC = deadline.C
		defer deadline.Stop()
	}
	for {
		c.mu.Lock()
		if len(c.out) > 0 || c.closed {
			out := append([]byte(nil), c.out...)
			c.out = nil
			closed := c.closed
			c.mu.Unlock()
			return out, closed, false
		}
		c.mu.Unlock()
		if wait == 0 {
			return nil, false, false
		}
		select {
		case <-c.notify:
		case <-deadlineC:
			c.mu.Lock()
			if len(c.out) > 0 || c.closed {
				out := append([]byte(nil), c.out...)
				c.out = nil
				closed := c.closed
				c.mu.Unlock()
				return out, closed, false
			}
			c.mu.Unlock()
			return nil, false, false
		case <-done:
			return nil, false, true
		}
	}
}

func (c *gatewayConn) requeueOutput(p []byte) {
	if len(p) == 0 {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if len(c.out)+len(p) > gatewayMaxOutputBytes {
		c.closed = true
		c.cond.Broadcast()
		c.mu.Unlock()
		c.signal()
		return
	}
	out := make([]byte, 0, len(c.out)+len(p))
	out = append(out, p...)
	out = append(out, c.out...)
	c.out = out
	c.mu.Unlock()
	c.signal()
}

func (c *gatewayConn) setCredentials(creds gatewayCredentials) {
	c.credsMu.Lock()
	if creds.mode != "" {
		c.creds.mode = creds.mode
	}
	if creds.sslAuthToken != "" {
		c.creds.sslAuthToken = creds.sslAuthToken
	}
	if creds.mspAuth != "" {
		c.creds.mspAuth = creds.mspAuth
	}
	if creds.rpstAuth != "" {
		c.creds.rpstAuth = creds.rpstAuth
	}
	c.credsMu.Unlock()
}

func (c *gatewayConn) credentials() gatewayCredentials {
	c.credsMu.RLock()
	defer c.credsMu.RUnlock()
	return c.creds
}

func parseTCPRemoteAddr(value string) *net.TCPAddr {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return nil
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(portText)
	if ip == nil || err != nil || port < 0 || port > 65535 {
		return nil
	}
	return &net.TCPAddr{IP: ip, Port: port}
}

func (c *gatewayConn) setRemoteAddr(value string) {
	remote := parseTCPRemoteAddr(value)
	if remote == nil {
		return
	}
	c.remoteMu.Lock()
	c.remote = remote
	c.remoteMu.Unlock()
}

func (c *gatewayConn) LocalAddr() net.Addr { return gatewayAddr("gateway") }
func (c *gatewayConn) RemoteAddr() net.Addr {
	c.remoteMu.RLock()
	defer c.remoteMu.RUnlock()
	if c.remote != nil {
		remote := *c.remote
		return &remote
	}
	return gatewayAddr("http")
}
func (c *gatewayConn) SetDeadline(time.Time) error      { return nil }
func (c *gatewayConn) SetReadDeadline(time.Time) error  { return nil }
func (c *gatewayConn) SetWriteDeadline(time.Time) error { return nil }

type gatewayAddr string

func (a gatewayAddr) Network() string { return "gateway" }
func (a gatewayAddr) String() string  { return string(a) }

func markGatewayAuthenticated(conn *wireConn) bool {
	if conn == nil {
		return true
	}
	gateway, ok := conn.conn.(*gatewayConn)
	if !ok {
		return true
	}
	return gateway.markAuthenticated()
}

func newGatewayManager() *gatewayManager {
	return &gatewayManager{sessions: make(map[string]*gatewaySession)}
}

func gatewayRandomNumber() uint64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint64(buf[:])
}

func gatewaySessionBase(full string) string {
	base, _, _ := strings.Cut(full, ".")
	return base
}

func (m *gatewayManager) add(session *gatewaySession) bool {
	m.mu.Lock()
	if _, exists := m.sessions[session.id]; exists {
		m.mu.Unlock()
		return false
	}
	var evicted *gatewaySession
	if len(m.sessions) >= gatewayMaxSessions {
		now := time.Now()
		type evictionCandidate struct {
			session *gatewaySession
			idle    time.Duration
		}
		candidates := make([]evictionCandidate, 0, len(m.sessions))
		for _, candidate := range m.sessions {
			if candidate.conn.evictionCandidate() {
				candidates = append(candidates, evictionCandidate{session: candidate, idle: candidate.idleDuration(now)})
			}
		}
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].idle > candidates[j].idle })
		for _, candidate := range candidates {
			if candidate.session.conn.tryEvict() {
				evicted = candidate.session
				break
			}
		}
		if evicted == nil {
			m.mu.Unlock()
			return false
		}
		delete(m.sessions, evicted.id)
	}
	m.sessions[session.id] = session
	m.mu.Unlock()
	if evicted != nil {
		_ = evicted.conn.Close()
	}
	return true
}

func (m *gatewayManager) get(fullID string) *gatewaySession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[gatewaySessionBase(fullID)]
}

func (m *gatewayManager) remove(fullID string) {
	m.mu.Lock()
	delete(m.sessions, gatewaySessionBase(fullID))
	m.mu.Unlock()
}

func (m *gatewayManager) closeAll() {
	m.mu.Lock()
	sessions := make([]*gatewaySession, 0, len(m.sessions))
	for id, session := range m.sessions {
		sessions = append(sessions, session)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	for _, session := range sessions {
		_ = session.conn.Close()
	}
}

func (m *gatewayManager) expireLoop(ctxDone <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctxDone:
			m.closeAll()
			return
		case now := <-ticker.C:
			var expired []*gatewayConn
			m.mu.Lock()
			for id, session := range m.sessions {
				if session.idleDuration(now) >= gatewaySessionTimeout {
					expired = append(expired, session.conn)
					delete(m.sessions, id)
				}
			}
			m.mu.Unlock()
			for _, conn := range expired {
				_ = conn.Close()
			}
		}
	}
}

func gatewayRequestCredentials(r *http.Request) gatewayCredentials {
	creds := gatewayCredentials{mode: strings.TrimSpace(r.Header.Get("X-MSN-Auth")), sslAuthToken: passportTicket(unescapeCookieValue(strings.TrimSpace(r.Header.Get("X-MSN-SslAuthToken"))))}
	if cookie, err := r.Cookie("MSPAuth"); err == nil {
		creds.mspAuth = passportTicket(unescapeCookieValue(cookie.Value))
	}
	if cookie, err := r.Cookie("WLSSC"); err == nil {
		creds.wlssc = passportTicket(unescapeCookieValue(cookie.Value))
	}
	if cookie, err := r.Cookie("RPSTAuth"); err == nil {
		creds.rpstAuth = passportTicket(unescapeCookieValue(cookie.Value))
	}
	return creds
}

func unescapeCookieValue(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		return decoded
	}
	return value
}

func (c gatewayCredentials) token() string {
	if strings.EqualFold(c.mode, "Use-X-MSN-SslAuthToken") {
		return c.sslAuthToken
	}
	if strings.EqualFold(c.mode, "Use-Cookie") {
		if c.mspAuth != "" {
			return c.mspAuth
		}
		if c.wlssc != "" {
			return c.wlssc
		}
		return c.rpstAuth
	}
	if c.sslAuthToken != "" {
		return c.sslAuthToken
	}
	if c.mspAuth != "" {
		return c.mspAuth
	}
	if c.wlssc != "" {
		return c.wlssc
	}
	return c.rpstAuth
}

func gatewayQueryValue(query url.Values, keys ...string) string {
	for _, key := range keys {
		if value := query.Get(key); value != "" {
			return value
		}
	}
	return ""
}

func decodeGatewayBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	reader := http.MaxBytesReader(w, r.Body, gatewayMaxRequestBody)
	switch encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); encoding {
	case "", "identity":
		return io.ReadAll(reader)
	case "gzip":
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		return readGatewayDecompressed(gz)
	case "deflate":
		zr, err := zlib.NewReader(reader)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return readGatewayDecompressed(zr)
	default:
		return nil, errors.New("unsupported content encoding")
	}
}

// readGatewayDecompressed reads one byte past the cap so an oversized
// payload is rejected outright instead of silently truncated mid-frame.
func readGatewayDecompressed(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, gatewayMaxRequestBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > gatewayMaxRequestBody {
		return nil, errors.New("gateway request body too large")
	}
	return data, nil
}

func (s *Server) handleGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-MSN-Auth, X-MSN-SslAuthToken, X-MSN-GWCapabilities")
		w.Header().Set("Access-Control-Expose-Headers", "X-MSN-Messenger")
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	query := r.URL.Query()
	action := strings.ToLower(query.Get("Action"))
	sessionID := query.Get("SessionID")
	var session *gatewaySession
	if sessionID == "" {
		if action != "open" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		serverType := strings.ToUpper(query.Get("Server"))
		if serverType != "NS" && serverType != "SB" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn := newGatewayConn()
		conn.setRemoteAddr(r.RemoteAddr)
		for attempts := 0; attempts < 10; attempts++ {
			base := strconv.FormatUint(gatewayRandomNumber()%900000000000000000+100000000000000000, 10)
			candidate := &gatewaySession{id: base, serverType: serverType, conn: conn, lastActivity: time.Now()}
			if s.gateway.add(candidate) {
				session = candidate
				break
			}
		}
		if session == nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		wire := newWireConn(conn)
		if serverType == "NS" {
			go s.serveNotification(wire)
		} else {
			go s.serveSwitchboard(wire)
		}
	} else {
		session = s.gateway.get(sessionID)
		if session == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	body, err := decodeGatewayBody(w, r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	session.conn.setCredentials(gatewayRequestCredentials(r))
	session.conn.setRemoteAddr(r.RemoteAddr)
	session.touch()
	if action != "poll" {
		if err := session.conn.feed(body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	wait := 250 * time.Millisecond
	if action == "poll" {
		wait = 0
		if lifespan, err := strconv.Atoi(gatewayQueryValue(query, "LifeSpan", "Lifespan")); err == nil && lifespan > 0 {
			if lifespan > 90 {
				lifespan = 90
			}
			wait = time.Duration(lifespan) * time.Second
		}
	}
	out, closed, canceled := session.conn.waitOutput(wait, r.Context().Done())
	if canceled {
		return
	}
	fullID := session.id + "." + strconv.FormatUint(gatewayRandomNumber()%90000+10000, 10)
	host := r.Host
	if host == "" {
		host = s.publicServiceAddr("httpauth", s.cfg.HTTPAuthAddr)
	}
	messengerHeader := "SessionID=" + fullID + "; GW-IP=" + host
	if closed {
		messengerHeader += "; Session=close"
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST")
	w.Header().Set("Access-Control-Expose-Headers", "X-MSN-Messenger")
	w.Header().Set("X-MSN-Messenger", messengerHeader)
	w.Header().Set("X-MSN-Host", host)
	w.Header().Set("X-MSN-SessionTimeout", strconv.Itoa(int(gatewaySessionTimeout/time.Second)))
	w.Header().Set("X-MSN-GWCapabilities", "LP")
	w.Header().Set("Content-Type", "application/x-msn-messenger")
	w.WriteHeader(http.StatusOK)
	n, writeErr := w.Write(out)
	if (writeErr != nil || n < len(out)) && !closed {
		session.conn.requeueOutput(out)
	}
	if closed {
		s.gateway.remove(session.id)
	}
}

func (n *notificationSession) gatewayCredentials() (gatewayCredentials, bool) {
	if n == nil || n.conn == nil {
		return gatewayCredentials{}, false
	}
	conn, ok := n.conn.conn.(*gatewayConn)
	if !ok {
		return gatewayCredentials{}, false
	}
	return conn.credentials(), true
}

var errNoGatewayWebToken = errors.New("missing HTTP gateway token")

func (n *notificationSession) authenticateGatewayWeb() (*User, string, error) {
	creds, ok := n.gatewayCredentials()
	if !ok {
		return nil, "", errNoGatewayWebToken
	}
	token := creds.token()
	if token == "" {
		return nil, "", errNoGatewayWebToken
	}
	user, err := n.server.store.AuthenticateTokenIdentity(token, tokenDomainMessenger)
	if err != nil {
		return nil, "", err
	}
	profileToken, err := n.server.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainWebProfile, "")
	if err != nil {
		return nil, "", err
	}
	return user, profileToken, nil
}
