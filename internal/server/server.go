package server

import (
	"bufio"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eli32-vlc/msnpd/internal/msnp"
)

type Server struct {
	cfg     Config
	store   *Store
	hub     *hub
	gateway *gatewayManager
	irc     *ircState
	ymsg    *ymsgState
	ycht    *ychtState

	boundMu    sync.RWMutex
	boundAddrs map[string]string

	circleKeyMu sync.Mutex
	circleKey   *rsa.PrivateKey

	multipartyMigrationMu sync.Mutex

	oimChallengeMu sync.Mutex
	oimChallenges  map[string]oimLockKeyChallenge

	signupMu       sync.Mutex
	signupAttempts map[string]signupAttempt

	statsMessagesReceived atomic.Int64
	statsMessagesSent     atomic.Int64
}

func New(cfg Config, store *Store) *Server {
	s := &Server{cfg: cfg, store: store, hub: newHub(store), gateway: newGatewayManager(), irc: newIRCState(), ymsg: newYmsgState(),
		ycht: newYchtState(), boundAddrs: make(map[string]string), oimChallenges: make(map[string]oimLockKeyChallenge), signupAttempts: make(map[string]signupAttempt)}
	s.hub.presenceExtender = s.federatedYmsgPresence
	s.hub.presenceBroadcastHook = s.pushPresenceToYmsgWatchers
	s.hub.privacyChangeHook = s.pushPrivacyTransitionToYmsg
	return s
}

// pushPrivacyTransitionToYmsg delivers the one-time presence transition a
// privacy mutation causes for a Yahoo-frontend viewer: losing access signs
// the contact off (so no stale online entry survives), regaining it
// restores their current presence. Routine broadcasts skip denied watchers
// entirely, so this is the only frame they ever receive.
func (s *Server) pushPrivacyTransitionToYmsg(observedEmail, viewerEmail string, allowed bool) {
	yahooID := yahooUsernameForEmail(observedEmail)
	viewerID := yahooUsernameForEmail(viewerEmail)
	if yahooID == "" || viewerID == "" {
		return
	}
	status, online := s.hub.presence(observedEmail)
	for _, watcher := range s.ymsg.lookup(viewerID) {
		kv := newYmsgKeyValues()
		kv.add("7", yahooID)
		service := uint16(ymsgServiceLogOff)
		switch {
		case allowed && online && status == "NLN":
			service = ymsgServiceLogOn
			kv.add("0", viewerID)
			kv.add("13", "1")
			kv.add("10", "0")
		case allowed && online:
			service = ymsgServiceIsAway
			kv.add("13", "1")
			ymsgStatus := uint32(ymsgStatusBRB)
			if status == "BSY" {
				ymsgStatus = ymsgStatusBusy
			}
			kv.add("10", strconv.Itoa(int(ymsgStatus)))
		default:
			kv.add("10", "0")
		}
		kv.add("11", "0")
		watcher.send(service, ymsgStatusBRB, watcher.sessID, kv)
	}
}

// pushPresenceToYmsgWatchers mirrors an MSNP presence change onto the Yahoo
// pager frontend: watchers signed in through YMSG see Messenger-frontend
// contacts come online, go away, and sign off exactly as the real
// Yahoo/Windows Live federation presented them.
func (s *Server) pushPresenceToYmsgWatchers(email string) {
	yahooID := yahooUsernameForEmail(email)
	if yahooID == "" {
		return
	}
	status, online := s.hub.presence(email)
	// MSNP presence maps onto the pager status space: available stays
	// available, busy stays busy, every away flavor reads as away, and
	// hidden/offline both sign off.
	ymsgStatus := uint32(ymsgStatusAvailable)
	away := false
	switch status {
	case "NLN":
	case "BSY", "HDN":
		if status == "HDN" {
			online = false
		} else {
			ymsgStatus = ymsgStatusBusy
		}
	default:
		ymsgStatus = ymsgStatusBRB
		away = true
	}
	// A user signed into the pager itself is owned by the native Yahoo
	// presence machinery, which already serves their watchers with full
	// fidelity — federated pushes would only duplicate or degrade them.
	if _, ymsgOnline := s.ymsg.presenceOf(yahooID); ymsgOnline {
		return
	}
	for _, watcherEmail := range s.ymsgWatcherEmails(email) {
		// The observed user's privacy policy decides who may see them, the
		// same rule broadcastPresence applies to Messenger-native watchers.
		// Routine pushes skip denied watchers silently — anything else
		// would leak activity timing. The stale-entry transition is
		// covered exactly once, at the privacy change itself.
		allowed, err := s.store.AllowsContact(email, watcherEmail)
		if err != nil || !allowed {
			continue
		}
		viewerOnline := online
		watcherID := yahooUsernameForEmail(watcherEmail)
		for _, watcher := range s.ymsg.lookup(watcherID) {
			kv := newYmsgKeyValues()
			kv.add("7", yahooID)
			service := uint16(ymsgServiceLogOff)
			if viewerOnline {
				kv.add("13", "1")
				if away || ymsgStatus != ymsgStatusAvailable {
					service = ymsgServiceIsAway
					kv.add("10", strconv.Itoa(int(ymsgStatus)))
				} else {
					service = ymsgServiceLogOn
					kv.add("0", watcherID)
					kv.add("10", "0")
				}
			} else {
				kv.add("10", "0")
			}
			kv.add("11", "0")
			watcher.send(service, ymsgStatusBRB, watcher.sessID, kv)
		}
	}
}

// ymsgWatcherEmails returns the account emails whose forward contact lists
// contain email — the audience for federated presence pushes.
func (s *Server) ymsgWatcherEmails(email string) []string {
	reverse, err := s.store.reverseContacts(email)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(reverse))
	for _, contact := range reverse {
		if contact.Block || contact.Deleted {
			continue
		}
		out = append(out, contact.Email)
	}
	return out
}

// federatedYmsgPresence maps Yahoo pager presence onto MSNP statuses for
// contacts watching the account from the Messenger frontend: anyone online
// on either network appears online, as the real Yahoo/Windows Live
// federation presented it.
func (s *Server) federatedYmsgPresence(email string) (string, bool) {
	id := yahooUsernameForEmail(email)
	if id == "" {
		return "", false
	}
	p, online := s.ymsg.presenceOf(id)
	if !online {
		return "", false
	}
	switch p.status {
	case ymsgStatusAvailable:
		return "NLN", true
	case ymsgStatusBusy:
		return "BSY", true
	default:
		// BRB, not at home/desk, on vacation, stepped out and the custom
		// away states all read as away on the Messenger side.
		return "AWY", true
	}
}

func (s *Server) logf(format string, args ...any) {
	log.Printf(format, args...)
}

func (s *Server) countMessageReceived() {
	if s != nil {
		s.statsMessagesReceived.Add(1)
	}
}

func (s *Server) countMessageSent() {
	if s != nil {
		s.statsMessagesSent.Add(1)
	}
}

func (s *Server) setBoundAddr(name, addr string) {
	s.boundMu.Lock()
	s.boundAddrs[name] = addr
	s.boundMu.Unlock()
}

func (s *Server) boundAddr(name string) string {
	s.boundMu.RLock()
	defer s.boundMu.RUnlock()
	return s.boundAddrs[name]
}

func (s *Server) publicServiceAddr(name, configured string) string {
	return s.publicServiceAddrWithOverride(name, configured, "")
}

func (s *Server) publicServiceAddrWithOverride(name, configured, override string) string {
	if override != "" {
		// An explicit public override is a complete address; use it verbatim
		// so referrals honor the configured hostname.
		return override
	}
	if addr := s.boundAddr(name); addr != "" {
		configured = addr
	}
	return publicAddress(s.cfg.PublicHost, configured)
}

func (s *Server) Run(ctx context.Context) error {
	listeners := []struct {
		name    string
		addr    string
		handler func(*wireConn)
	}{
		{"dispatch", s.cfg.DispatchAddr, s.serveDispatch},
		{"notification", s.cfg.NotificationAddr, s.serveNotification},
		{"switchboard", s.cfg.SwitchboardAddr, s.serveSwitchboard},
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, len(listeners)+1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.hub.expireLoop(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.gateway.expireLoop(ctx.Done())
	}()
	for _, listener := range listeners {
		listener := listener
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.listen(ctx, listener.name, listener.addr, listener.handler); err != nil {
				errCh <- fmt.Errorf("%s listener %s: %w", listener.name, listener.addr, err)
				cancel()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.listenHTTPAuth(ctx); err != nil {
			errCh <- fmt.Errorf("HTTP auth listener %s: %w", s.cfg.HTTPAuthAddr, err)
			cancel()
		}
	}()
	if s.cfg.MSNP24TLSAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.listenMSNP24TLS(ctx); err != nil {
				errCh <- fmt.Errorf("MSNP24 TLS listener %s: %w", s.cfg.MSNP24TLSAddr, err)
				cancel()
			}
		}()
	}
	if s.cfg.IRCAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.listenIRC(ctx); err != nil {
				errCh <- fmt.Errorf("IRC listener %s: %w", s.cfg.IRCAddr, err)
				cancel()
			}
		}()
	}
	if s.cfg.YMSGAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.listenYMSG(ctx); err != nil {
				errCh <- fmt.Errorf("YMSG listener %s: %w", s.cfg.YMSGAddr, err)
				cancel()
			}
		}()
	}

	select {
	case <-ctx.Done():
		wg.Wait()
		if len(errCh) > 0 {
			return <-errCh
		}
		return nil
	case err := <-errCh:
		cancel()
		wg.Wait()
		return err
	}
}

func (s *Server) listen(ctx context.Context, name, addr string, handler func(*wireConn)) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	s.setBoundAddr(name, ln.Addr().String())
	defer ln.Close()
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
		wc := newWireConn(nc)
		go handler(wc)
	}
}

func (s *Server) listenMSNP24TLS(ctx context.Context) error {
	certificate, err := tls.LoadX509KeyPair(s.cfg.MSNP24TLSCert, s.cfg.MSNP24TLSKey)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.MSNP24TLSAddr)
	if err != nil {
		return err
	}
	s.setBoundAddr("msnp24tls", ln.Addr().String())
	defer ln.Close()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS10}
	for {
		nc, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		wc := newWireConn(tls.Server(nc, tlsConfig))
		go s.serveNotification(wc)
	}
}

const defaultWriteTimeout = 10 * time.Second

type wireConn struct {
	conn   net.Conn
	reader *bufio.Reader

	writeMu      sync.Mutex
	closeMu      sync.Once
	writeTimeout time.Duration
}

func newWireConn(nc net.Conn) *wireConn {
	return &wireConn{conn: nc, reader: bufio.NewReader(nc), writeTimeout: defaultWriteTimeout}
}

func (c *wireConn) read() (*msnp.Message, error) {
	return msnp.ReadMessage(c.reader)
}

func (c *wireConn) send(command string, args ...string) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	return msnp.WriteMessage(bufio.NewWriter(c.conn), command, args...)
}

func (c *wireConn) sendPayload(command string, args []string, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	return msnp.WritePayload(bufio.NewWriter(c.conn), command, args, payload)
}

func (c *wireConn) close() {
	c.closeMu.Do(func() {
		c.conn.Close()
	})
}

func negotiateDialect(args []string) int {
	best := 0
	for _, arg := range args {
		if !strings.HasPrefix(arg, "MSNP") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "MSNP"))
		if err == nil && n >= 2 && n <= 22 && n > best {
			best = n
		}
	}
	return best
}
