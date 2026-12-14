package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// IRC frontend: an RFC1459-flavoured bridge that lets standard IRC clients sign
// in with their msnpd account credentials. Channels are server-local rooms
// shared by every signed-in IRC session; direct messages are relayed between
// IRC sessions belonging to the target account when the target is online.

type ircChannel struct {
	name    string
	members map[*ircSession]bool
	topic   string
}

type ircState struct {
	mu       sync.Mutex
	channels map[string]*ircChannel
	// sessions keyed by lowercase account email
	sessions map[string][]*ircSession
}

func newIRCState() *ircState {
	return &ircState{channels: make(map[string]*ircChannel), sessions: make(map[string][]*ircSession)}
}

func normalizeIRCChannelName(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return "", false
	}
	if !strings.HasPrefix(value, "#") {
		value = "#" + value
	}
	if strings.ContainsAny(value, " \x00\r\n,") {
		return "", false
	}
	return strings.ToLower(value), true
}

func ircMessageText(value string) (string, bool) {
	if value == "" || len(value) > 900 || strings.ContainsAny(value, "\x00\r\n") {
		return "", false
	}
	return value, true
}

type ircSession struct {
	server   *Server
	state    *ircState
	conn     net.Conn
	writeMu  sync.Mutex
	closeMu  sync.Once
	user     *User
	password string
	nick     string
	closed   chan struct{}
}

func (s *ircSession) send(source, command string, args ...string) {
	line := ":" + source + " " + command
	for i, arg := range args {
		if i == len(args)-1 && (strings.Contains(arg, " ") || arg == "" || strings.HasPrefix(arg, ":")) {
			line += " :" + arg
		} else {
			line += " " + arg
		}
	}
	if len(line) > 510 {
		line = line[:510]
	}
	s.writeMu.Lock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = s.conn.Write([]byte(line + "\r\n"))
	s.conn.SetWriteDeadline(time.Time{})
	s.writeMu.Unlock()
}

func (s *ircSession) sendNumeric(numeric int, args ...string) {
	s.send("msnpd", fmt.Sprintf("%03d", numeric), args...)
}

func (s *ircSession) close() {
	s.closeMu.Do(func() {
		close(s.closed)
		_ = s.conn.Close()
		s.state.mu.Lock()
		if s.user != nil {
			key := strings.ToLower(s.user.Email)
			remaining := s.state.sessions[key][:0]
			for _, other := range s.state.sessions[key] {
				if other != s {
					remaining = append(remaining, other)
				}
			}
			if len(remaining) == 0 {
				delete(s.state.sessions, key)
			} else {
				s.state.sessions[key] = remaining
			}
			for _, channel := range s.state.channels {
				if channel.members[s] {
					delete(channel.members, s)
					for member := range channel.members {
						member.send(s.user.Email, "PART", channel.name)
					}
				}
			}
		}
		s.state.mu.Unlock()
	})
}

func (st *ircState) channel(name string) *ircChannel {
	channel := st.channels[name]
	if channel == nil {
		channel = &ircChannel{name: name, members: make(map[*ircSession]bool)}
		st.channels[name] = channel
	}
	return channel
}

func (st *ircState) online(email string) bool {
	return len(st.sessions[strings.ToLower(email)]) > 0
}

func parseIRCLine(line string) []string {
	var tokens []string
	for {
		line = strings.TrimLeft(line, " ")
		if line == "" {
			break
		}
		if strings.HasPrefix(line, ":") {
			tokens = append(tokens, line[1:])
			break
		}
		idx := strings.IndexByte(line, ' ')
		if idx < 0 {
			tokens = append(tokens, line)
			break
		}
		tokens = append(tokens, line[:idx])
		line = line[idx:]
	}
	return tokens
}

func (s *ircSession) join(channelName string) {
	name, ok := normalizeIRCChannelName(channelName)
	if !ok {
		s.sendNumeric(403, s.user.Email, channelName, "No such channel")
		return
	}
	s.state.mu.Lock()
	channel := s.state.channel(name)
	if channel.members[s] {
		s.state.mu.Unlock()
		return
	}
	channel.members[s] = true
	members := make([]*ircSession, 0, len(channel.members))
	for member := range channel.members {
		members = append(members, member)
	}
	s.state.mu.Unlock()
	for _, member := range members {
		member.send(s.user.Email, "JOIN", name)
	}
	names := make([]string, 0, len(members))
	for _, member := range members {
		names = append(names, member.user.Email)
	}
	sort.Strings(names)
	s.sendNumeric(353, s.user.Email, "=", name, strings.Join(names, " "))
	s.sendNumeric(366, s.user.Email, name, "End of /NAMES list")
}

func (s *ircSession) part(channelName, message string) {
	name, ok := normalizeIRCChannelName(channelName)
	if !ok {
		return
	}
	s.state.mu.Lock()
	channel := s.state.channels[name]
	if channel == nil || !channel.members[s] {
		s.state.mu.Unlock()
		s.sendNumeric(442, s.user.Email, name, "You're not on that channel")
		return
	}
	delete(channel.members, s)
	members := make([]*ircSession, 0, len(channel.members))
	for member := range channel.members {
		members = append(members, member)
	}
	if len(channel.members) == 0 {
		delete(s.state.channels, name)
	}
	s.state.mu.Unlock()
	s.send(s.user.Email, "PART", name)
	for _, member := range members {
		member.send(s.user.Email, "PART", name)
	}
}

func (s *ircSession) privmsg(target, text string) {
	content, ok := ircMessageText(text)
	if !ok {
		return
	}
	if strings.HasPrefix(target, "#") {
		name, valid := normalizeIRCChannelName(target)
		if !valid {
			return
		}
		s.state.mu.Lock()
		channel := s.state.channels[name]
		if channel == nil || !channel.members[s] {
			s.state.mu.Unlock()
			s.sendNumeric(404, s.user.Email, name, "Cannot send to channel")
			return
		}
		members := make([]*ircSession, 0, len(channel.members))
		for member := range channel.members {
			if member != s {
				members = append(members, member)
			}
		}
		s.state.mu.Unlock()
		for _, member := range members {
			s.server.statsMessagesSent.Add(1)
			member.send(s.user.Email, "PRIVMSG", name, content)
		}
		return
	}
	email := strings.ToLower(strings.TrimSpace(target))
	if email == "" || len(email) > 320 {
		return
	}
	s.state.mu.Lock()
	targets := append([]*ircSession(nil), s.state.sessions[email]...)
	s.state.mu.Unlock()
	if len(targets) == 0 {
		s.sendNumeric(401, s.user.Email, target, "No such nick/channel")
		return
	}
	for _, session := range targets {
		s.server.statsMessagesSent.Add(1)
		session.send(s.user.Email, "PRIVMSG", email, content)
	}
}

func (s *ircSession) handle(tokens []string) {
	if len(tokens) == 0 {
		return
	}
	command := strings.ToUpper(tokens[0])
	args := tokens[1:]
	if s.user == nil {
		switch command {
		case "PASS":
			if len(args) >= 1 {
				s.password = args[0]
			}
		case "NICK":
			// Authentication uses USER below; NICK is accepted and ignored because
			// IRC identity is the account email.
		case "USER":
			if len(args) < 4 {
				s.sendNumeric(461, "USER", "Not enough parameters")
				return
			}
			email := strings.ToLower(strings.TrimSpace(args[0]))
			password := s.password
			s.password = ""
			if len(email) > 320 || len(password) > 256 {
				s.sendNumeric(464, "Wrong email/password")
				return
			}
			user, err := s.server.store.AuthenticatePassword(email, password)
			if err != nil || user == nil {
				s.sendNumeric(464, "Wrong email/password")
				return
			}
			s.user = user
			s.state.mu.Lock()
			key := strings.ToLower(user.Email)
			s.state.sessions[key] = append(s.state.sessions[key], s)
			s.state.mu.Unlock()
			s.sendNumeric(1, user.Email, "Log on successful.")
		case "PING":
			s.send("msnpd", "PONG", args...)
		case "QUIT":
			s.close()
		}
		return
	}
	switch command {
	case "PING":
		s.send("msnpd", "PONG", args...)
	case "JOIN":
		if len(args) >= 1 {
			for _, name := range strings.Split(args[0], ",") {
				s.join(name)
			}
		}
	case "PART":
		if len(args) >= 1 {
			message := ""
			if len(args) >= 2 {
				message = args[1]
			}
			s.part(args[0], message)
		}
	case "PRIVMSG":
		if len(args) >= 2 {
			s.server.statsMessagesReceived.Add(1)
			s.privmsg(args[0], args[1])
		}
	case "LIST":
		s.state.mu.Lock()
		names := make([]string, 0, len(s.state.channels))
		counts := make(map[string]int)
		for name, channel := range s.state.channels {
			names = append(names, name)
			counts[name] = len(channel.members)
		}
		s.state.mu.Unlock()
		sort.Strings(names)
		for _, name := range names {
			s.sendNumeric(322, s.user.Email, name, fmt.Sprintf("%d", counts[name]))
		}
		s.sendNumeric(323, s.user.Email, "End of /LIST")
	case "WHO":
		if len(args) < 1 {
			return
		}
		name, ok := normalizeIRCChannelName(args[0])
		if !ok {
			return
		}
		s.state.mu.Lock()
		channel := s.state.channels[name]
		members := make([]*ircSession, 0)
		if channel != nil {
			for member := range channel.members {
				members = append(members, member)
			}
		}
		s.state.mu.Unlock()
		for _, member := range members {
			display := member.user.DisplayName
			if display == "" {
				display = member.user.Email
			}
			s.sendNumeric(352, s.user.Email, name, member.user.Email, "msnpd", "msnpd", member.user.Email, "H", "0 "+display)
		}
		s.sendNumeric(315, s.user.Email, name, "End of /WHO list")
	case "MODE":
		// Channel modes are not meaningful for server-local rooms.
	case "WHOIS":
		if len(args) >= 1 {
			target := strings.ToLower(strings.TrimPrefix(args[0], ":"))
			email := strings.ToLower(s.user.Email)
			nick := email
			if target != "" && target != email {
				if target == strings.SplitN(email, "@", 2)[0] {
					nick = email
				} else if strings.Contains(target, "@") {
					if _, err := s.server.store.GetUser(target); err != nil {
						s.sendNumeric(401, s.user.Email, args[0], "No such nick/channel")
						return
					}
					nick = target
				} else {
					s.sendNumeric(401, s.user.Email, args[0], "No such nick/channel")
					return
				}
			}
			s.sendNumeric(311, s.user.Email, nick, nick, "msnpd", "*", nick)
			s.sendNumeric(312, s.user.Email, nick, "msnpd", "msnpd IRC frontend")
			s.sendNumeric(318, s.user.Email, nick, "End of /WHOIS")
		}
	case "NICK", "USERHOST", "CAP", "ISON":
		// Accepted and ignored: identity is fixed to the account email.
	case "INVITE":
		// Rooms are open; invitees may join freely.
	case "QUIT":
		s.close()
	default:
		s.sendNumeric(421, command, "Not supported")
	}
}

func (s *Server) serveIRC(wc *wireConn) {
	session := &ircSession{server: s, state: s.irc, conn: wc.conn, closed: make(chan struct{})}
	defer session.close()
	scanner := bufio.NewScanner(wc.conn)
	scanner.Buffer(make([]byte, 0, 4096), 16384)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		session.handle(parseIRCLine(line))
		select {
		case <-session.closed:
			return
		default:
		}
	}
}

func (s *Server) listenIRC(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.IRCAddr)
	if err != nil {
		return err
	}
	s.setBoundAddr("irc", ln.Addr().String())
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
		go s.serveIRC(wc)
	}
}
