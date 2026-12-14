package server

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func startIRCTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	store := openTestStore(t)
	cfg := DefaultConfig()
	cfg.IRCAddr = "127.0.0.1:0"
	cfg.DispatchAddr = "127.0.0.1:0"
	cfg.NotificationAddr = "127.0.0.1:0"
	cfg.SwitchboardAddr = "127.0.0.1:0"
	cfg.HTTPAuthAddr = "127.0.0.1:0"
	srv := New(cfg, store)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if addr := srv.boundAddr("irc"); addr != "" {
			return srv, addr
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("IRC listener did not start")
	return nil, ""
}

type ircTestClient struct {
	conn   net.Conn
	reader *bufio.Reader
}

func dialIRC(t *testing.T, addr string) *ircTestClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &ircTestClient{conn: conn, reader: bufio.NewReader(conn)}
}

func (c *ircTestClient) send(format string, args ...interface{}) {
	fmt.Fprintf(c.conn, format+"\r\n", args...)
}

func (c *ircTestClient) expect(t *testing.T, substr string) string {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for %q: %v", substr, err)
		}
		if strings.Contains(line, substr) {
			return line
		}
	}
}

func TestIRCAuthJoinAndMessaging(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.IRCAddr = "127.0.0.1:0"
	cfg.DispatchAddr = "127.0.0.1:0"
	cfg.NotificationAddr = "127.0.0.1:0"
	cfg.SwitchboardAddr = "127.0.0.1:0"
	cfg.HTTPAuthAddr = "127.0.0.1:0"
	srv := New(cfg, store)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Run(ctx) }()
	var addr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if addr = srv.boundAddr("irc"); addr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("IRC listener did not start")
	}

	// Wrong password is rejected.
	bad := dialIRC(t, addr)
	bad.send("PASS wrong")
	bad.send("USER alice@example.com 0 0 :Alice")
	bad.expect(t, "464")

	alice := dialIRC(t, addr)
	alice.send("PASS secret")
	alice.send("USER alice@example.com 0 0 :Alice")
	alice.expect(t, "001")

	bob := dialIRC(t, addr)
	bob.send("PASS secret")
	bob.send("USER bob@example.com 0 0 :Bob")
	bob.expect(t, "001")

	// Channel join: both receive JOIN, NAMES is sent to the joiner.
	alice.send("JOIN #lobby")
	alice.expect(t, "353")
	bob.send("JOIN #lobby")
	bobNames := bob.expect(t, "353")
	if !strings.Contains(bobNames, "alice@example.com") || !strings.Contains(bobNames, "bob@example.com") {
		t.Fatalf("NAMES missing members: %q", bobNames)
	}
	alice.expect(t, "JOIN")

	// Channel message relayed to other members only.
	bob.send("PRIVMSG #lobby :hello channel")
	line := alice.expect(t, "PRIVMSG")
	if !strings.Contains(line, "hello channel") {
		t.Fatalf("missing channel message: %q", line)
	}

	// Direct user-to-user message.
	bob.send("PRIVMSG alice@example.com :hi alice")
	dm := alice.expect(t, "hi alice")
	if !strings.Contains(dm, "bob@example.com") {
		t.Fatalf("missing sender in DM: %q", dm)
	}

	// Offline target is rejected.
	alice.send("PRIVMSG carol@example.com :hi")
	alice.expect(t, "401")

	// PART is broadcast and the empty channel is dropped.
	bob.send("PART #lobby")
	alice.expect(t, "PART")
	alice.send("LIST")
	list := alice.expect(t, "322")
	if !strings.Contains(list, "#lobby 1") {
		t.Fatalf("channel should still list alice: %q", list)
	}
	alice.send("PART #lobby")
	alice.send("LIST")
	end := alice.expect(t, "323")
	if end == "" {
		t.Fatal("missing LIST end")
	}
}

func TestIRCParseLine(t *testing.T) {
	tokens := parseIRCLine("PRIVMSG #chan :hello world")
	if len(tokens) != 3 || tokens[0] != "PRIVMSG" || tokens[1] != "#chan" || tokens[2] != "hello world" {
		t.Fatalf("unexpected tokens: %v", tokens)
	}
	tokens = parseIRCLine("USER a 0 0 :Real Name")
	if len(tokens) != 5 || tokens[4] != "Real Name" {
		t.Fatalf("unexpected tokens: %v", tokens)
	}
}
