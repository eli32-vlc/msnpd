package server

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eli32-vlc/msnpd/internal/msnp"
)

type testClient struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	t    *testing.T
}

func dialTestClient(t *testing.T, address string) *testClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c := &testClient{conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn), t: t}
	t.Cleanup(func() { conn.Close() })
	return c
}

func (c *testClient) send(command string, args ...string) {
	c.t.Helper()
	if err := msnp.WriteMessage(c.w, command, args...); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) sendPayload(command string, args []string, payload []byte) {
	c.t.Helper()
	if err := msnp.WritePayload(c.w, command, args, payload); err != nil {
		c.t.Fatal(err)
	}
}

func (c *testClient) expect(command string) *msnp.Message {
	c.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	c.conn.SetReadDeadline(deadline)
	for time.Now().Before(deadline) {
		msg, err := msnp.ReadMessage(c.r)
		if err != nil {
			c.t.Fatalf("waiting for %s: %v", command, err)
		}
		if msg.Command == command {
			return msg
		}
	}
	c.t.Fatalf("timed out waiting for %s", command)
	return nil
}

func freeAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func startTestServer(t *testing.T) (Config, *Store) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.PublicHost = "127.0.0.1"
	cfg.DispatchAddr = freeAddress(t)
	cfg.NotificationAddr = freeAddress(t)
	cfg.SwitchboardAddr = freeAddress(t)
	cfg.DatabasePath = filepath.Join(t.TempDir(), "msnpd.db")
	store, err := OpenStore(cfg.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = New(cfg, store).Run(ctx)
	}()
	for _, address := range []string{cfg.DispatchAddr, cfg.NotificationAddr, cfg.SwitchboardAddr} {
		waitForListener(t, address)
	}
	return cfg, store
}

func waitForListener(t *testing.T, address string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("listener %s did not start", address)
}

func loginMSNP2(t *testing.T, cfg Config, store *Store, email, password string) *testClient {
	t.Helper()
	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP2", "CVR0")
	dispatch.expect("VER")
	dispatch.send("INF", "2")
	dispatch.expect("INF")
	dispatch.send("USR", "3", "MD5", "I", email)
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) < 3 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected dispatch XFR args %#v", xfr.Args)
	}
	dispatch.conn.Close()

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", "MSNP2", "CVR0")
	notification.expect("VER")
	notification.send("INF", "2")
	notification.expect("INF")
	notification.send("USR", "3", "MD5", "I", email)
	challenge := notification.expect("USR")
	if len(challenge.Args) < 4 {
		t.Fatalf("unexpected USR challenge %#v", challenge.Args)
	}
	user, err := store.GetUser(email)
	if err != nil {
		t.Fatal(err)
	}
	notification.send("USR", "4", "MD5", "S", LegacyMD5(user.Salt, password))
	notification.expect("USR")
	return notification
}

func TestMSNP2EndToEndMessaging(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	alice := loginMSNP2(t, cfg, store, "alice@example.com", "secret")
	bob := loginMSNP2(t, cfg, store, "bob@example.com", "secret")

	alice.send("SYN", "5", "0")
	alice.expect("SYN")
	alice.expect("GTC")
	alice.expect("BLP")

	alice.send("ADD", "6", "FL", "bob@example.com", "Bob")
	alice.expect("ADD")
	alice.send("ADD", "7", "AL", "bob@example.com", "Bob")
	alice.expect("ADD")
	bob.send("ADD", "5", "FL", "alice@example.com", "Alice")
	bob.expect("ADD")
	bob.send("ADD", "6", "AL", "alice@example.com", "Alice")
	bob.expect("ADD")

	alice.send("CHG", "8", "NLN")
	alice.expect("CHG")
	bob.send("CHG", "8", "NLN")
	bob.expect("CHG")

	alice.send("XFR", "9", "SB")
	xfr := alice.expect("XFR")
	if len(xfr.Args) < 5 {
		t.Fatalf("unexpected switchboard XFR args %#v", xfr.Args)
	}
	aliceSBAddress := xfr.Args[2]
	creatorToken := xfr.Args[4]
	if aliceSBAddress != cfg.SwitchboardAddr {
		t.Fatalf("switchboard address %q, want %q", aliceSBAddress, cfg.SwitchboardAddr)
	}

	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceSB.send("USR", "1", "alice@example.com", creatorToken)
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "bob@example.com")
	aliceSB.expect("CAL")

	rng := bob.expect("RNG")
	if len(rng.Args) < 6 {
		t.Fatalf("unexpected RNG args %#v", rng.Args)
	}
	sessionID := rng.Args[0]
	inviteToken := rng.Args[3]

	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	bobSB.send("ANS", "1", "bob@example.com", inviteToken, sessionID)
	bobSB.expect("ANS")
	aliceSB.expect("JOI")

	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello bob")
	aliceSB.sendPayload("MSG", []string{"3", "A"}, payload)
	aliceSB.expect("ACK")
	msg := bobSB.expect("MSG")
	if !strings.Contains(string(msg.Payload), "hello bob") {
		t.Fatalf("unexpected payload %q", msg.Payload)
	}
}

func TestAddForwardListSendsExistingPresence(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	carol := loginMSNP2(t, cfg, store, "carol@example.com", "secret")
	carol.send("CHG", "1", "NLN")
	carol.expect("CHG")

	alice := loginMSNP2(t, cfg, store, "alice@example.com", "secret")
	alice.send("ADD", "1", "FL", "carol@example.com", "Carol")
	alice.expect("ADD")
	iln := alice.expect("ILN")
	if len(iln.Args) < 3 || iln.Args[1] != "NLN" || iln.Args[2] != "carol@example.com" {
		t.Fatalf("unexpected ILN args %#v", iln.Args)
	}
}

func TestSecondLoginDisconnectsFirstMSNP2Session(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}

	first := loginMSNP2(t, cfg, store, "alice@example.com", "secret")
	loginMSNP2(t, cfg, store, "alice@example.com", "secret")
	out := first.expect("OUT")
	if len(out.Args) == 0 || out.Args[0] != "OTH" {
		t.Fatalf("unexpected OUT args %#v", out.Args)
	}
}

func TestBlockingContactBroadcastsOffline(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNP2(t, cfg, store, "bob@example.com", "secret")
	bob.send("ADD", "1", "FL", "alice@example.com", "Alice")
	bob.expect("ADD")
	bob.send("CHG", "2", "NLN")
	bob.expect("CHG")

	alice := loginMSNP2(t, cfg, store, "alice@example.com", "secret")
	alice.send("CHG", "1", "NLN")
	alice.expect("CHG")
	bob.expect("NLN")

	alice.send("ADD", "2", "BL", "bob@example.com", "Bob")
	alice.expect("ADD")
	fln := bob.expect("FLN")
	if len(fln.Args) == 0 || fln.Args[0] != "alice@example.com" {
		t.Fatalf("unexpected FLN args %#v", fln.Args)
	}
}

func TestHiddenUserCannotRequestSwitchboard(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	alice := loginMSNP2(t, cfg, store, "alice@example.com", "secret")
	alice.send("CHG", "1", "HDN")
	alice.expect("CHG")
	alice.send("XFR", "2", "SB")
	response := alice.expect("913")
	if len(response.Args) == 0 || response.Args[0] != "2" {
		t.Fatalf("unexpected 913 args %#v", response.Args)
	}
}

func TestConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := WriteDefaultConfig(path); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabasePath == "" || cfg.DispatchAddr == "" {
		t.Fatalf("bad config %#v", cfg)
	}
}
