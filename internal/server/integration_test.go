package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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

func (c *testClient) expectAny() *msnp.Message {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	msg, err := msnp.ReadMessage(c.r)
	if err != nil {
		c.t.Fatalf("waiting for frame: %v", err)
	}
	return msg
}

func (c *testClient) expectNoFrame(duration time.Duration) {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(duration))
	msg, err := msnp.ReadMessage(c.r)
	if err == nil {
		c.t.Fatalf("unexpected frame %s %#v %q", msg.Command, msg.Args, msg.Payload)
	}
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		c.t.Fatalf("waiting for no frame: %v", err)
	}
}

func (c *testClient) expectClosed() {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := msnp.ReadMessage(c.r)
	if err == nil {
		c.t.Fatal("expected connection to close")
	}
}

func (c *testClient) expectEventuallyClosed() {
	c.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.conn.SetReadDeadline(deadline)
		if _, err := msnp.ReadMessage(c.r); err != nil {
			return
		}
	}
	c.t.Fatal("connection stayed open")
}

func sendMSNP21UserPUT(t *testing.T, client *testClient, email, endpoint, trid, body string) {
	t.Helper()
	payload := []byte("Routing: 1.0\r\nTo: 1:" + email + "\r\nFrom: 1:" + email + ";epid=" + endpoint + "\r\n\r\nReliability: 1.0\r\nFlags: ACK\r\nStream: 1\r\n\r\nPublication: 1.0\r\nUri: /user\r\nContent-Type: application/user+xml\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n" + body)
	client.sendPayload("PUT", []string{trid}, payload)
	client.expect("PUT")
}

func expectNFYFromContaining(t *testing.T, client *testClient, from, needle string) *msnp.Message {
	t.Helper()
	for i := 0; i < 10; i++ {
		frame := client.expectAny()
		if frame.Command == "NFY" && strings.Contains(string(frame.Payload), "From: "+from+"\r\n") && strings.Contains(string(frame.Payload), needle) {
			return frame
		}
	}
	t.Fatalf("timed out waiting for NFY from %s containing %s", from, needle)
	return nil
}

func expectNFYFrom(t *testing.T, client *testClient, from string) *msnp.Message {
	t.Helper()
	return expectNFYFromContaining(t, client, from, "From: ")
}

func expectNFYDELContaining(t *testing.T, client *testClient, from, needle string) *msnp.Message {
	t.Helper()
	for i := 0; i < 10; i++ {
		frame := client.expectAny()
		if frame.Command == "NFY" && len(frame.Args) == 1 && frame.Args[0] == "DEL" && strings.Contains(string(frame.Payload), "From: "+from+"\r\n") && strings.Contains(string(frame.Payload), needle) {
			return frame
		}
	}
	t.Fatalf("timed out waiting for NFY DEL from %s containing %s", from, needle)
	return nil
}

func startTestServer(t *testing.T) (Config, *Store) {
	t.Helper()
	return startTestServerWithConfig(t, DefaultConfig())
}

func startTestServerWithConfig(t *testing.T, cfg Config) (Config, *Store) {
	t.Helper()
	cfg.PublicHost = "127.0.0.1"
	cfg.DispatchAddr = "127.0.0.1:0"
	cfg.NotificationAddr = "127.0.0.1:0"
	cfg.SwitchboardAddr = "127.0.0.1:0"
	cfg.HTTPAuthAddr = "127.0.0.1:0"
	cfg.DatabasePath = filepath.Join(t.TempDir(), "msnpd.db")
	cfg.SignupEnabled = true
	store, err := OpenStore(cfg.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server := New(cfg, store)
	go func() {
		_ = server.Run(ctx)
	}()
	cfg.DispatchAddr = waitForServerListener(t, server, "dispatch")
	cfg.NotificationAddr = waitForServerListener(t, server, "notification")
	cfg.SwitchboardAddr = waitForServerListener(t, server, "switchboard")
	cfg.HTTPAuthAddr = waitForServerListener(t, server, "httpauth")
	if cfg.MSNP24TLSAddr != "" {
		cfg.MSNP24TLSAddr = waitForServerListener(t, server, "msnp24tls")
	}
	return cfg, store
}

func waitForServerListener(t *testing.T, server *Server, name string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if address := server.boundAddr(name); address != "" {
			return address
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s listener did not start", name)
	return ""
}

func writeTestTLSCertificate(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyData := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(certPath, certData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyData, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestPPCRLConfigEndpointServesConfiguredFile(t *testing.T) {
	cfg := DefaultConfig()
	artifact := filepath.Join(t.TempDir(), "ppcrlconfig.bin")
	payload := []byte("signed-test-ppcrconfig")
	if err := os.WriteFile(artifact, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.PPCRLConfigFile = artifact
	cfg, _ = startTestServerWithConfig(t, cfg)

	for _, path := range []string{"/ppcrlconfig.bin", "/ppcrlconfig600.bin"} {
		response, err := http.Get("http://" + cfg.HTTPAuthAddr + path)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || !bytes.Equal(data, payload) || response.Header.Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("unexpected %s response status/body/content type %d %q %q", path, response.StatusCode, data, response.Header.Get("Content-Type"))
		}
	}
	upload, err := http.Post("http://"+cfg.HTTPAuthAddr+"/uploaddata.aspx", "application/octet-stream", strings.NewReader("MSQMx telemetry"))
	if err != nil {
		t.Fatal(err)
	}
	upload.Body.Close()
	if upload.StatusCode != http.StatusOK {
		t.Fatalf("uploaddata status %d", upload.StatusCode)
	}
}

func loginMSNP2(t *testing.T, cfg Config, store *Store, email, password string) *testClient {
	t.Helper()
	return loginMSNP(t, cfg, store, "MSNP2", email, password)
}

func loginMSNP(t *testing.T, cfg Config, store *Store, version, email, password string) *testClient {
	t.Helper()
	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", version, "CVR0")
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
	notification.send("VER", "1", version, "CVR0")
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

func TestMSNP2CTPLogin(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", "MSNP2", "CVR0")
	notification.expect("VER")
	notification.send("INF", "2")
	notification.expect("INF")
	notification.send("USR", "3", "CTP", "I", "alice@example.com", "secret")
	response := notification.expect("USR")
	if len(response.Args) < 4 || response.Args[1] != "OK" || response.Args[2] != "alice@example.com" {
		t.Fatalf("unexpected CTP login response %#v", response.Args)
	}

	legacy := dialTestClient(t, cfg.NotificationAddr)
	legacy.send("VER", "1", "MSNP3", "CVR0")
	legacy.expect("VER")
	legacy.send("INF", "2")
	legacy.expect("INF")
	legacy.send("USR", "3", "CTP", "I", "alice@example.com", "secret")
	legacy.expect("911")
}

func TestDispatchMSNP2CTPAndDirectXFRReferral(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP2", "CVR0")
	dispatch.expect("VER")
	dispatch.send("INF", "2")
	dispatch.expect("INF")
	dispatch.send("USR", "3", "CTP", "I", "alice@example.com", "secret")
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) != 3 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected CTP dispatch referral %#v", xfr.Args)
	}

	direct := dialTestClient(t, cfg.DispatchAddr)
	direct.send("VER", "1", "MSNP2", "CVR0")
	direct.expect("VER")
	direct.send("XFR", "2", "NS")
	xfr = direct.expect("XFR")
	if len(xfr.Args) != 3 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected direct dispatch referral %#v", xfr.Args)
	}
}

func TestMSNP5MSGSTRSTUsesPatchDownload(t *testing.T) {
	cfg, _ := startTestServer(t)
	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP5", "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVR", "2", "0x0409", "winnt", "6.1", "i386", "MSGSTRST", "3.6.0026", "MSMSGS")
	response := dispatch.expect("CVR")
	if len(response.Args) != 6 || response.Args[3] != "1.0.0000" || !strings.Contains(response.Args[4], "/patch/3.0/Win98me/EN-US/msgstrst.dll") {
		t.Fatalf("unexpected MSGSTRST CVR response %#v", response.Args)
	}
}

func passportLoginToken(t *testing.T, cfg Config, email, password string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+cfg.HTTPAuthAddr+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Passport1.4 sign-in="+email+",pwd="+password)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("passport login status %d", resp.StatusCode)
	}
	info := resp.Header.Get("Authentication-Info")
	prefix := "Passport1.4 da-status=success,from-PP='"
	if !strings.HasPrefix(info, prefix) {
		t.Fatalf("unexpected Authentication-Info %q", info)
	}
	ticket := strings.TrimPrefix(info, prefix)
	end := strings.Index(ticket, "'")
	if end < 0 {
		t.Fatalf("unterminated Passport ticket %q", info)
	}
	return passportTicket(ticket[:end])
}

func loginMSNPTWN(t *testing.T, cfg Config, version, email, password string) *testClient {
	t.Helper()
	token := passportLoginToken(t, cfg, email, password)
	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", version, "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "6.2.0205", "msnmsgr")
	dispatch.expect("CVR")
	dispatch.send("USR", "3", "TWN", "I", email)
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) < 3 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected dispatch XFR args %#v", xfr.Args)
	}
	dispatch.conn.Close()

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", version, "CVR0")
	notification.expect("VER")
	notification.send("USR", "2", "TWN", "I", email)
	challenge := notification.expect("USR")
	if len(challenge.Args) < 4 || challenge.Args[1] != "TWN" || challenge.Args[2] != "S" {
		t.Fatalf("unexpected TWN challenge %#v", challenge.Args)
	}
	notification.send("USR", "3", "TWN", "S", "t="+token)
	ok := notification.expect("USR")
	dialect := negotiateDialect([]string{version})
	minimumArgs := 6
	if dialect >= 10 {
		minimumArgs = 5
	}
	if len(ok.Args) < minimumArgs || ok.Args[1] != "OK" || ok.Args[minimumArgs-1] != "0" {
		t.Fatalf("unexpected TWN login response %#v", ok.Args)
	}
	return notification
}

func TestMSNP8PassportLoginAndCapabilities(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNPTWN(t, cfg, "MSNP8", "bob@example.com", "secret")
	bob.send("CHG", "4", "NLN", "42")
	chg := bob.expect("CHG")
	if len(chg.Args) < 3 || chg.Args[2] != "42" {
		t.Fatalf("unexpected MSNP8 CHG args %#v", chg.Args)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP8", "alice@example.com", "secret")
	alice.send("ADD", "4", "FL", "bob@example.com", "Bob")
	alice.expect("ADD")
	alice.send("CHG", "5", "NLN", "42")
	alice.expect("CHG")
	iln := alice.expect("ILN")
	if len(iln.Args) < 5 || iln.Args[1] != "NLN" || iln.Args[2] != "bob@example.com" || iln.Args[4] != "42" {
		t.Fatalf("unexpected MSNP8 ILN args %#v", iln.Args)
	}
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

func TestMSNP6ChallengeResponse(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNP(t, cfg, store, "MSNP6", "alice@example.com", "secret")
	alice.send("CHG", "5", "NLN")
	alice.expect("CHG")
	challenge := alice.expect("CHL")
	if len(challenge.Args) < 2 || len(challenge.Args[1]) != 20 {
		t.Fatalf("unexpected CHL args %#v", challenge.Args)
	}
	response := LegacyMD5(challenge.Args[1], "Q1P7W2E4J9R8U3S5")
	alice.sendPayload("QRY", []string{"6", "msmsgs@msnmsgr.com"}, []byte(response))
	alice.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		line, err := alice.r.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for bare QRY response: %v", err)
		}
		if strings.HasPrefix(line, "QRY ") {
			break
		}
	}
}

func TestMSNP5PropertiesPersist(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNP(t, cfg, store, "MSNP5", "alice@example.com", "secret")
	alice.send("PRP", "5", "PHH", "1 (222) 3333")
	response := alice.expect("PRP")
	if len(response.Args) < 4 || response.Args[2] != "PHH" || response.Args[3] != "1 (222) 3333" {
		t.Fatalf("unexpected PRP args %#v", response.Args)
	}
	properties, err := store.UserProperties("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if properties["PHH"] != "1 (222) 3333" {
		t.Fatalf("stored PHH %q", properties["PHH"])
	}
}

func TestMSNP7ContactGroups(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	alice := loginMSNP(t, cfg, store, "MSNP7", "alice@example.com", "secret")
	alice.send("SYN", "5", "0")
	alice.expect("SYN")
	alice.expect("GTC")
	alice.expect("BLP")
	defaultGroup := alice.expect("LSG")
	if len(defaultGroup.Args) < 7 || defaultGroup.Args[4] != "0" || defaultGroup.Args[5] != "Other Contacts" {
		t.Fatalf("unexpected default LSG args %#v", defaultGroup.Args)
	}

	alice.send("ADG", "6", "Friends", "0")
	adg := alice.expect("ADG")
	if len(adg.Args) < 5 {
		t.Fatalf("unexpected ADG args %#v", adg.Args)
	}
	groupID := adg.Args[3]
	if groupID == "0" {
		t.Fatalf("ADG returned default group id")
	}

	alice.send("ADD", "7", "FL", "bob@example.com", "Bob", groupID)
	add := alice.expect("ADD")
	if len(add.Args) < 6 || add.Args[5] != groupID {
		t.Fatalf("unexpected grouped ADD args %#v", add.Args)
	}

	alice.send("SYN", "8", "0")
	alice.expect("SYN")
	lst := alice.expect("LST")
	if len(lst.Args) < 8 || lst.Args[1] != "FL" || lst.Args[7] != groupID {
		t.Fatalf("unexpected grouped LST args %#v", lst.Args)
	}

	alice.send("REM", "9", "FL", "bob@example.com", groupID)
	rem := alice.expect("REM")
	if len(rem.Args) < 5 || rem.Args[4] != groupID {
		t.Fatalf("unexpected grouped REM args %#v", rem.Args)
	}
	flags, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !flags.Forward {
		t.Fatal("group-only REM removed the forward-list contact")
	}

	alice.send("REM", "10", "FL", "bob@example.com", "0")
	defaultREM := alice.expect("REM")
	if len(defaultREM.Args) < 5 || defaultREM.Args[4] != "0" {
		t.Fatalf("unexpected default-group REM args %#v", defaultREM.Args)
	}
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !flags.Forward {
		t.Fatal("default-group REM removed the forward-list contact")
	}

	alice.send("ADD", "11", "FL", "bob@example.com", "Bob", groupID)
	alice.expect("ADD")
	alice.send("RMG", "12", groupID)
	alice.expect("RMG")
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || !flags.Forward {
		t.Fatalf("group deletion removed forward contact: %#v %v", flags, err)
	}
}

func TestForwardListSyncOmitsBlockedContactProperties(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SetUserProperty("bob@example.com", "PHH", "1 (222) 3333"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "BL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNP(t, cfg, store, "MSNP5", "alice@example.com", "secret")
	alice.send("SYN", "5", "0")
	alice.expect("SYN")
	first := alice.expect("LST")
	if len(first.Args) < 2 || first.Args[1] != "FL" {
		t.Fatalf("unexpected first LST args %#v", first.Args)
	}
	alice.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	next, err := msnp.ReadMessage(alice.r)
	if err != nil {
		t.Fatal(err)
	}
	if next.Command == "BPR" {
		t.Fatalf("blocked contact property leaked in BPR args %#v", next.Args)
	}
	if next.Command != "LST" {
		t.Fatalf("unexpected frame after FL sync: %s %#v", next.Command, next.Args)
	}
}

func TestMSNP9PresenceIncludesMSNObject(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	object := `<msnobj Creator="bob@example.com"/>`

	bob := loginMSNPTWN(t, cfg, "MSNP9", "bob@example.com", "secret")
	bob.send("CHG", "4", "NLN", "42", object)
	chg := bob.expect("CHG")
	if len(chg.Args) < 4 || chg.Args[3] != object {
		t.Fatalf("unexpected MSNP9 CHG args %#v", chg.Args)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP9", "alice@example.com", "secret")
	alice.send("ADD", "4", "FL", "bob@example.com", "Bob")
	alice.expect("ADD")
	alice.send("CHG", "5", "NLN", "42", "<msnobj/>")
	alice.expect("CHG")
	iln := alice.expect("ILN")
	if len(iln.Args) < 6 || iln.Args[4] != "42" || iln.Args[5] != object {
		t.Fatalf("unexpected MSNP9 ILN args %#v", iln.Args)
	}
}

func TestMSNP9PresenceFallsBackToRoamingUserTileObject(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	tile, err := base64.StdEncoding.DecodeString(testUserTilePNGBase64)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveUserTile("bob@example.com", "image/png", tile, tile, "", nil); err != nil {
		t.Fatal(err)
	}

	bob := loginMSNPTWN(t, cfg, "MSNP9", "bob@example.com", "secret")
	defer bob.conn.Close()
	bob.send("CHG", "4", "NLN", "42")
	bob.expect("CHG")

	alice := loginMSNPTWN(t, cfg, "MSNP9", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("ADD", "4", "FL", "bob@example.com", "Bob")
	alice.expect("ADD")
	iln := alice.expect("ILN")
	if len(iln.Args) < 6 {
		t.Fatalf("unexpected roaming tile ILN args %#v", iln.Args)
	}
	object := iln.Args[5]
	if object == "<msnobj/>" || !strings.Contains(object, "<msnobj") || !strings.Contains(object, `Creator="bob@example.com"`) || !strings.Contains(object, `SHA1D="`) || !strings.Contains(object, `SHA1C="`) {
		t.Fatalf("roaming tile object missing from ILN args %#v", iln.Args)
	}
}

func TestMSNP9SwitchboardDataMessageValidation(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP9", "alice@example.com", "secret")
	defer alice.conn.Close()
	bob := loginMSNPTWN(t, cfg, "MSNP9", "bob@example.com", "secret")
	defer bob.conn.Close()
	alice.send("CHG", "4", "NLN", "0")
	alice.expect("CHG")
	bob.send("CHG", "4", "NLN", "0")
	bob.expect("CHG")

	alice.send("XFR", "5", "SB")
	xfr := alice.expect("XFR")
	if len(xfr.Args) < 5 {
		t.Fatalf("unexpected switchboard XFR args %#v", xfr.Args)
	}
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer aliceSB.conn.Close()
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "bob@example.com")
	aliceSB.expect("CAL")
	rng := bob.expect("RNG")
	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer bobSB.conn.Close()
	bobSB.send("ANS", "1", "bob@example.com", rng.Args[3], rng.Args[0])
	bobSB.expect("ANS")
	aliceSB.expect("JOI")

	valid := []byte("MIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n\r\ndata")
	aliceSB.sendPayload("MSG", []string{"3", "D"}, valid)
	aliceSB.expect("ACK")
	if msg := bobSB.expect("MSG"); !strings.Contains(string(msg.Payload), "data") {
		t.Fatalf("valid data message was not delivered %q", msg.Payload)
	}

	invalid := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nnot data")
	aliceSB.sendPayload("MSG", []string{"4", "D"}, invalid)
	rejected := aliceSB.expect("282")
	if len(rejected.Args) != 1 || rejected.Args[0] != "4" {
		t.Fatalf("unexpected malformed data response %#v", rejected.Args)
	}
	bobSB.expectNoFrame(100 * time.Millisecond)
}

func TestMSNP8SyncUsesPassportEraFrames(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
		{"erin@example.com", "Erin"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "bob@example.com", "Bob", group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("carol@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "dave@example.com", "Dave"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "erin@example.com", "Erin"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetUserProperty("dave@example.com", "PHH", "1 (555) 3333"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetUserProperty("bob@example.com", "PHH", "1 (222) 3333"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP8", "alice@example.com", "secret")
	alice.send("SYN", "4", "0")
	syn := alice.expect("SYN")
	if len(syn.Args) < 4 || syn.Args[2] != "4" || syn.Args[3] != "2" {
		t.Fatalf("unexpected MSNP8 SYN args %#v", syn.Args)
	}
	gtc := alice.expect("GTC")
	if len(gtc.Args) != 1 || gtc.Args[0] != "A" {
		t.Fatalf("unexpected MSNP8 GTC args %#v", gtc.Args)
	}
	defaultGroup := alice.expect("LSG")
	if len(defaultGroup.Args) < 3 || defaultGroup.Args[0] != "0" || defaultGroup.Args[1] != "Other Contacts" {
		t.Fatalf("unexpected MSNP8 LSG args %#v", defaultGroup.Args)
	}
	bobEntry := alice.expect("LST")
	if len(bobEntry.Args) < 4 || bobEntry.Args[0] != "bob@example.com" || bobEntry.Args[2] != "1" || bobEntry.Args[3] != fmt.Sprint(group.ID) {
		t.Fatalf("unexpected MSNP8 forward LST args %#v", bobEntry.Args)
	}
	bpr := alice.expect("BPR")
	if len(bpr.Args) < 2 || bpr.Args[0] != "PHH" || bpr.Args[1] != "1 (222) 3333" {
		t.Fatalf("unexpected MSNP8 BPR args %#v", bpr.Args)
	}
	carolEntry := alice.expect("LST")
	if len(carolEntry.Args) != 3 || carolEntry.Args[0] != "carol@example.com" || carolEntry.Args[2] != "8" {
		t.Fatalf("unexpected MSNP8 reverse LST args %#v", carolEntry.Args)
	}
	daveEntry := alice.expect("LST")
	if len(daveEntry.Args) != 3 || daveEntry.Args[0] != "dave@example.com" || daveEntry.Args[2] != "2" {
		t.Fatalf("unexpected MSNP8 allow-only LST args %#v", daveEntry.Args)
	}
	alice.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	next, err := msnp.ReadMessage(alice.r)
	if err != nil {
		t.Fatal(err)
	}
	if next.Command == "BPR" {
		t.Fatalf("allow-only contact property leaked in BPR args %#v", next.Args)
	}
	if next.Command != "LST" || len(next.Args) == 0 || next.Args[0] != "erin@example.com" {
		t.Fatalf("unexpected frame after allow-only sync: %s %#v", next.Command, next.Args)
	}
}

func TestMSNP10SyncADCAndModernFormats(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNPTWN(t, cfg, "MSNP10", "bob@example.com", "secret")
	alice := loginMSNPTWN(t, cfg, "MSNP10", "alice@example.com", "secret")
	alice.send("SYN", "4", "0", "0")
	syn := alice.expect("SYN")
	if len(syn.Args) != 5 || syn.Args[1] == "0" || syn.Args[2] == "0" || syn.Args[3] != "0" || syn.Args[4] != "1" {
		t.Fatalf("unexpected MSNP10 SYN args %#v", syn.Args)
	}
	gtc := alice.expect("GTC")
	if len(gtc.Args) != 1 || gtc.Args[0] != "A" {
		t.Fatalf("unexpected compact GTC args %#v", gtc.Args)
	}
	alice.expect("BLP")
	prp := alice.expect("PRP")
	if len(prp.Args) != 2 || prp.Args[0] != "MFN" || prp.Args[1] != "Alice" {
		t.Fatalf("unexpected MSNP10 MFN args %#v", prp.Args)
	}
	lsg := alice.expect("LSG")
	if len(lsg.Args) != 2 || lsg.Args[0] != "Other Contacts" || len(lsg.Args[1]) != 36 {
		t.Fatalf("unexpected MSNP10 LSG args %#v", lsg.Args)
	}

	alice.send("ADG", "5", "Friends")
	adg := alice.expect("ADG")
	if len(adg.Args) != 3 || adg.Args[1] != "Friends" || adg.Args[2] == "0" {
		t.Fatalf("unexpected MSNP10 ADG args %#v", adg.Args)
	}
	groupID := adg.Args[2]

	alice.send("ADC", "6", "FL", "N=bob@example.com", "F=Bob")
	adc := alice.expect("ADC")
	if len(adc.Args) != 5 || adc.Args[1] != "FL" || adc.Args[2] != "N=bob@example.com" || adc.Args[3] != "F=Bob" || adc.Args[4] != "C="+userUUID("bob@example.com") {
		t.Fatalf("unexpected MSNP10 ADC args %#v", adc.Args)
	}
	reverse := bob.expect("ADC")
	if len(reverse.Args) != 4 || reverse.Args[0] != "0" || reverse.Args[1] != "PL" || reverse.Args[2] != "N=alice@example.com" {
		t.Fatalf("unexpected pending ADC args %#v", reverse.Args)
	}

	alice.send("ADC", "7", "FL", "C="+userUUID("bob@example.com"), groupID)
	groupADC := alice.expect("ADC")
	if len(groupADC.Args) != 4 || groupADC.Args[2] != "C="+userUUID("bob@example.com") || groupADC.Args[3] != groupID {
		t.Fatalf("unexpected group ADC args %#v", groupADC.Args)
	}

	alice.send("SBP", "10", userUUID("bob@example.com"), "MFN", "Bobby")
	sbp := alice.expect("SBP")
	if len(sbp.Args) != 4 || sbp.Args[1] != userUUID("bob@example.com") || sbp.Args[2] != "MFN" || sbp.Args[3] != "Bobby" {
		t.Fatalf("unexpected SBP args %#v", sbp.Args)
	}
	contact, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if contact.DisplayName != "Bobby" {
		t.Fatalf("SBP did not update cached friendly name %q", contact.DisplayName)
	}

	alice.send("PRP", "8", "MFN", "Alice New")
	prpResponse := alice.expect("PRP")
	if len(prpResponse.Args) != 3 || prpResponse.Args[1] != "MFN" || prpResponse.Args[2] != "Alice New" {
		t.Fatalf("unexpected MSNP10 PRP args %#v", prpResponse.Args)
	}
	user, err := store.GetUser("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if user.DisplayName != "Alice New" {
		t.Fatalf("MFN did not update display name %q", user.DisplayName)
	}

	alice.send("REM", "9", "FL", userUUID("bob@example.com"), groupID)
	rem := alice.expect("REM")
	if len(rem.Args) != 4 || rem.Args[1] != "FL" || rem.Args[2] != userUUID("bob@example.com") || rem.Args[3] != groupID {
		t.Fatalf("unexpected MSNP10 REM args %#v", rem.Args)
	}

	alice.send("RMG", "10", groupID)
	rmg := alice.expect("RMG")
	if len(rmg.Args) != 2 || rmg.Args[1] != groupID {
		t.Fatalf("unexpected MSNP10 RMG args %#v", rmg.Args)
	}

	alice.send("ADC", "11", "AL", "N=bob@example.com")
	alice.expect("ADC")
	alice.send("REM", "12", "AL", "bob@example.com")
	remAllow := alice.expect("REM")
	if len(remAllow.Args) != 3 || remAllow.Args[1] != "AL" || remAllow.Args[2] != "bob@example.com" {
		t.Fatalf("unexpected MSNP10 allow REM args %#v", remAllow.Args)
	}
}

func TestPendingMembershipLegacyLifecycle(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP10", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("SYN", "4", "0", "0")
	alice.expect("SYN")
	alice.expect("GTC")
	alice.expect("BLP")
	alice.expect("PRP")
	alice.expect("LSG")
	entry := alice.expect("LST")
	if len(entry.Args) < 3 || entry.Args[0] != "N=bob@example.com" || entry.Args[2] != "16" {
		t.Fatalf("pending contact missing from MSNP10 sync %#v", entry.Args)
	}

	alice.send("ADC", "5", "RL", "N=bob@example.com")
	adc := alice.expect("ADC")
	if len(adc.Args) != 3 || adc.Args[1] != "RL" || adc.Args[2] != "N=bob@example.com" {
		t.Fatalf("unexpected ADC RL response %#v", adc.Args)
	}
	pending, err := store.IsPendingMembership("alice@example.com", "bob@example.com")
	if err != nil || pending {
		t.Fatalf("ADC RL did not clear pending membership: %v %v", pending, err)
	}
	contacts, err := store.CombinedContacts("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 1 || contactListMaskForDialect(contacts[0], 10) != 8 {
		t.Fatalf("cleared pending contact did not become reverse-only: %#v", contacts)
	}

	if _, err := store.AddContact("carol@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	alice.send("REM", "6", "PL", "carol@example.com")
	rem := alice.expect("REM")
	if len(rem.Args) != 3 || rem.Args[1] != "PL" || rem.Args[2] != "carol@example.com" {
		t.Fatalf("unexpected REM PL response %#v", rem.Args)
	}
	pending, err = store.IsPendingMembership("alice@example.com", "carol@example.com")
	if err != nil || pending {
		t.Fatalf("REM PL did not clear pending membership: %v %v", pending, err)
	}
	contacts, err = store.CombinedContacts("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, contact := range contacts {
		if contact.Email == "carol@example.com" {
			t.Fatalf("dismissed pending contact remains visible: %#v", contacts)
		}
	}
	alice.send("REM", "7", "PL", "carol@example.com")
	missing := alice.expect("216")
	if len(missing.Args) == 0 || missing.Args[0] != "7" {
		t.Fatalf("unexpected repeated REM PL response %#v", missing.Args)
	}
}

func TestMSNP11UUXAndGCF(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNPTWN(t, cfg, "MSNP11", "bob@example.com", "secret")
	if sbs := bob.expect("SBS"); len(sbs.Args) != 2 || sbs.Args[1] != "null" {
		t.Fatalf("unexpected SBS args %#v", sbs.Args)
	}
	bob.send("CHG", "4", "NLN", "1073791012")
	bob.expect("CHG")
	uuxPayload := []byte("<Data><PSM>hello</PSM><CurrentMedia></CurrentMedia></Data>")
	bob.sendPayload("UUX", []string{"5"}, uuxPayload)
	uux := bob.expect("UUX")
	if len(uux.Args) != 1 || uux.Args[0] != "5" {
		t.Fatalf("unexpected UUX response %#v", uux.Args)
	}
	profile, err := store.EnsureStorageProfile("bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if profile.PersonalStatus != "hello" {
		t.Fatalf("UUX did not sync roaming personal status %q", profile.PersonalStatus)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP11", "alice@example.com", "secret")
	alice.expect("SBS")
	alice.send("ADC", "4", "FL", "N=bob@example.com", "F=Bob")
	alice.expect("ADC")
	alice.expect("ILN")
	ubx := alice.expect("UBX")
	if string(ubx.Payload) != string(uuxPayload) {
		t.Fatalf("unexpected UBX payload %q", ubx.Payload)
	}

	alice.send("GCF", "5", "Shields.xml")
	gcf := alice.expect("GCF")
	if len(gcf.Args) != 2 || gcf.Args[1] != "Shields.xml" || string(gcf.Payload) != shieldsConfig {
		t.Fatalf("unexpected GCF response %#v payload %q", gcf.Args, gcf.Payload)
	}

	alice.send("ADC", "7", "FL", "N=tel:+15551111222", "F=John")
	telADC := alice.expect("ADC")
	if len(telADC.Args) != 5 || telADC.Args[2] != "N=tel:+15551111222" || telADC.Args[4] != "C="+userUUID("tel:+15551111222") {
		t.Fatalf("unexpected telephone ADC args %#v", telADC.Args)
	}
	flags, err := store.ContactFlags("alice@example.com", "tel:+15551111222")
	if err != nil || !flags.Forward {
		t.Fatalf("telephone contact was not stored: %#v %v", flags, err)
	}

}

func TestUUXRejectsOversizedPayload(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	alice := loginMSNPTWN(t, cfg, "MSNP11", "alice@example.com", "secret")
	alice.expect("SBS")
	payload := []byte("<Data><PSM>" + strings.Repeat("x", maxUUXPayloadBytes) + "</PSM><CurrentMedia></CurrentMedia></Data>")
	alice.sendPayload("UUX", []string{"4"}, payload)
	alice.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, err := msnp.ReadMessage(alice.r); err != nil {
			break
		}
	}
}

func TestMSNP12SyncNetworkIDAndLKP(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "tel:+15551111222", "John"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP12", "alice@example.com", "secret")
	alice.send("SYN", "4", "0", "0")
	alice.expect("SYN")
	lst := alice.expect("LST")
	if len(lst.Args) != 6 || lst.Args[0] != "N=bob@example.com" || lst.Args[1] != "F=Bob" || lst.Args[2] != "C="+userUUID("bob@example.com") || lst.Args[3] != "1" || lst.Args[4] != "1" || len(lst.Args[5]) != 36 {
		t.Fatalf("unexpected MSNP12 LST args %#v", lst.Args)
	}
	telLST := alice.expect("LST")
	if len(telLST.Args) != 6 || telLST.Args[0] != "N=tel:+15551111222" || telLST.Args[4] != "4" {
		t.Fatalf("unexpected MSNP12 telephone LST args %#v", telLST.Args)
	}

	alice.send("LKP", "5", "tel:+15551111222")
	lkp := alice.expect("LKP")
	if len(lkp.Args) != 2 || lkp.Args[1] != "tel:+15551111222" {
		t.Fatalf("unexpected LKP args %#v", lkp.Args)
	}
	alice.send("LKP", "6", "tel:+5551111222")
	invalid := alice.expect("232")
	if len(invalid.Args) == 0 || invalid.Args[0] != "6" {
		t.Fatalf("unexpected invalid LKP response %#v", invalid.Args)
	}

	alice.send("SBP", "7", userUUID("tel:+15551111222"), "MNI", "5551111222@mobile.example.com", "1")
	sbp := alice.expect("SBP")
	if len(sbp.Args) != 5 || sbp.Args[2] != "MNI" {
		t.Fatalf("unexpected MNI SBP response %#v", sbp.Args)
	}
	alice.conn.Close()
	alice = loginMSNPTWN(t, cfg, "MSNP12", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("SYN", "4", "0", "0")
	alice.expect("SYN")
	alice.expect("GTC")
	alice.expect("BLP")
	alice.expect("PRP")
	alice.expect("LSG")
	alice.expect("LST")
	telLST = alice.expect("LST")
	if len(telLST.Args) != 6 || telLST.Args[4] != "8" {
		t.Fatalf("MNI contact did not synchronize with network ID 8 %#v", telLST.Args)
	}
	bpr := alice.expect("BPR")
	if len(bpr.Args) != 2 || bpr.Args[0] != "MNI" || bpr.Args[1] != "5551111222@mobile.example.com" {
		t.Fatalf("MNI property did not synchronize in BPR %#v", bpr.Args)
	}
}

func TestRSTAuthenticatesMSNP11User(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	body := `<?xml version="1.0" encoding="utf-8"?>
<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="http://schemas.xmlsoap.org/ws/2003/06/secext" xmlns:wst="http://schemas.xmlsoap.org/ws/2004/04/trust" xmlns:wsp="http://schemas.xmlsoap.org/ws/2002/12/policy" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/03/addressing"><S:Header><wsse:Security><wsse:UsernameToken><wsse:Username>alice@example.com</wsse:Username><wsse:Password>secret</wsse:Password></wsse:UsernameToken></wsse:Security></S:Header><S:Body><wst:RequestMultipleSecurityTokens><wst:RequestSecurityToken><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>http://Passport.NET/tb</wsa:Address></wsa:EndpointReference></wsp:AppliesTo></wst:RequestSecurityToken><wst:RequestSecurityToken><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>messenger.msn.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo></wst:RequestSecurityToken></wst:RequestMultipleSecurityTokens></S:Body></S:Envelope>`
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("RST status %d", response.StatusCode)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "messenger.msn.com") || !strings.Contains(string(data), "wst:BinarySecret") {
		t.Fatalf("unexpected RST response %s", data)
	}
	start := strings.Index(string(data), "BinarySecurityToken Id=\"Compact1\">t=")
	if start < 0 {
		t.Fatalf("compact token missing from %s", data)
	}
	rest := string(data)[start+len("BinarySecurityToken Id=\"Compact1\">t="):]
	end := strings.Index(rest, "&amp;p=")
	if end < 0 {
		t.Fatalf("compact token terminator missing from %s", data)
	}
	token := rest[:end]

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", "MSNP11", "MSNP10", "CVR0")
	notification.expect("VER")
	notification.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "7.0.0777", "msmsgs", "alice@example.com")
	notification.expect("CVR")
	notification.send("USR", "3", "TWN", "I", "alice@example.com")
	notification.expect("USR")
	notification.send("USR", "4", "TWN", "S", "t="+token+"&p=")
	ok := notification.expect("USR")
	if len(ok.Args) < 2 || ok.Args[1] != "OK" {
		t.Fatalf("RST token did not authenticate: %#v", ok.Args)
	}
}

func TestRSTTokenDomainsAreEnforced(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	tokens, _ := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	clearToken := tokens[tokenDomainMessengerClear]
	messengerToken := tokens[tokenDomainMessenger]
	contactsToken := tokens[tokenDomainContacts]
	if clearToken == messengerToken || messengerToken == contactsToken || clearToken == contactsToken {
		t.Fatal("RST reused a compact token across service domains")
	}

	abBody := `<abId>00000000-0000-0000-0000-000000000000</abId>`
	acceptedAB := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", contactsToken, abBody)
	acceptedAB.Body.Close()
	if acceptedAB.StatusCode != http.StatusOK {
		t.Fatalf("contacts token rejected by address book: %d", acceptedAB.StatusCode)
	}
	rejectedAB := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", clearToken, abBody)
	rejectedAB.Body.Close()
	if rejectedAB.StatusCode != http.StatusForbidden {
		t.Fatalf("SSO token accepted by address book: %d", rejectedAB.StatusCode)
	}
	messengerSOAP := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", messengerToken, abBody)
	messengerSOAP.Body.Close()
	if messengerSOAP.StatusCode != http.StatusForbidden {
		t.Fatalf("messenger token accepted in SOAP ticket auth: %d", messengerSOAP.StatusCode)
	}
	messengerCookie := soapServiceRequestWithCookie(t, cfg, "/abservice/abservice.asmx", "ABFindAll", "", abBody, messengerToken+mspAuthTicketSuffix)
	messengerCookie.Body.Close()
	if messengerCookie.StatusCode != http.StatusOK {
		t.Fatalf("messenger token rejected in MSPAuth cookie auth: %d", messengerCookie.StatusCode)
	}

	readResponseBody(t, rsiRequest(t, cfg, "GetMetadata", messengerToken, ""))
	rejectedRSI := rsiRequest(t, cfg, "GetMetadata", contactsToken, "")
	_, _ = io.Copy(io.Discard, rejectedRSI.Body)
	rejectedRSI.Body.Close()
	if rejectedRSI.StatusCode == http.StatusOK {
		t.Fatal("contacts token accepted by RSI")
	}
}

func extractCompactTokenForDomain(t *testing.T, text, domain string) string {
	t.Helper()
	domainIndex := strings.Index(text, `<wsa:Address>`+domain+`</wsa:Address>`)
	if domainIndex < 0 {
		t.Fatalf("domain %s missing from token response %s", domain, text)
	}
	tokenStart := strings.Index(text[domainIndex:], "BinarySecurityToken Id=\"Compact")
	if tokenStart < 0 {
		t.Fatalf("compact token for %s missing from %s", domain, text)
	}
	tokenStart += domainIndex
	valueStart := strings.Index(text[tokenStart:], ">t=")
	if valueStart < 0 {
		t.Fatalf("compact token value for %s missing from %s", domain, text)
	}
	rest := text[tokenStart+valueStart+len(">t="):]
	end := strings.Index(rest, "&amp;p=")
	if end < 0 {
		t.Fatalf("compact token terminator for %s missing from %s", domain, text)
	}
	return rest[:end]
}

func rstRequestBodyForDomains(email, password string, domains ...string) string {
	var tokenRequests strings.Builder
	for _, domain := range domains {
		fmt.Fprintf(&tokenRequests, `<wst:RequestSecurityToken><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference></wsp:AppliesTo></wst:RequestSecurityToken>`, domain)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="http://schemas.xmlsoap.org/ws/2003/06/secext" xmlns:wst="http://schemas.xmlsoap.org/ws/2004/04/trust" xmlns:wsp="http://schemas.xmlsoap.org/ws/2002/12/policy" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/03/addressing"><S:Header><wsse:Security><wsse:UsernameToken><wsse:Username>%s</wsse:Username><wsse:Password>%s</wsse:Password></wsse:UsernameToken></wsse:Security></S:Header><S:Body><wst:RequestMultipleSecurityTokens>%s</wst:RequestMultipleSecurityTokens></S:Body></S:Envelope>`, email, password, tokenRequests.String())
}

func TestRSTLimitsServiceTokenWrites(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	duplicates := make([]string, 0, maxRSTServiceDomains+1)
	for range maxRSTServiceDomains + 1 {
		duplicates = append(duplicates, tokenDomainContacts)
	}
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", strings.NewReader(rstRequestBodyForDomains("alice@example.com", "secret", duplicates...)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || strings.Contains(string(data), "FailedAuthentication") {
		t.Fatalf("deduplicated repeated-domain RST failed: status %d body %s", response.StatusCode, data)
	}
	var tokenCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM auth_tokens`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if tokenCount != 1 {
		t.Fatalf("repeated domains created %d token rows, want 1", tokenCount)
	}

	excessive := make([]string, 0, maxRSTServiceDomains+1)
	for i := range maxRSTServiceDomains + 1 {
		excessive = append(excessive, fmt.Sprintf("service%d.example.com", i))
	}
	response, err = http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", strings.NewReader(rstRequestBodyForDomains("alice@example.com", "secret", excessive...)))
	if err != nil {
		t.Fatal(err)
	}
	data, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "FailedAuthentication") {
		t.Fatalf("excessive service domains were not rejected: status %d body %s", response.StatusCode, data)
	}
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM auth_tokens`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if tokenCount != 1 {
		t.Fatalf("rejected RST created token rows: %d", tokenCount)
	}
}

func rstTokensAndSecret(t *testing.T, cfg Config, email, password string) (map[string]string, string) {
	t.Helper()
	body := rstRequestBodyForDomains(email, password, "http://Passport.NET/tb", tokenDomainMessengerClear, tokenDomainMessenger, tokenDomainContacts)
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("RST status %d: %s", response.StatusCode, data)
	}
	text := string(data)
	tokens := make(map[string]string)
	for _, domain := range []string{tokenDomainMessengerClear, tokenDomainMessenger, tokenDomainContacts} {
		tokens[domain] = extractCompactTokenForDomain(t, text, domain)
	}
	secretStart := strings.Index(text, "<wst:BinarySecret>")
	secretEnd := strings.Index(text, "</wst:BinarySecret>")
	if secretStart < 0 || secretEnd < secretStart {
		t.Fatalf("binary secret missing from %s", text)
	}
	secret := text[secretStart+len("<wst:BinarySecret>") : secretEnd]
	return tokens, secret
}

func rstTokenAndSecret(t *testing.T, cfg Config, email, password string) (string, string) {
	t.Helper()
	tokens, secret := rstTokensAndSecret(t, cfg, email, password)
	return tokens[tokenDomainMessengerClear], secret
}

func rst2RequestBody(email, password string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wst="http://schemas.xmlsoap.org/ws/2005/02/trust" xmlns:ps="http://schemas.microsoft.com/Passport/SoapServices/PPCRL"><soap12:Header><wsa:Action soap12:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/02/trust/RST/Issue</wsa:Action><wsa:To soap12:mustUnderstand="1">HTTPS://login.live.com:443//RST2.srf</wsa:To><wsse:Security><wsse:UsernameToken Id="user"><wsse:Username>%s</wsse:Username><wsse:Password>%s</wsse:Password></wsse:UsernameToken></wsse:Security></soap12:Header><soap12:Body><ps:RequestMultipleSecurityTokens Id="RSTS"><wst:RequestSecurityToken Id="RST0"><wst:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</wst:RequestType><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>http://Passport.NET/tb</wsa:Address></wsa:EndpointReference></wsp:AppliesTo></wst:RequestSecurityToken><wst:RequestSecurityToken Id="RST1"><wst:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</wst:RequestType><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>messengerclear.live.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wsp:PolicyReference URI="MBI_KEY_OLD"></wsp:PolicyReference></wst:RequestSecurityToken><wst:RequestSecurityToken Id="RST2"><wst:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</wst:RequestType><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>messenger.msn.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wsp:PolicyReference URI="?id=507"></wsp:PolicyReference></wst:RequestSecurityToken><wst:RequestSecurityToken Id="RST3"><wst:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</wst:RequestType><wsp:AppliesTo><wsa:EndpointReference><wsa:Address>contacts.msn.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wsp:PolicyReference URI="MBI"></wsp:PolicyReference></wst:RequestSecurityToken></ps:RequestMultipleSecurityTokens></soap12:Body></soap12:Envelope>`, email, password)
}

func rst2TokenAndSecret(t *testing.T, cfg Config, email, password string) (string, string) {
	t.Helper()
	body := rst2RequestBody(email, password)
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST2.srf", "application/soap+xml", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("RST2 status %d: %s", response.StatusCode, data)
	}
	assertSOAPXMLWellFormed(t, data)
	text := string(data)
	for _, want := range []string{
		"http://www.w3.org/2003/05/soap-envelope",
		"http://schemas.xmlsoap.org/ws/2005/02/trust/RSTR/Issue",
		`<wsa:Address>messengerclear.live.com</wsa:Address>`,
		`<wsa:Address>contacts.msn.com</wsa:Address>`,
		"BinarySecurityToken Id=\"Compact1\"",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("RST2 response missing %q:\n%s", want, text)
		}
	}
	token := extractCompactTokenForDomain(t, text, tokenDomainMessengerClear)
	messengerToken := extractCompactTokenForDomain(t, text, tokenDomainMessenger)
	contactsToken := extractCompactTokenForDomain(t, text, tokenDomainContacts)
	if token == messengerToken || messengerToken == contactsToken || token == contactsToken {
		t.Fatalf("RST2 reused a compact token across service domains:\n%s", text)
	}
	domainIndex := strings.Index(text, `<wsa:Address>messengerclear.live.com</wsa:Address>`)
	secretStart := strings.Index(text[domainIndex:], "<wst:BinarySecret>")
	if secretStart < 0 {
		t.Fatalf("RST2 binary secret missing from %s", text)
	}
	secretRest := text[domainIndex+secretStart+len("<wst:BinarySecret>"):]
	secretEnd := strings.Index(secretRest, "</wst:BinarySecret>")
	if secretEnd < 0 {
		t.Fatalf("RST2 binary secret terminator missing from %s", text)
	}
	return token, secretRest[:secretEnd]
}

func TestMPOPEndpointLimitRejectsAdditionalEndpoint(t *testing.T) {
	base := DefaultConfig()
	base.MPOPEndpointLimit = 1
	cfg, store := startTestServerWithConfig(t, base)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, binarySecret := rst2TokenAndSecret(t, cfg, "alice@example.com", "secret")
	first := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, binarySecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer first.conn.Close()

	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP16", "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.5.1302", "msmsgs", "alice@example.com")
	dispatch.expect("CVR")
	dispatch.send("USR", "3", "SSO", "I", "alice@example.com")
	dispatch.expect("XFR")
	dispatch.conn.Close()

	second := dialTestClient(t, cfg.NotificationAddr)
	second.send("VER", "1", "MSNP16", "CVR0")
	second.expect("VER")
	second.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.5.1302", "msmsgs", "alice@example.com")
	second.expect("CVR")
	second.send("USR", "3", "SSO", "I", "alice@example.com")
	second.expect("GCF")
	challenge := second.expect("USR")
	rpsResponse, err := testRPSResponse(challenge.Args[4], binarySecret, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	second.send("USR", "4", "SSO", "S", "t="+token+"&p=", rpsResponse, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	out := second.expect("OUT")
	if len(out.Args) != 1 || out.Args[0] != "TME" {
		t.Fatalf("unexpected endpoint-limit response %#v", out.Args)
	}
	second.expectClosed()

	replacement := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, binarySecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer replacement.conn.Close()
	firstOut := first.expect("OUT")
	if len(firstOut.Args) != 1 || firstOut.Args[0] != "OTH" {
		t.Fatalf("same-endpoint replacement did not supersede first session: %#v", firstOut.Args)
	}
}

func TestMPOPOverflowTransferEvictsOldestEndpoint(t *testing.T) {
	base := DefaultConfig()
	base.MPOPEndpointLimit = 1
	base.MPOPOverflowTransfer = true
	cfg, store := startTestServerWithConfig(t, base)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, binarySecret := rst2TokenAndSecret(t, cfg, "alice@example.com", "secret")
	first := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, binarySecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer first.conn.Close()

	second := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, binarySecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer second.conn.Close()

	xfr := first.expect("XFR")
	if len(xfr.Args) < 5 || xfr.Args[0] != "0" || xfr.Args[1] != "NS" || xfr.Args[3] != "M" || xfr.Args[4] != "D" {
		t.Fatalf("unexpected MPOP transfer args %#v", xfr.Args)
	}
	count, ok := xfrCountFromCookie(xfr.Args[5])
	if !ok || count < 2 {
		t.Fatalf("transfer cookie did not carry an incremented hop count: %q", xfr.Args[5])
	}
	first.expectClosed()
}

func TestNotificationXFRNSUsesDialectSyntax(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	client := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	client.send("XFR", "9", "NS")
	xfr := client.expect("XFR")
	if len(xfr.Args) != 5 || xfr.Args[0] != "9" || xfr.Args[1] != "NS" || xfr.Args[3] != "U" || xfr.Args[4] != "D" {
		t.Fatalf("unexpected MSNP13 XFR NS args %#v", xfr.Args)
	}
	client.expectEventuallyClosed()
}

func TestMSNP21NotificationXFRNSIncrementsTransferCount(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	client := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", token[tokenDomainMessengerClear], secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	client.send("XFR", "9", "NS")
	xfr := client.expect("XFR")
	if len(xfr.Args) != 6 || xfr.Args[1] != "NS" || xfr.Args[3] != "U" || xfr.Args[4] != "D" {
		t.Fatalf("unexpected MSNP21 XFR NS args %#v", xfr.Args)
	}
	count, ok := xfrCountFromCookie(xfr.Args[5])
	if !ok || count != 2 {
		t.Fatalf("unexpected MSNP21 XFR NS transfer count %q", xfr.Args[5])
	}
	client.expectEventuallyClosed()
}

func loginMSNPSSO(t *testing.T, cfg Config, version, email, token, binarySecret, machineGUID string) *testClient {
	t.Helper()
	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", version, "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.5.1302", "msmsgs", email)
	cvr := dispatch.expect("CVR")
	if version == "MSNP16" && (len(cvr.Args) != 6 || cvr.Args[1] != "8.5.1302" || cvr.Args[2] != "8.5.1302" || cvr.Args[3] != "8.5.1302" || cvr.Args[5] != "http://get.live.com") {
		t.Fatalf("unexpected MSNP16 CVR response %#v", cvr.Args)
	}
	if version == "MSNP18" && (len(cvr.Args) != 6 || cvr.Args[1] != "8.5.1302" || cvr.Args[2] != "8.5.1302" || cvr.Args[3] != "8.5.1302" || cvr.Args[5] != "http://download.live.com/?sku=messenger") {
		t.Fatalf("unexpected MSNP18 CVR response %#v", cvr.Args)
	}
	dispatch.send("USR", "3", "SSO", "I", email)
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) < 3 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected SSO dispatch XFR args %#v", xfr.Args)
	}
	dispatch.conn.Close()

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", version, "CVR0")
	notification.expect("VER")
	notification.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.5.1302", "msmsgs", email)
	notification.expect("CVR")
	notification.send("USR", "3", "SSO", "I", email)
	notification.expect("GCF")
	challenge := notification.expect("USR")
	expectedPolicy := "MBI_KEY_OLD"
	if version == "MSNP21" {
		expectedPolicy = "MBI_KEY"
	}
	if len(challenge.Args) != 5 || challenge.Args[1] != "SSO" || challenge.Args[2] != "S" || challenge.Args[3] != expectedPolicy {
		t.Fatalf("unexpected SSO challenge %#v", challenge.Args)
	}
	rpsResponse, err := testRPSResponse(challenge.Args[4], binarySecret, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"4", "SSO", "S", "t=" + token + "&p=", rpsResponse}
	if machineGUID != "" {
		args = append(args, machineGUID)
	}
	notification.send("USR", args...)
	ok := notification.expect("USR")
	if len(ok.Args) != 5 || ok.Args[1] != "OK" || ok.Args[2] != email {
		t.Fatalf("unexpected SSO login response %#v", ok.Args)
	}
	return notification
}

func TestNotRSTReplacementClientCanLoginMSNP15WithoutProof(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/NotRST.srf", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-User", "alice@example.com")
	req.Header.Set("X-Password", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	token := resp.Header.Get("X-Token")
	if token == "" {
		t.Fatal("NotRST did not return X-Token")
	}

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", "MSNP15", "CVR0")
	notification.expect("VER")
	notification.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.5.1302", "msmsgs", "alice@example.com")
	notification.expect("CVR")
	notification.send("USR", "3", "SSO", "I", "alice@example.com")
	notification.expect("GCF")
	challenge := notification.expect("USR")
	if len(challenge.Args) != 5 || challenge.Args[3] != "MBI_KEY_OLD" {
		t.Fatalf("unexpected SSO challenge %#v", challenge.Args)
	}
	notification.send("USR", "4", "SSO", "S", token)
	ok := notification.expect("USR")
	if len(ok.Args) != 5 || ok.Args[1] != "OK" || ok.Args[2] != "alice@example.com" {
		t.Fatalf("replacement client SSO login rejected %#v", ok.Args)
	}

	membership := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembership", token, `<serviceFilter><Types><ServiceType>Messenger</ServiceType></Types></serviceFilter>`)
	if membership.StatusCode != http.StatusOK {
		t.Fatalf("replacement client FindMembership status %d", membership.StatusCode)
	}
	_, _ = io.Copy(io.Discard, membership.Body)
	membership.Body.Close()

	findAll := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, `<abId>00000000-0000-0000-0000-000000000000</abId><abView>Full</abView><deltasOnly>false</deltasOnly>`)
	if findAll.StatusCode != http.StatusOK {
		t.Fatalf("replacement client ABFindAll status %d", findAll.StatusCode)
	}
	_, _ = io.Copy(io.Discard, findAll.Body)
	findAll.Body.Close()
}

func TestRST2AuthenticatesMSNP18User(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, binarySecret := rst2TokenAndSecret(t, cfg, "alice@example.com", "secret")

	badResponse, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST2.srf", "application/soap+xml", strings.NewReader(rst2RequestBody("alice@example.com", "wrong")))
	if err != nil {
		t.Fatal(err)
	}
	badData, err := io.ReadAll(badResponse.Body)
	badResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, badData)
	for _, want := range []string{`<S:Text xml:lang="en-US">Authentication Failure</S:Text>`, `<S:Value>wst:FailedAuthentication</S:Value>`, `<psf:value>0x80048821</psf:value>`} {
		if !strings.Contains(string(badData), want) {
			t.Fatalf("RST2 authentication fault missing %q:\n%s", want, badData)
		}
	}

	notification := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", token, binarySecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer notification.conn.Close()
	notification.expect("MSG")
}

func TestMSNP15SSOLogin(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, binarySecret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")

	legacy := dialTestClient(t, cfg.NotificationAddr)
	legacy.send("VER", "1", "MSNP14", "CVR0")
	legacy.expect("VER")
	legacy.send("USR", "2", "TWN", "I", "alice@example.com")
	legacy.expect("USR")
	legacy.send("USR", "3", "TWN", "S", "t="+token+"&p=")
	denied := legacy.expect("911")
	if len(denied.Args) == 0 || denied.Args[0] != "3" {
		t.Fatalf("unexpected proof-token TWN rejection %#v", denied.Args)
	}
	legacy.conn.Close()

	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP15", "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.1.0178", "msmsgs", "alice@example.com")
	cvr := dispatch.expect("CVR")
	if len(cvr.Args) < 3 || cvr.Args[1] != "8.1.0178" {
		t.Fatalf("unexpected MSNP15 CVR %#v", cvr.Args)
	}
	dispatch.send("USR", "3", "SSO", "I", "alice@example.com")
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) < 3 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected MSNP15 dispatch XFR args %#v", xfr.Args)
	}
	dispatch.conn.Close()

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", "MSNP15", "CVR0")
	notification.expect("VER")
	notification.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "8.1.0178", "msmsgs", "alice@example.com")
	notification.expect("CVR")
	notification.send("USR", "3", "SSO", "I", "alice@example.com")
	notification.expect("GCF")
	challenge := notification.expect("USR")
	if len(challenge.Args) != 5 || challenge.Args[1] != "SSO" || challenge.Args[2] != "S" || challenge.Args[3] != "MBI_KEY_OLD" || challenge.Args[4] == "" {
		t.Fatalf("unexpected MSNP15 SSO challenge %#v", challenge.Args)
	}
	rpsResponse, err := testRPSResponse(challenge.Args[4], binarySecret, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	notification.send("USR", "4", "SSO", "S", "t="+token+"&p=", rpsResponse)
	ok := notification.expect("USR")
	if len(ok.Args) != 5 || ok.Args[1] != "OK" || ok.Args[2] != "alice@example.com" || ok.Args[3] != "1" || ok.Args[4] != "0" {
		t.Fatalf("unexpected MSNP15 SSO login response %#v", ok.Args)
	}
	profile := notification.expect("MSG")
	profileText := string(profile.Payload)
	for _, required := range []string{"MemberIdHigh: ", "MemberIdLow: ", "Flags: 536872513", "ClientIP: 127.0.0.1", "ClientPort: "} {
		if !strings.Contains(profileText, required) {
			t.Fatalf("MSNP15 profile missing %q in %q", required, profileText)
		}
	}
	if strings.Contains(profileText, "MemberIdHigh: 0") || strings.Contains(profileText, "MemberIdLow: 0") || strings.Contains(profileText, "ClientPort: 0") {
		t.Fatalf("MSNP15 profile contains unusable zero values %q", profileText)
	}
	mspAuthStart := strings.Index(profileText, "MSPAuth: ")
	if mspAuthStart < 0 {
		t.Fatalf("MSNP15 profile missing MSPAuth credential %q", profileText)
	}
	profileTokenStart := mspAuthStart + len("MSPAuth: ")
	if len(profileText) < profileTokenStart+authTokenLength {
		t.Fatalf("MSNP15 profile MSPAuth credential is truncated %q", profileText)
	}
	profileToken := profileText[profileTokenStart : profileTokenStart+authTokenLength]
	if profileToken == token {
		t.Fatal("MSNP15 profile reused the SSO-only token as MSPAuth")
	}
	cookieResponse := soapServiceRequestWithCookie(t, cfg, "/abservice/abservice.asmx", "ABFindAll", "", `<abId>00000000-0000-0000-0000-000000000000</abId>`, profileToken+mspAuthTicketSuffix)
	cookieResponse.Body.Close()
	if cookieResponse.StatusCode != http.StatusOK {
		t.Fatalf("MSNP15 profile MSPAuth cookie rejected by address book: %d", cookieResponse.StatusCode)
	}

	notification.send("CHG", "5", "NLN", "1073791012")
	notification.expect("CHG")
}

func TestMSNP21RejectedInitialPUTDoesNotConsumeBootstrap(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SaveOfflineMessage("bob@example.com", "Bob", "alice@example.com", "queued", randomUUID(), 1); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", token[tokenDomainMessengerClear], secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer alice.conn.Close()

	oversizedBody := `<user><s n="IM"><Status>NLN</Status></s><s n="PE"><FriendlyName>Alice</FriendlyName><PSM></PSM><RUM>` + strings.Repeat("x", maxUUXPayloadBytes) + `</RUM></s></user>`
	oversizedPUT := []byte("Routing: 1.0\r\nTo: 1:alice@example.com\r\nFrom: 1:alice@example.com;epid={AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\r\n\r\nReliability: 1.0\r\nFlags: ACK\r\nStream: 1\r\n\r\nPublication: 1.0\r\nUri: /user\r\nContent-Type: application/user+xml\r\nContent-Length: " + fmt.Sprint(len(oversizedBody)) + "\r\n\r\n" + oversizedBody)
	alice.sendPayload("PUT", []string{"5"}, oversizedPUT)
	rejected := alice.expect("201")
	if len(rejected.Args) != 1 || rejected.Args[0] != "5" {
		t.Fatalf("unexpected oversized PUT rejection %#v", rejected.Args)
	}

	body := `<user><s n="IM"><Status>NLN</Status></s><s n="PE"><FriendlyName>Alice</FriendlyName><PSM></PSM></s></user>`
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "6", body)
	initialOIM := alice.expect("MSG")
	if !strings.Contains(string(initialOIM.Payload), "text/x-msmsgsinitialmdatanotification") {
		t.Fatalf("corrected initial PUT did not send offline-message bootstrap %q", initialOIM.Payload)
	}
}

func TestRejectedLegacyUUXDoesNotUpdateRoamingStatus(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	alice := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", token[tokenDomainMessengerClear], secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer alice.conn.Close()

	firstPayload := []byte(`<Data><RUM>` + strings.Repeat("x", maxUUXPayloadBytes/2) + `</RUM></Data>`)
	alice.sendPayload("UUX", []string{"5"}, firstPayload)
	alice.expect("UUX")
	secondPayload := []byte(`<Data><PSM>rejected roaming status</PSM><Scene>` + strings.Repeat("y", maxUUXPayloadBytes/2) + `</Scene></Data>`)
	alice.sendPayload("UUX", []string{"6"}, secondPayload)
	closed := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		alice.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := msnp.ReadMessage(alice.r)
		if err == nil {
			continue
		}
		if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("oversized cumulative UUX did not close the connection")
	}
	profile, err := store.EnsureStorageProfile("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if profile.PersonalStatus == "rejected roaming status" {
		t.Fatal("rejected UUX updated roaming personal status")
	}
}

func TestMSNP21LoginAndUserPresence(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
		{"erin@example.com", "Erin"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("carol@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	roamingStatus := "roaming sign-in status"
	if err := store.UpdateStorageProfile("alice@example.com", nil, &roamingStatus); err != nil {
		t.Fatal(err)
	}

	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP21", "MSNP20", "MSNP19", "MSNP18", "MSNP17", "CVR0")
	ver := dispatch.expect("VER")
	if len(ver.Args) != 2 || ver.Args[1] != "MSNP21" {
		t.Fatalf("unexpected MSNP21 VER response %#v", ver.Args)
	}
	dispatch.send("CVR", "2", "0x0409", "winnt", "6.1.0", "i386", "MSNMSGR", "15.4.3538.0513", "MSNMSGR", "alice@example.com", xfrCountCookie(1))
	dispatch.expect("CVR")
	dispatch.send("USR", "3", "SSO", "I", "alice@example.com")
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) != 6 || xfr.Args[1] != "NS" {
		t.Fatalf("unexpected MSNP21 dispatch XFR %#v", xfr.Args)
	}
	count, ok := xfrCountFromCookie(xfr.Args[5])
	if !ok || count != 2 {
		t.Fatalf("unexpected MSNP21 XFR hop count %q", xfr.Args[5])
	}
	dispatch.conn.Close()
	for _, version := range []string{"MSNP20", "MSNP19"} {
		fallback := dialTestClient(t, cfg.DispatchAddr)
		fallback.send("VER", "1", version, "MSNP18", "CVR0")
		fallbackVER := fallback.expect("VER")
		if len(fallbackVER.Args) != 2 || fallbackVER.Args[1] != version {
			fallback.conn.Close()
			t.Fatalf("unexpected %s fallback VER response %#v", version, fallbackVER.Args)
		}
		fallback.conn.Close()
	}

	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer alice.conn.Close()
	aliceInitialBody := `<user><s n="IM"><Status>NLN</Status><CurrentMedia></CurrentMedia></s><s n="PE"><FriendlyName>Alice</FriendlyName><PSM></PSM></s><sep n="IM"><Capabilities>1074249760:2281833472</Capabilities></sep><sep n="PE"><VER>Windows Live Messenger:15.4.3538.0513</VER><TYP>1</TYP><Capabilities>1073741824:0</Capabilities></sep><sep n="PD"><ClientType>1</ClientType><EpName>Alice PC</EpName><Idle>false</Idle><State>NLN</State></sep></user>`
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "5", aliceInitialBody)
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobToken[tokenDomainMessengerClear], bobSecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer bob.conn.Close()
	bobInitialBody := `<user><s n="IM"><Status>NLN</Status><CurrentMedia></CurrentMedia></s><s n="PE"><FriendlyName>Bob</FriendlyName><PSM></PSM></s><sep n="IM"><Capabilities>1074249760:2281833472</Capabilities></sep><sep n="PE"><Capabilities>1073741824:0</Capabilities></sep><sep n="PD"><ClientType>1</ClientType><EpName>Bob PC</EpName><Idle>false</Idle><State>NLN</State></sep></user>`
	sendMSNP21UserPUT(t, bob, "bob@example.com", "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}", "5", bobInitialBody)
	bob.sendPayload("ADL", []string{"6"}, []byte(`<ml l="1"><d n="example.com"><c n="alice" t="1"><s l="3" n="IM"/></c></d></ml>`))
	bobInitialADL := bob.expect("ADL")
	if len(bobInitialADL.Args) != 2 || bobInitialADL.Args[1] != "OK" {
		t.Fatalf("unexpected initial service ADL response %#v", bobInitialADL.Args)
	}
	aliceSecond := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}")
	defer aliceSecond.conn.Close()

	initial := expectNFYFrom(t, bob, "1:alice@example.com")
	initialText := string(initial.Payload)
	if len(initial.Args) != 1 || initial.Args[0] != "PUT" || !strings.Contains(initialText, "Content-Type: application/user+xml") || !strings.Contains(initialText, "NotifType: Full") || !strings.Contains(initialText, "From: 1:alice@example.com") || !strings.Contains(initialText, "<Status>NLN</Status>") || !strings.Contains(initialText, "<FriendlyName>Alice</FriendlyName>") || !strings.Contains(initialText, "<PSM>roaming sign-in status</PSM>") || !strings.Contains(initialText, `epid="{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}"`) || !strings.Contains(initialText, `<sep n="PE"`) || !strings.Contains(initialText, `<VER>Windows Live Messenger:15.4.3538.0513</VER>`) || !strings.Contains(initialText, `<TYP>1</TYP>`) {
		t.Fatalf("unexpected MSNP21 initial presence %#v %q", initial.Args, initialText)
	}

	putBody := `<user><s n="IM"><Status>BSY</Status><CurrentMedia></CurrentMedia></s><s n="PE"><FriendlyName>Alice Renamed</FriendlyName><RUM>remote status</RUM><PSM>msnp21 status</PSM><DDP>dynamic tile</DDP><ColorScheme>-16776961</ColorScheme><Scene>beach</Scene><SignatureSound>signature sound</SignatureSound></s><sep n="IM"><Capabilities>1074249760:2281833472</Capabilities></sep><sep n="PE"><Capabilities>1073741824:0</Capabilities></sep><sep n="PD"><ClientType>1</ClientType><EpName>Alice PC</EpName><Idle>false</Idle><State>BSY</State></sep></user>`
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "6", putBody)
	update := expectNFYFrom(t, bob, "1:alice@example.com")
	updateText := string(update.Payload)
	if !strings.Contains(updateText, "<Status>BSY</Status>") || !strings.Contains(updateText, "<PSM>msnp21 status</PSM>") || !strings.Contains(updateText, "<RUM>remote status</RUM>") || !strings.Contains(updateText, "<DDP>dynamic tile</DDP>") || !strings.Contains(updateText, "<ColorScheme>-16776961</ColorScheme>") || !strings.Contains(updateText, "<Scene>beach</Scene>") || !strings.Contains(updateText, "<SignatureSound>signature sound</SignatureSound>") || !strings.Contains(updateText, "NotifType: Partial") {
		t.Fatalf("unexpected MSNP21 presence update %q", updateText)
	}

	legacyAlice := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, "{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}")
	defer legacyAlice.conn.Close()
	legacyAlice.sendPayload("UUX", []string{"7"}, []byte(`<Data><PSM>legacy endpoint status</PSM></Data>`))
	legacyAlice.expect("UUX")
	legacyUpdate := expectNFYFromContaining(t, bob, "1:alice@example.com", "<PSM>legacy endpoint status</PSM>")
	legacyUpdateText := string(legacyUpdate.Payload)
	if !strings.Contains(legacyUpdateText, "<Scene>beach</Scene>") || !strings.Contains(legacyUpdateText, "<SignatureSound>signature sound</SignatureSound>") || !strings.Contains(legacyUpdateText, "<RUM>remote status</RUM>") {
		t.Fatalf("legacy UUX erased MSNP21 metadata %q", legacyUpdateText)
	}

	hiddenBody := strings.Replace(putBody, ">BSY<", ">HDN<", -1)
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "60", hiddenBody)
	expectNFYFromContaining(t, alice, "1:alice@example.com", "<Status>HDN</Status>")
	expectNFYFromContaining(t, bob, "1:alice@example.com", "<Status>FLN</Status>")
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "61", putBody)
	expectNFYFromContaining(t, bob, "1:alice@example.com", "<Status>BSY</Status>")
	restoreBody := `<user><s n="IM"><Status>NLN</Status><CurrentMedia></CurrentMedia></s><s n="PE"><FriendlyName>Alice</FriendlyName><PSM></PSM></s><sep n="IM"><Capabilities>1074249760:2281833472</Capabilities></sep><sep n="PD"><ClientType>1</ClientType><EpName>Alice Laptop</EpName><Idle>false</Idle><State>NLN</State></sep></user>`
	sendMSNP21UserPUT(t, aliceSecond, "alice@example.com", "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}", "5", restoreBody)
	currentAlice, err := store.GetUser("alice@example.com")
	if err != nil || currentAlice.DisplayName != "Alice" {
		t.Fatalf("second endpoint did not restore display name: %#v %v", currentAlice, err)
	}
	aliceProfile, err := store.EnsureStorageProfile("alice@example.com")
	if err != nil || aliceProfile.PersonalStatus != "msnp21 status" {
		t.Fatalf("initial blank PSM erased roaming status: %#v %v", aliceProfile, err)
	}

	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "62", `<user><sep n="IM"><Capabilities>42:8</Capabilities></sep></user>`)
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "63", `<user><s n="IM"><Status>AWY</Status></s></user>`)
	capabilityUpdate := expectNFYFromContaining(t, bob, "1:alice@example.com", "<Status>AWY</Status>")
	if !strings.Contains(string(capabilityUpdate.Payload), "<Capabilities>42:8</Capabilities>") {
		t.Fatalf("MSNP21 status-only update reset capabilities %q", capabilityUpdate.Payload)
	}
	restoreBusyBody := strings.Replace(putBody, "Alice Renamed", "Alice", 1)
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "64", restoreBusyBody)
	expectNFYFromContaining(t, bob, "1:alice@example.com", "<Status>BSY</Status>")

	renameBody := `<user><s n="PE"><FriendlyName>Alice Renamed</FriendlyName></s></user>`
	sendMSNP21UserPUT(t, alice, "alice@example.com", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", "65", renameBody)
	sendMSNP21UserPUT(t, aliceSecond, "alice@example.com", "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}", "6", renameBody)

	sdgBody := "hello over MSNP21"
	sdgPayload := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid={AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\r\nService-Channel: IM/Online\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Text\r\nContent-Length: " + fmt.Sprint(len(sdgBody)) + "\r\nContent-Type: text/plain; charset=UTF-8\r\nX-MMS-IM-Format: FN=Segoe%20UI; EF=; CO=0; CS=86; PF=22\r\n\r\n" + sdgBody)
	secondOfflinePayload := bytes.Replace(sdgPayload, []byte("To: 1:bob@example.com"), []byte("To: 1:dave@example.com"), 1)
	secondOfflinePayload = bytes.Replace(secondOfflinePayload, []byte("Service-Channel: IM/Online"), []byte("Service-Channel: IM/Offline"), 1)
	secondOfflinePayload = bytes.Replace(secondOfflinePayload, []byte("epid={AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"), []byte("epid={CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"), 1)
	aliceSecond.sendPayload("SDG", []string{"7"}, secondOfflinePayload)
	aliceSecond.expect("MSG")
	secondOfflineMessages, err := store.OfflineMessages("dave@example.com")
	if err != nil || len(secondOfflineMessages) != 1 || secondOfflineMessages[0].SenderName != "Alice Renamed" {
		t.Fatalf("MSNP21 offline message used stale sender name %#v: %v", secondOfflineMessages, err)
	}

	roamingName := "Alice Roaming Offline"
	storageTicket := storageToken(t, cfg, "alice@example.com", "secret")
	roamingRename := `<profile><ResourceID>` + storageHexCID("alice@example.com") + `!106</ResourceID><ExpressionProfile><DisplayName>` + roamingName + `</DisplayName></ExpressionProfile></profile>`
	renameResponse := schematizedStoreRequest(t, cfg, "UpdateProfile", storageTicket, roamingRename, "")
	if renamed := readResponseText(t, renameResponse); !strings.Contains(renamed, "<UpdateProfileResponse") {
		t.Fatalf("roaming rename failed %s", renamed)
	}
	aliceSecond.sendPayload("SDG", []string{"70"}, secondOfflinePayload)
	aliceSecond.expect("MSG")
	secondOfflineMessages, err = store.OfflineMessages("dave@example.com")
	if err != nil || len(secondOfflineMessages) != 2 || secondOfflineMessages[1].SenderName != roamingName {
		t.Fatalf("roaming rename was not used for offline sender %#v: %v", secondOfflineMessages, err)
	}

	badSDG := bytes.Replace(sdgPayload, []byte("{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"), []byte("{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"), 1)
	alice.sendPayload("SDG", []string{"7"}, badSDG)
	if denied := alice.expect("201"); len(denied.Args) == 0 || denied.Args[0] != "7" {
		t.Fatalf("unexpected spoofed MSNP21 SDG rejection %#v", denied.Args)
	}
	alice.sendPayload("SDG", []string{"8"}, sdgPayload)
	directMessage := bob.expect("SDG")
	if len(directMessage.Args) != 1 || directMessage.Args[0] != "0" || !bytes.Equal(directMessage.Payload, sdgPayload) {
		t.Fatalf("unexpected MSNP21 direct SDG relay %#v %q", directMessage.Args, directMessage.Payload)
	}

	closeBody := "1:alice@example.com/1:bob@example.com"
	closePayload := []byte("Routing: 1.0\r\nTo: 1:alice@example.com\r\nFrom: 1:alice@example.com;epid={AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\r\nOptions: 0\r\nService-Channel: PD\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/CloseIMWindow\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Length: " + fmt.Sprint(len(closeBody)) + "\r\n\r\n" + closeBody)
	alice.sendPayload("SDG", []string{"9"}, closePayload)
	closeNotification := aliceSecond.expect("SDG")
	if len(closeNotification.Args) != 1 || closeNotification.Args[0] != "0" || !bytes.Equal(closeNotification.Payload, closePayload) {
		t.Fatalf("unexpected MSNP21 endpoint SDG sync %#v %q", closeNotification.Args, closeNotification.Payload)
	}

	deleteBody := `<user><sep n="IM" epid="{cccccccc-cccc-cccc-cccc-cccccccccccc}"/></user>`
	deletePayload := []byte("Routing: 1.0\r\nTo: 1:alice@example.com\r\nFrom: 1:alice@example.com;epid={AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\r\n\r\nReliability: 1.0\r\n\r\nPublication: 1.0\r\nUri: /user\r\nContent-Type: application/user+xml\r\nContent-Length: " + fmt.Sprint(len(deleteBody)) + "\r\n\r\n" + deleteBody)
	alice.sendPayload("DEL", []string{"10"}, deletePayload)
	alice.expect("DEL")
	deleteNotification := aliceSecond.expect("NFY")
	if len(deleteNotification.Args) != 1 || deleteNotification.Args[0] != "DEL" || !strings.Contains(string(deleteNotification.Payload), `epid="{cccccccc-cccc-cccc-cccc-cccccccccccc}"`) {
		t.Fatalf("unexpected MSNP21 endpoint delete notification %#v %q", deleteNotification.Args, deleteNotification.Payload)
	}
	aliceSecond.expectClosed()

	offlineBody := "stored while offline"
	offlinePayload := bytes.Replace(sdgPayload, []byte("To: 1:bob@example.com"), []byte("To: 1:carol@example.com"), 1)
	offlinePayload = bytes.Replace(offlinePayload, []byte("Service-Channel: IM/Online"), []byte("Service-Channel: IM/Offline"), 1)
	offlinePayload = bytes.Replace(offlinePayload, []byte(sdgBody), []byte(offlineBody), 1)
	offlinePayload = bytes.Replace(offlinePayload, []byte(fmt.Sprint(len(sdgBody))), []byte(fmt.Sprint(len(offlineBody))), 1)
	alice.sendPayload("SDG", []string{"11"}, offlinePayload)
	alice.expect("MSG")
	offlineMessages, err := store.OfflineMessages("carol@example.com")
	if err != nil || len(offlineMessages) != 1 || offlineMessages[0].Body != offlineBody {
		t.Fatalf("unexpected stored MSNP21 offline messages %#v: %v", offlineMessages, err)
	}
	for i := len(offlineMessages); i < offlineMailboxMessageLimit; i++ {
		if _, err := store.SaveOfflineMessage("alice@example.com", "Alice", "carol@example.com", "quota fill", randomUUID(), 1); err != nil {
			t.Fatal(err)
		}
	}
	alice.sendPayload("SDG", []string{"12"}, offlinePayload)
	if full := alice.expect("217"); len(full.Args) == 0 || full.Args[0] != "12" {
		t.Fatalf("unexpected full offline mailbox response %#v", full.Args)
	}

	alice.conn.Close()
	expectNFYFromContaining(t, bob, "1:alice@example.com", "<Status>FLN</Status>")
}

func msnp21PublicationPayload(to, from, endpoint, uri, contentType, body string) []byte {
	return []byte("Routing: 1.0\r\nTo: " + to + "\r\nFrom: 1:" + from + ";epid=" + endpoint + "\r\n\r\nReliability: 1.0\r\n\r\nPublication: 1.0\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\nContent-Type: " + contentType + "\r\nUri: " + uri + "\r\n\r\n" + body)
}

func msnp21GroupSDGPayload(to, from, endpoint, body string) []byte {
	return []byte("Routing: 1.0\r\nTo: " + to + "\r\nFrom: 1:" + from + ";epid=" + endpoint + "\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Text\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body)
}

func msnp21GroupAddress(t *testing.T, payload []byte) string {
	t.Helper()
	text := string(payload)
	marker := "\r\nFrom: 10:"
	start := strings.Index(text, marker)
	if start < 0 {
		t.Fatalf("multiparty response has no group From header %q", text)
	}
	start += len("\r\nFrom: ")
	end := strings.Index(text[start:], "\r\n")
	if end < 0 {
		t.Fatalf("unterminated multiparty From header %q", text)
	}
	return text[start : start+end]
}

func joinMSNP21Multiparty(t *testing.T, client *testClient, email, endpoint, groupAddress, trid string) {
	t.Helper()
	body := `<circle><roster><id>IM</id><user><id>1:` + email + `</id></user></roster></circle>`
	client.sendPayload("PUT", []string{trid}, msnp21PublicationPayload(groupAddress, email, endpoint, "/circle", "application/circles+xml", body))
	client.expect("PUT")
	to := "1:" + email + ";epid=" + strings.ToLower(endpoint)
	full := expectNFYFromContaining(t, client, groupAddress, "NotifType: Full")
	if !strings.Contains(string(full.Payload), "To: "+to+"\r\n") || !strings.Contains(string(full.Payload), "Content-Length: 0") {
		t.Fatalf("unexpected multiparty full notification %q", full.Payload)
	}
}

func TestMSNP21MultipartyClosureCancelsPendingInvites(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, invitee := range []string{"bob@example.com", "carol@example.com"} {
		if _, err := store.AddContact(invitee, "AL", "alice@example.com", "Alice"); err != nil {
			t.Fatal(err)
		}
	}
	aliceToken, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	carolToken, carolSecret := rstTokensAndSecret(t, cfg, "carol@example.com", "secret")
	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	carolEndpoint := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobToken[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	carol := loginMSNPSSO(t, cfg, "MSNP21", "carol@example.com", carolToken[tokenDomainMessengerClear], carolSecret, carolEndpoint)
	defer carol.conn.Close()

	groups := make([]string, 0, 2)
	for i := 0; i < 2; i++ {
		trid := fmt.Sprint(20 + i)
		alice.sendPayload("PUT", []string{trid}, msnp21PublicationPayload("10:00000000-0000-0000-0000-000000000000@live.com", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", ""))
		created := alice.expect("PUT")
		groups = append(groups, msnp21GroupAddress(t, created.Payload))
		joinMSNP21Multiparty(t, alice, "alice@example.com", aliceEndpoint, groups[i], fmt.Sprint(30+i))
	}
	for i, invited := range []struct {
		email  string
		client *testClient
	}{
		{"bob@example.com", bob},
		{"carol@example.com", carol},
	} {
		body := `<circle><roster><id>IM</id><user><id>1:` + invited.email + `</id></user></roster></circle>`
		alice.sendPayload("PUT", []string{fmt.Sprint(40 + i)}, msnp21PublicationPayload(groups[i]+";path=IM", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", body))
		alice.expect("PUT")
		expectNFYFromContaining(t, invited.client, groups[i], "<state>Pending</state>")
	}

	leaveURI := "/circle/roster(IM)/user(1:alice@example.com)"
	alice.sendPayload("DEL", []string{"50"}, msnp21PublicationPayload(groups[0], "alice@example.com", aliceEndpoint, leaveURI, "application/circles+xml", ""))
	alice.expect("DEL")
	bobClosed := expectNFYDELContaining(t, bob, groups[0], "Uri: /circle\r\n")
	if !strings.Contains(string(bobClosed.Payload), "Content-Length: 0") {
		t.Fatalf("multiparty closure notification had a body %q", bobClosed.Payload)
	}

	alice.conn.Close()
	carolClosed := expectNFYDELContaining(t, carol, groups[1], "Uri: /circle\r\n")
	if !strings.Contains(string(carolClosed.Payload), "Content-Length: 0") {
		t.Fatalf("disconnect closure notification had a body %q", carolClosed.Payload)
	}

	for i, invited := range []struct {
		email    string
		client   *testClient
		endpoint string
	}{
		{"bob@example.com", bob, bobEndpoint},
		{"carol@example.com", carol, carolEndpoint},
	} {
		body := `<circle><roster><id>IM</id><user><id>1:` + invited.email + `</id></user></roster></circle>`
		invited.client.sendPayload("PUT", []string{"9"}, msnp21PublicationPayload(groups[i], invited.email, invited.endpoint, "/circle", "application/circles+xml", body))
		if denied := invited.client.expect("201"); len(denied.Args) == 0 || denied.Args[0] != "9" {
			t.Fatalf("closed multiparty accepted a stale invitation %#v", denied.Args)
		}
	}
}

func TestMSNP21MultipartyCreationLimit(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	defer alice.conn.Close()
	create := msnp21PublicationPayload("10:00000000-0000-0000-0000-000000000000@live.com", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", "")
	for i := 0; i < multipartyMaxGroupsPerMember; i++ {
		trid := fmt.Sprint(20 + i)
		alice.sendPayload("PUT", []string{trid}, create)
		created := alice.expect("PUT")
		if len(created.Args) != 2 || created.Args[0] != trid || created.Args[1] != "OK" {
			t.Fatalf("multiparty create %d failed %#v", i, created.Args)
		}
	}
	alice.sendPayload("PUT", []string{"99"}, create)
	if denied := alice.expect("217"); len(denied.Args) == 0 || denied.Args[0] != "99" {
		t.Fatalf("unexpected multiparty creation-limit response %#v", denied.Args)
	}
}

func TestMSNP21MultipartyConversations(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, invitee := range []string{"bob@example.com", "carol@example.com"} {
		if _, err := store.AddContact(invitee, "AL", "alice@example.com", "Alice"); err != nil {
			t.Fatal(err)
		}
	}
	aliceToken, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	carolToken, carolSecret := rstTokensAndSecret(t, cfg, "carol@example.com", "secret")
	daveToken, daveSecret := rstTokensAndSecret(t, cfg, "dave@example.com", "secret")

	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	carolEndpoint := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	daveEndpoint := "{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	defer alice.conn.Close()
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobToken[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	bobSecondEndpoint := "{BBBBBBB0-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	bobSecond := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobToken[tokenDomainMessengerClear], bobSecret, bobSecondEndpoint)
	defer bobSecond.conn.Close()
	carol := loginMSNPSSO(t, cfg, "MSNP21", "carol@example.com", carolToken[tokenDomainMessengerClear], carolSecret, carolEndpoint)
	defer carol.conn.Close()
	dave := loginMSNPSSO(t, cfg, "MSNP21", "dave@example.com", daveToken[tokenDomainMessengerClear], daveSecret, daveEndpoint)
	defer dave.conn.Close()

	create := msnp21PublicationPayload("10:00000000-0000-0000-0000-000000000000@live.com", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", "")
	alice.sendPayload("PUT", []string{"20"}, create)
	created := alice.expect("PUT")
	if len(created.Args) != 2 || created.Args[0] != "20" || created.Args[1] != "OK" {
		t.Fatalf("unexpected multiparty create response %#v", created.Args)
	}
	groupAddress := msnp21GroupAddress(t, created.Payload)
	if !strings.HasPrefix(groupAddress, "10:") || !strings.HasSuffix(groupAddress, "@live.com") || strings.Contains(string(created.Payload), "Publication:") {
		t.Fatalf("unexpected multiparty create payload %q", created.Payload)
	}

	joinMSNP21Multiparty(t, alice, "alice@example.com", aliceEndpoint, groupAddress, "21")
	aliceJoin := expectNFYFromContaining(t, alice, groupAddress, `<id>1:alice@example.com</id>`)
	if strings.Contains(string(aliceJoin.Payload), "<state>") {
		t.Fatalf("accepted multiparty roster contained a state %q", aliceJoin.Payload)
	}

	for i, invited := range []struct {
		email    string
		client   *testClient
		endpoint string
	}{
		{"bob@example.com", bob, bobEndpoint},
		{"carol@example.com", carol, carolEndpoint},
	} {
		body := `<circle><roster><id>IM</id><user><id>1:` + invited.email + `</id></user></roster></circle>`
		alice.sendPayload("PUT", []string{fmt.Sprint(22 + i)}, msnp21PublicationPayload(groupAddress+";path=IM", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", body))
		alice.expect("PUT")
		invite := expectNFYFromContaining(t, invited.client, groupAddress, "<state>Pending</state>")
		if !strings.Contains(string(invite.Payload), `<id>1:`+invited.email+`</id>`) {
			t.Fatalf("unexpected multiparty invite %q", invite.Payload)
		}
		joinMSNP21Multiparty(t, invited.client, invited.email, invited.endpoint, groupAddress, "5")
		roster := expectNFYFromContaining(t, invited.client, groupAddress, `<id>1:`+invited.email+`</id>`)
		if !strings.Contains(string(roster.Payload), `<id>1:alice@example.com</id>`) {
			t.Fatalf("multiparty join roster omitted existing creator %q", roster.Payload)
		}
		expectNFYFromContaining(t, alice, groupAddress, `<id>1:`+invited.email+`</id>`)
		if invited.email == "bob@example.com" {
			otherEndpointRoster := expectNFYFromContaining(t, bobSecond, groupAddress, `<id>1:alice@example.com</id>`)
			if !strings.Contains(string(otherEndpointRoster.Payload), `<id>1:bob@example.com</id>`) {
				t.Fatalf("multiparty sibling endpoint roster omitted joining user %q", otherEndpointRoster.Payload)
			}
		}
	}

	daveJoinBody := `<circle><roster><id>IM</id><user><id>1:dave@example.com</id></user></roster></circle>`
	dave.sendPayload("PUT", []string{"5"}, msnp21PublicationPayload(groupAddress, "dave@example.com", daveEndpoint, "/circle", "application/circles+xml", daveJoinBody))
	if denied := dave.expect("201"); len(denied.Args) == 0 || denied.Args[0] != "5" {
		t.Fatalf("unexpected uninvited multiparty join response %#v", denied.Args)
	}

	messageBody := "hello temporary group"
	messagePayload := msnp21GroupSDGPayload(groupAddress, "alice@example.com", aliceEndpoint, messageBody)
	alice.sendPayload("SDG", []string{"30"}, messagePayload)
	for _, client := range []*testClient{bob, bobSecond, carol} {
		relayed := client.expect("SDG")
		if len(relayed.Args) != 1 || relayed.Args[0] != "0" || !bytes.Equal(relayed.Payload, messagePayload) {
			t.Fatalf("unexpected multiparty SDG relay %#v %q", relayed.Args, relayed.Payload)
		}
	}

	aliceSecondEndpoint := "{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}"
	aliceSecond := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, aliceSecondEndpoint)
	defer aliceSecond.conn.Close()
	sendMSNP21UserPUT(t, aliceSecond, "alice@example.com", aliceSecondEndpoint, "5", `<user><s n="IM"><Status>NLN</Status></s></user>`)
	bootstrap := expectNFYFromContaining(t, aliceSecond, groupAddress, `<id>1:carol@example.com</id>`)
	if !strings.Contains(string(bootstrap.Payload), `<id>1:alice@example.com</id>`) || !strings.Contains(string(bootstrap.Payload), `<id>1:bob@example.com</id>`) {
		t.Fatalf("multiparty endpoint bootstrap omitted members %q", bootstrap.Payload)
	}

	leaveURI := "/circle/roster(IM)/user(1:bob@example.com)"
	bob.sendPayload("DEL", []string{"6"}, msnp21PublicationPayload(groupAddress, "bob@example.com", bobEndpoint, leaveURI, "application/circles+xml", ""))
	bob.expect("DEL")
	for _, client := range []*testClient{alice, bob, carol} {
		expectNFYFromContaining(t, client, groupAddress, leaveURI)
	}

	bobMessage := msnp21GroupSDGPayload(groupAddress, "bob@example.com", bobEndpoint, "after leaving")
	bob.sendPayload("SDG", []string{"7"}, bobMessage)
	if denied := bob.expect("201"); len(denied.Args) == 0 || denied.Args[0] != "7" {
		t.Fatalf("unexpected former member multiparty SDG response %#v", denied.Args)
	}

	carol.conn.Close()
	expectNFYFromContaining(t, alice, groupAddress, "/circle/roster(IM)/user(1:carol@example.com)")
}

func TestMSNP21MultipartyLegacyInterop(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("carol@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	aliceTokens, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceTokens[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	defer alice.conn.Close()
	sendMSNP21UserPUT(t, alice, "alice@example.com", aliceEndpoint, "5", `<user><s n="IM"><Status>NLN</Status></s></user>`)
	bob := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	bob.send("CHG", "5", "NLN", "2788999228:48")
	bob.expect("CHG")
	carolTokens, carolSecret := rstTokensAndSecret(t, cfg, "carol@example.com", "secret")
	carolEndpoint := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	carol := loginMSNPSSO(t, cfg, "MSNP21", "carol@example.com", carolTokens[tokenDomainMessengerClear], carolSecret, carolEndpoint)
	defer carol.conn.Close()
	sendMSNP21UserPUT(t, carol, "carol@example.com", carolEndpoint, "5", `<user><s n="IM"><Status>NLN</Status></s></user>`)

	create := msnp21PublicationPayload("10:00000000-0000-0000-0000-000000000000@live.com", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", "")
	alice.sendPayload("PUT", []string{"20"}, create)
	created := alice.expect("PUT")
	groupAddress := msnp21GroupAddress(t, created.Payload)
	joinMSNP21Multiparty(t, alice, "alice@example.com", aliceEndpoint, groupAddress, "21")

	inviteBody := `<circle><roster><id>IM</id><user><id>1:bob@example.com</id></user></roster></circle>`
	alice.sendPayload("PUT", []string{"22"}, msnp21PublicationPayload(groupAddress+";path=IM", "alice@example.com", aliceEndpoint, "/circle", "application/multiparty+xml", inviteBody))
	alice.expect("PUT")
	rng := bob.expect("RNG")
	if len(rng.Args) < 6 || rng.Args[4] != "alice@example.com" {
		t.Fatalf("unexpected multiparty bridge RNG %#v", rng.Args)
	}

	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer bobSB.conn.Close()
	bobSB.send("ANS", "1", "bob@example.com;"+bobEndpoint, rng.Args[3], rng.Args[0])
	iro := bobSB.expect("IRO")
	if len(iro.Args) < 5 || iro.Args[3] != "alice@example.com" {
		t.Fatalf("multiparty bridge roster omitted Alice %#v", iro.Args)
	}
	bobSB.expect("ANS")
	expectNFYFromContaining(t, alice, groupAddress, `<id>1:bob@example.com</id>`)

	groupMessageBody := "hello legacy group member"
	alice.sendPayload("SDG", []string{"30"}, msnp21GroupSDGPayload(groupAddress, "alice@example.com", aliceEndpoint, groupMessageBody))
	legacyMessage := bobSB.expect("MSG")
	if len(legacyMessage.Args) < 2 || legacyMessage.Args[0] != "alice@example.com" || !strings.Contains(string(legacyMessage.Payload), groupMessageBody) {
		t.Fatalf("unexpected multiparty-to-legacy message %#v %q", legacyMessage.Args, legacyMessage.Payload)
	}

	legacyBody := "hello modern group"
	legacyPayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nX-MMS-IM-Format: FN=Segoe%20UI; EF=; CO=0; CS=86; PF=22\r\n\r\n" + legacyBody)
	bobSB.sendPayload("MSG", []string{"2", "A"}, legacyPayload)
	bobSB.expect("ACK")
	sdg := alice.expect("SDG")
	sdgText := string(sdg.Payload)
	if !strings.Contains(sdgText, "To: "+groupAddress+"\r\n") || !strings.Contains(sdgText, "From: 1:bob@example.com;epid="+msnp21ZeroEndpoint) || !strings.Contains(sdgText, "Message-Type: Text") || !strings.HasSuffix(sdgText, legacyBody) {
		t.Fatalf("unexpected legacy-to-multiparty message %q", sdgText)
	}

	bobSB.send("CAL", "3", "carol@example.com")
	bobSB.expect("CAL")
	expectNFYFromContaining(t, carol, groupAddress, "<state>Pending</state>")
	bobSB.sendPayload("MSG", []string{"4", "A"}, legacyPayload)
	bobSB.expect("ACK")
	carol.expectNoFrame(150 * time.Millisecond)
	joinMSNP21Multiparty(t, carol, "carol@example.com", carolEndpoint, groupAddress, "5")
	expectNFYFromContaining(t, alice, groupAddress, `<id>1:carol@example.com</id>`)
	joi := bobSB.expect("JOI")
	if len(joi.Args) < 2 || joi.Args[0] != "carol@example.com" {
		t.Fatalf("legacy client did not see modern multiparty join %#v", joi.Args)
	}
	carolMessageBody := "hello from carol"
	carol.sendPayload("SDG", []string{"6"}, msnp21GroupSDGPayload(groupAddress, "carol@example.com", carolEndpoint, carolMessageBody))
	carolLegacy := bobSB.expect("MSG")
	if len(carolLegacy.Args) < 2 || carolLegacy.Args[0] != "carol@example.com" || !strings.Contains(string(carolLegacy.Payload), carolMessageBody) {
		t.Fatalf("unexpected second modern member legacy message %#v %q", carolLegacy.Args, carolLegacy.Payload)
	}

	bobSB.conn.Close()
	expectNFYFromContaining(t, alice, groupAddress, "/circle/roster(IM)/user(1:bob@example.com)")
}

func TestMultipartyBridgeMembershipAndDirectRoutingBoundaries(t *testing.T) {
	cfg, store := startTestServer(t)
	server := New(cfg, store)
	groupID := randomUUID()
	if created, limited := server.hub.createMultiparty(groupID, "alice@example.com"); !created || limited {
		t.Fatalf("multiparty creation created=%v limited=%v", created, limited)
	}
	if _, ok := server.hub.joinMultipartyLegacyMember(groupID, "bob@example.com"); ok {
		t.Fatal("uninvited legacy user joined a multiparty group")
	}
	if _, ok := server.hub.joinMultipartyLegacyMember(groupID, "alice@example.com"); !ok {
		t.Fatal("multiparty creator could not accept their initial membership")
	}
	if !server.hub.inviteMultipartyMembers(groupID, "alice@example.com", []string{"bob@example.com"}) {
		t.Fatal("multiparty invitation failed")
	}
	if _, ok := server.hub.joinMultipartyLegacyMember(groupID, "bob@example.com"); !ok {
		t.Fatal("invited legacy user could not accept multiparty membership")
	}
	if removed, _ := server.hub.removeMultipartyMember(groupID, "bob@example.com"); !removed {
		t.Fatal("multiparty member was not removed")
	}
	if _, ok := server.hub.joinMultipartyLegacyMember(groupID, "bob@example.com"); ok {
		t.Fatal("removed legacy user rejoined without a new invitation")
	}

	alice := &User{Email: "alice@example.com", DisplayName: "Alice"}
	groupChat := server.hub.ensureMultipartyBridgeChat(groupID)
	groupChat.joinBridge(server, alice)
	if _, err := server.hub.createInvite(groupChat, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if direct := server.hub.findBridgeChat("alice@example.com", "bob@example.com"); direct != nil {
		t.Fatalf("direct bridge routing reused multiparty chat %d", direct.id)
	}
	directChat := server.hub.createBridgeChat()
	directChat.joinBridge(server, alice)
	if _, err := server.hub.createInvite(directChat, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if direct := server.hub.findBridgeChat("alice@example.com", "bob@example.com"); direct != directChat {
		t.Fatalf("direct bridge routing did not select the direct chat: %#v", direct)
	}

	revokedChat := server.hub.ensureMultipartyBridgeChat(groupID)
	revokedToken, err := server.hub.createInvite(revokedChat, "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := server.hub.acceptMultipartyLegacyJoin(groupID, "bob@example.com"); !ok {
		t.Fatal("legacy switchboard join did not activate multiparty membership")
	}
	if removed, _ := server.hub.removeMultipartyMember(groupID, "bob@example.com"); !removed {
		t.Fatal("multiparty member was not removed for token revocation")
	}
	if _, err := server.hub.consumeToken(revokedToken, "bob@example.com", revokedChat.wireID); err == nil {
		t.Fatal("multiparty removal did not revoke outstanding legacy invitation")
	}

	raceGroupID := randomUUID()
	if created, limited := server.hub.createMultiparty(raceGroupID, "alice@example.com"); !created || limited {
		t.Fatalf("racing multiparty creation created=%v limited=%v", created, limited)
	}
	if _, ok := server.hub.joinMultipartyLegacyMember(raceGroupID, "alice@example.com"); !ok {
		t.Fatal("racing multiparty creator was not accepted")
	}
	if _, ok := server.hub.acceptMultipartyLegacyJoin(raceGroupID, "dave@example.com"); !ok {
		t.Fatal("racing legacy guest was not accepted")
	}
	if !server.hub.seedMultipartyPendingMembers(raceGroupID, "alice@example.com", []string{"dave@example.com", "erin@example.com"}) {
		t.Fatal("racing multiparty roster seed failed")
	}
	if state, ok := server.hub.multipartyMemberState(raceGroupID, "dave@example.com"); !ok || state != multipartyStateAccepted {
		t.Fatalf("racing guest membership changed state=%q ok=%v", state, ok)
	}
	if state, ok := server.hub.multipartyMemberState(raceGroupID, "erin@example.com"); !ok || state != multipartyStatePending {
		t.Fatalf("remaining legacy participant was not seeded pending state=%q ok=%v", state, ok)
	}
}

func TestLegacyOnlyGroupMigratesWhenInvitingFirstModernMember(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("carol@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP12", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("CHG", "1", "NLN", "1073741824")
	alice.expect("CHG")
	carol := loginMSNPTWN(t, cfg, "MSNP12", "carol@example.com", "secret")
	defer carol.conn.Close()
	carol.send("CHG", "1", "NLN", "1073741824")
	carol.expect("CHG")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	sendMSNP21UserPUT(t, bob, "bob@example.com", bobEndpoint, "2", `<user><s n="IM"><Status>NLN</Status></s></user>`)

	alice.send("XFR", "2", "SB")
	xfr := alice.expect("XFR")
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer aliceSB.conn.Close()
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "carol@example.com")
	aliceSB.expect("CAL")
	carolRNG := carol.expect("RNG")
	carolSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer carolSB.conn.Close()
	carolSB.send("ANS", "1", "carol@example.com", carolRNG.Args[3], carolRNG.Args[0])
	carolSB.expect("ANS")
	aliceSB.expect("JOI")

	aliceSB.send("CAL", "3", "bob@example.com")
	aliceSB.expect("CAL")
	invite := expectMultipartyNFY(t, bob)
	if !strings.Contains(string(invite.Payload), "<state>Pending</state>") {
		t.Fatalf("first modern invitee did not receive a pending multiparty invitation %q", invite.Payload)
	}
	groupAddress := msnp21GroupAddress(t, invite.Payload)
	joinMSNP21Multiparty(t, bob, "bob@example.com", bobEndpoint, groupAddress, "5")
	joi := carolSB.expect("JOI")
	if len(joi.Args) == 0 || joi.Args[0] != "bob@example.com" {
		t.Fatalf("legacy group did not see the modern member join %#v", joi.Args)
	}

	legacyBody := "legacy-only group hello"
	aliceSB.sendPayload("MSG", []string{"4", "A"}, []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+legacyBody))
	aliceSB.expect("ACK")
	sdg := bob.expect("SDG")
	if !strings.Contains(string(sdg.Payload), "To: "+groupAddress+"\r\n") || !strings.HasSuffix(string(sdg.Payload), legacyBody) {
		t.Fatalf("first modern member did not receive migrated group traffic %q", sdg.Payload)
	}

	carolTokens, carolSecret := rstTokensAndSecret(t, cfg, "carol@example.com", "secret")
	carolEndpoint := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	carolModern := loginMSNPSSO(t, cfg, "MSNP21", "carol@example.com", carolTokens[tokenDomainMessengerClear], carolSecret, carolEndpoint)
	defer carolModern.conn.Close()
	sendMSNP21UserPUT(t, carolModern, "carol@example.com", carolEndpoint, "5", `<user><s n="IM"><Status>NLN</Status></s></user>`)
	leaveURI := "/circle/roster(IM)/user(1:carol@example.com)"
	carolModern.sendPayload("DEL", []string{"6"}, msnp21PublicationPayload(groupAddress, "carol@example.com", carolEndpoint, leaveURI, "application/circles+xml", ""))
	carolModern.expect("DEL")
	carolSB.expectEventuallyClosed()
}

func TestOutstandingLegacyInviteJoinsMigratedMultiparty(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, email := range []string{"alice@example.com", "carol@example.com", "dave@example.com"} {
		if _, err := store.AddContact("bob@example.com", "AL", email, email); err != nil {
			t.Fatal(err)
		}
	}

	alice := loginMSNPTWN(t, cfg, "MSNP12", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("CHG", "1", "NLN", "1073741824")
	alice.expect("CHG")
	carol := loginMSNPTWN(t, cfg, "MSNP12", "carol@example.com", "secret")
	defer carol.conn.Close()
	carol.send("CHG", "1", "NLN", "1073741824")
	carol.expect("CHG")
	dave := loginMSNPTWN(t, cfg, "MSNP12", "dave@example.com", "secret")
	defer dave.conn.Close()
	dave.send("CHG", "1", "NLN", "1073741824")
	dave.expect("CHG")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	sendMSNP21UserPUT(t, bob, "bob@example.com", bobEndpoint, "2", `<user><s n="IM"><Status>NLN</Status></s></user>`)

	alice.send("XFR", "2", "SB")
	xfr := alice.expect("XFR")
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer aliceSB.conn.Close()
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "carol@example.com")
	aliceSB.expect("CAL")
	carolRNG := carol.expect("RNG")
	carolSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer carolSB.conn.Close()
	carolSB.send("ANS", "1", "carol@example.com", carolRNG.Args[3], carolRNG.Args[0])
	carolSB.expect("ANS")
	aliceSB.expect("JOI")

	aliceSB.send("CAL", "3", "dave@example.com")
	aliceSB.expect("CAL")
	daveRNG := dave.expect("RNG")

	aliceSB.send("CAL", "4", "bob@example.com")
	aliceSB.expect("CAL")
	invite := expectMultipartyNFY(t, bob)
	groupAddress := msnp21GroupAddress(t, invite.Payload)
	joinMSNP21Multiparty(t, bob, "bob@example.com", bobEndpoint, groupAddress, "5")

	aliceSB.send("CAL", "5", "dave@example.com")
	aliceSB.expect("CAL")

	daveSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer daveSB.conn.Close()
	daveSB.send("ANS", "1", "dave@example.com", daveRNG.Args[3], daveRNG.Args[0])
	daveSB.expect("ANS")
	expectNFYFromContaining(t, bob, groupAddress, `<id>1:dave@example.com</id>`)

	legacyBody := "outstanding legacy invite hello"
	daveSB.sendPayload("MSG", []string{"2", "A"}, []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+legacyBody))
	daveSB.expect("ACK")
	sdg := bob.expect("SDG")
	if !strings.Contains(string(sdg.Payload), "To: "+groupAddress+"\r\n") || !strings.HasSuffix(string(sdg.Payload), legacyBody) {
		t.Fatalf("modern member did not receive outstanding invitee traffic %q", sdg.Payload)
	}

	modernBody := "modern hello outstanding invitee"
	bob.sendPayload("SDG", []string{"6"}, msnp21GroupSDGPayload(groupAddress, "bob@example.com", bobEndpoint, modernBody))
	legacy := daveSB.expect("MSG")
	if len(legacy.Args) < 2 || legacy.Args[0] != "bob@example.com" || !strings.Contains(string(legacy.Payload), modernBody) {
		t.Fatalf("outstanding invitee did not receive modern traffic %#v %q", legacy.Args, legacy.Payload)
	}
}

func expectMultipartyNFY(t *testing.T, client *testClient) *msnp.Message {
	t.Helper()
	for i := 0; i < 12; i++ {
		frame := client.expectAny()
		if frame.Command == "NFY" && strings.Contains(string(frame.Payload), "\r\nFrom: 10:") {
			return frame
		}
	}
	t.Fatalf("timed out waiting for multiparty NFY")
	return nil
}

func TestLegacyGroupChatMigratesToMSNP21Multiparty(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("carol@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP12", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("CHG", "1", "NLN", "1073741824")
	alice.expect("CHG")
	carol := loginMSNPTWN(t, cfg, "MSNP12", "carol@example.com", "secret")
	defer carol.conn.Close()
	carol.send("CHG", "1", "NLN", "1073741824")
	carol.expect("CHG")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	sendMSNP21UserPUT(t, bob, "bob@example.com", bobEndpoint, "2", `<user><s n="IM"><Status>NLN</Status></s></user>`)

	alice.send("XFR", "2", "SB")
	xfr := alice.expect("XFR")
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer aliceSB.conn.Close()
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "bob@example.com")
	aliceSB.expect("CAL")
	aliceSB.send("CAL", "3", "carol@example.com")
	aliceSB.expect("CAL")

	bootstrap := expectMultipartyNFY(t, bob)
	groupAddress := msnp21GroupAddress(t, bootstrap.Payload)
	roster := expectMultipartyNFY(t, bob)
	rosterText := string(roster.Payload)
	if !strings.Contains(rosterText, `<id>1:alice@example.com</id>`) || !strings.Contains(rosterText, `<id>1:bob@example.com</id>`) {
		t.Fatalf("migrated multiparty roster missing existing participants %q", rosterText)
	}
	if strings.Contains(rosterText, `carol@example.com`) {
		t.Fatalf("migrated multiparty roster accepted pending legacy invitee %q", rosterText)
	}

	rng := carol.expect("RNG")
	carolSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer carolSB.conn.Close()
	carolSB.send("ANS", "1", "carol@example.com", rng.Args[3], rng.Args[0])
	carolSB.expect("ANS")
	expectNFYFromContaining(t, bob, groupAddress, `<id>1:carol@example.com</id>`)
	if joi := aliceSB.expect("JOI"); len(joi.Args) == 0 || joi.Args[0] != "carol@example.com" {
		t.Fatalf("legacy inviter did not see Carol join %#v", joi.Args)
	}

	legacyBody := "legacy group hello"
	legacyPayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + legacyBody)
	aliceSB.sendPayload("MSG", []string{"4", "A"}, legacyPayload)
	aliceSB.expect("ACK")
	carolMessage := carolSB.expect("MSG")
	if !strings.Contains(string(carolMessage.Payload), legacyBody) {
		t.Fatalf("legacy group member missed message %q", carolMessage.Payload)
	}
	sdg := bob.expect("SDG")
	sdgText := string(sdg.Payload)
	if !strings.Contains(sdgText, "To: "+groupAddress+"\r\n") || !strings.Contains(sdgText, "From: 1:alice@example.com;epid="+msnp21ZeroEndpoint) || !strings.HasSuffix(sdgText, legacyBody) {
		t.Fatalf("modern member did not receive migrated group message %q", sdgText)
	}

	modernBody := "modern group hello"
	bob.sendPayload("SDG", []string{"7"}, msnp21GroupSDGPayload(groupAddress, "bob@example.com", bobEndpoint, modernBody))
	for _, client := range []*testClient{aliceSB, carolSB} {
		message := client.expect("MSG")
		if len(message.Args) < 2 || message.Args[0] != "bob@example.com" || !strings.Contains(string(message.Payload), modernBody) {
			t.Fatalf("legacy group member missed modern message %#v %q", message.Args, message.Payload)
		}
	}
}

func msnp21P2PDataPayload(to, toEndpoint, from, fromEndpoint string, body []byte) []byte {
	prefix := []byte("Routing: 1.0\r\nTo: 1:" + to + ";epid=" + toEndpoint + "\r\nFrom: 1:" + from + ";epid=" + fromEndpoint + "\r\nService-Channel: PE\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nContent-Type: application/x-msnmsgrp2p\r\nContent-Transfer-Encoding: binary\r\nMessage-Type: Data\r\nBridging-Offsets: 0\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n")
	return append(prefix, body...)
}

func msnp21P2PSignalPayload(to, toEndpoint, from, fromEndpoint string, body []byte) []byte {
	prefix := []byte("Routing: 1.0\r\nTo: 1:" + to + ";epid=" + toEndpoint + "\r\nFrom: 1:" + from + ";epid=" + fromEndpoint + "\r\nService-Channel: PE\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/P2P\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n")
	return append(prefix, body...)
}

func TestMSNP21P2PBridgeEndpointRouting(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	bobSecondEndpoint := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceToken[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	defer alice.conn.Close()
	bob := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobToken[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	bobSecond := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobToken[tokenDomainMessengerClear], bobSecret, bobSecondEndpoint)
	defer bobSecond.conn.Close()

	p2pBody := []byte{0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x00, 0xff, 0x00}
	dataPayload := msnp21P2PDataPayload("bob@example.com", bobSecondEndpoint, "alice@example.com", aliceEndpoint, p2pBody)
	alice.sendPayload("SDG", []string{"20"}, dataPayload)
	signalBody := []byte("INVITE MSNMSGR:bob@example.com MSNSLP/1.0\r\n\r\n\x00")
	signalPayload := msnp21P2PSignalPayload("bob@example.com", bobSecondEndpoint, "alice@example.com", aliceEndpoint, signalBody)
	alice.sendPayload("SDG", []string{"21"}, signalPayload)
	textPayload := msnp21GroupSDGPayload("1:bob@example.com", "alice@example.com", aliceEndpoint, "endpoint routing sentinel")
	alice.sendPayload("SDG", []string{"22"}, textPayload)

	relayedData := bobSecond.expect("SDG")
	if !bytes.Equal(relayedData.Payload, dataPayload) {
		t.Fatalf("target endpoint received altered P2P data %q", relayedData.Payload)
	}
	relayedSignal := bobSecond.expect("SDG")
	if !bytes.Equal(relayedSignal.Payload, signalPayload) {
		t.Fatalf("target endpoint received altered P2P signal %q", relayedSignal.Payload)
	}
	if sentinel := bobSecond.expect("SDG"); !bytes.Equal(sentinel.Payload, textPayload) {
		t.Fatalf("target endpoint missed untargeted text sentinel %q", sentinel.Payload)
	}
	if firstEndpointFrame := bob.expect("SDG"); !bytes.Equal(firstEndpointFrame.Payload, textPayload) {
		t.Fatalf("untargeted endpoint received endpoint-specific P2P data %q", firstEndpointFrame.Payload)
	}

	badPayload := bytes.Replace(dataPayload, []byte(bobSecondEndpoint), []byte("not-a-guid"), 1)
	alice.sendPayload("SDG", []string{"23"}, badPayload)
	if denied := alice.expect("201"); len(denied.Args) == 0 || denied.Args[0] != "23" {
		t.Fatalf("unexpected malformed endpoint response %#v", denied.Args)
	}
	missingPayload := bytes.Replace(dataPayload, []byte(bobSecondEndpoint), []byte("{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"), 1)
	alice.sendPayload("SDG", []string{"24"}, missingPayload)
	if offline := alice.expect("217"); len(offline.Args) == 0 || offline.Args[0] != "24" {
		t.Fatalf("unexpected missing endpoint response %#v", offline.Args)
	}
}

func TestMSNP17UsesMSNP16PresenceFraming(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokenAndSecret(t, cfg, "bob@example.com", "secret")

	alice := loginMSNPSSO(t, cfg, "MSNP17", "alice@example.com", aliceToken, aliceSecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer alice.conn.Close()
	alice.expect("MSG")
	aliceUBX := alice.expect("UBX")
	if len(aliceUBX.Args) != 2 || aliceUBX.Args[0] != "alice@example.com" || aliceUBX.Args[1] != "1" {
		t.Fatalf("unexpected MSNP17 UBX args %#v", aliceUBX.Args)
	}
	alice.send("CHG", "5", "NLN", "2522660900:0")
	alice.expect("CHG")

	bob := loginMSNPSSO(t, cfg, "MSNP17", "bob@example.com", bobToken, bobSecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer bob.conn.Close()
	bob.send("CHG", "5", "NLN", "1879048192:32")
	bob.expect("CHG")
	iln := bob.expect("ILN")
	if len(iln.Args) != 7 || iln.Args[2] != "alice@example.com" || iln.Args[3] != "1" || iln.Args[5] != "2522660900:0" {
		t.Fatalf("unexpected MSNP17 ILN args %#v", iln.Args)
	}
}

func TestMSNP18PrefixedPresenceAndNoILN(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokenAndSecret(t, cfg, "bob@example.com", "secret")

	alice := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", aliceToken, aliceSecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	alice.expect("MSG")
	aliceUBX := alice.expect("UBX")
	if len(aliceUBX.Args) != 1 || aliceUBX.Args[0] != "1:alice@example.com" {
		t.Fatalf("unexpected MSNP18 UBX args %#v", aliceUBX.Args)
	}
	alice.send("CHG", "5", "NLN", "2788999228:48")
	alice.expect("CHG")

	bob := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobToken, bobSecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer bob.conn.Close()
	bob.send("CHG", "5", "NLN", "2788999228:48")
	bob.expect("CHG")
	nln := bob.expect("NLN")
	if len(nln.Args) != 5 || nln.Args[0] != "NLN" || nln.Args[1] != "1:alice@example.com" || nln.Args[2] != "Alice" || nln.Args[3] != "2788999228:48" {
		t.Fatalf("unexpected MSNP18 initial NLN args %#v", nln.Args)
	}

	alice.conn.Close()
	fln := bob.expect("FLN")
	if len(fln.Args) != 2 || fln.Args[0] != "1:alice@example.com" || fln.Args[1] != "0:0" {
		t.Fatalf("unexpected MSNP18 FLN args %#v", fln.Args)
	}

	offlinePayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nDest-Agent: client\r\n\r\nhello")
	bob.sendPayload("UUM", []string{"7", "alice@example.com", "1", "1"}, offlinePayload)
	notification := bob.expect("MSG")
	notificationText := string(notification.Payload)
	if !strings.Contains(notificationText, "text/x-msmsgsoimnotification") || !strings.Contains(notificationText, "<E>bob@example.com</E>") || !strings.Contains(notificationText, "<F>.!!OIM</F>") {
		t.Fatalf("unexpected offline-message sender notification %q", notificationText)
	}
	messages, err := store.OfflineMessages("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 || messages[0].Body != "hello" || messages[0].SenderEmail != "bob@example.com" {
		t.Fatalf("unexpected offline messages %#v", messages)
	}
}

func TestMSNP16MPOPEndpointUUXAndSwitchboard(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	aliceToken, aliceSecret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	aliceGUIDA := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	aliceGUIDB := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	aliceA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", aliceToken, aliceSecret, aliceGUIDA)
	profile := aliceA.expect("MSG")
	if !strings.Contains(string(profile.Payload), "MPOPEnabled: 1") {
		t.Fatalf("MSNP16 profile does not enable MPOP: %s", profile.Payload)
	}
	initialUBX := aliceA.expect("UBX")
	if len(initialUBX.Args) != 2 || initialUBX.Args[0] != "alice@example.com" || initialUBX.Args[1] != "1" || len(initialUBX.Payload) != 0 {
		t.Fatalf("unexpected initial MSNP16 UBX %#v payload %q", initialUBX.Args, initialUBX.Payload)
	}
	aliceA.send("CHG", "5", "NLN", "2522660900")
	aliceA.expect("CHG")

	aliceB := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", aliceToken, aliceSecret, aliceGUIDB)
	aliceB.expect("MSG")
	aliceB.expect("UBX")

	aliceA.sendPayload("UUX", []string{"6"}, []byte(`<EndpointData><Capabilities>2522660900:0</Capabilities></EndpointData>`))
	aliceA.expect("UUX")
	aliceA.sendPayload("UUX", []string{"7"}, []byte(`<PrivateEndpointData><EpName>TESTA</EpName><Idle>false</Idle><State>NLN</State></PrivateEndpointData>`))
	aliceA.expect("UUX")
	aliceA.sendPayload("UUX", []string{"8"}, []byte(`<Data><PSM>mpop status</PSM><CurrentMedia></CurrentMedia></Data>`))
	aliceA.expect("UUX")

	selfPayload := ""
	for i := 0; i < 4; i++ {
		selfPayload = string(aliceB.expect("UBX").Payload)
		if strings.Contains(selfPayload, `<PSM>mpop status</PSM>`) {
			break
		}
	}
	for _, want := range []string{
		`<PSM>mpop status</PSM>`,
		`<EndpointData id="{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}"><Capabilities>2522660900:0</Capabilities></EndpointData>`,
		`<PrivateEndpointData id="{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}">`,
		`<EpName>TESTA</EpName>`,
		`<Idle>false</Idle>`,
		`<State>NLN</State>`,
	} {
		if !strings.Contains(selfPayload, want) {
			t.Fatalf("self UBX missing %s in %s", want, selfPayload)
		}
	}

	bobToken, bobSecret := rstTokenAndSecret(t, cfg, "bob@example.com", "secret")
	bobGUID := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	bob := loginMSNPSSO(t, cfg, "MSNP16", "bob@example.com", bobToken, bobSecret, bobGUID)
	bob.expect("MSG")
	bob.expect("UBX")
	bob.send("CHG", "5", "NLN", "1879048192:32")
	bobCHG := bob.expect("CHG")
	if len(bobCHG.Args) < 3 || bobCHG.Args[2] != "1879048192:32" {
		t.Fatalf("unexpected extended CHG response %#v", bobCHG.Args)
	}
	iln := bob.expect("ILN")
	if len(iln.Args) != 7 || iln.Args[5] != "2522660900:0" {
		t.Fatalf("unexpected MSNP16 ILN args %#v", iln.Args)
	}
	contactUBX := bob.expect("UBX")
	contactPayload := string(contactUBX.Payload)
	if !strings.Contains(contactPayload, `<EndpointData id="{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}">`) || strings.Contains(contactPayload, "<PrivateEndpointData") {
		t.Fatalf("unexpected contact UBX payload %s", contactPayload)
	}

	aliceA.send("XFR", "9", "SB")
	xfr := aliceA.expect("XFR")
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceSB.send("USR", "1", "alice@example.com;"+aliceGUIDA, xfr.Args[4])
	usr := aliceSB.expect("USR")
	if len(usr.Args) != 4 || usr.Args[2] != "alice@example.com" {
		t.Fatalf("unexpected endpoint switchboard USR response %#v", usr.Args)
	}
	aliceSB.send("CAL", "2", "bob@example.com")
	aliceSB.expect("CAL")
	rng := bob.expect("RNG")
	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	bobSB.send("ANS", "1", "bob@example.com;"+bobGUID, rng.Args[3], rng.Args[0])
	iro := bobSB.expect("IRO")
	if len(iro.Args) != 6 || iro.Args[1] != "1" || iro.Args[2] != "2" || iro.Args[3] != "alice@example.com;{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}" || iro.Args[5] != "2522660900:0" {
		t.Fatalf("unexpected MSNP16 endpoint IRO args %#v", iro.Args)
	}
	bareIRO := bobSB.expect("IRO")
	if len(bareIRO.Args) != 6 || bareIRO.Args[1] != "2" || bareIRO.Args[2] != "2" || bareIRO.Args[3] != "alice@example.com" || bareIRO.Args[5] != "2522660900:0" {
		t.Fatalf("unexpected MSNP16 bare IRO args %#v", bareIRO.Args)
	}
	endpointJoin := aliceSB.expect("JOI")
	if len(endpointJoin.Args) != 3 || endpointJoin.Args[0] != "bob@example.com;{cccccccc-cccc-cccc-cccc-cccccccccccc}" || endpointJoin.Args[2] != "1879048192:32" {
		t.Fatalf("unexpected MSNP16 endpoint JOI args %#v", endpointJoin.Args)
	}
	joi := aliceSB.expect("JOI")
	if len(joi.Args) != 3 || joi.Args[0] != "bob@example.com" || joi.Args[2] != "1879048192:32" {
		t.Fatalf("unexpected MSNP16 bare JOI args %#v", joi.Args)
	}

	aliceSB.send("CAL", "3", "alice@example.com")
	aliceSB.expect("CAL")
	selfJOI := aliceSB.expect("JOI")
	if len(selfJOI.Args) != 3 || selfJOI.Args[0] != "alice@example.com" || selfJOI.Args[2] != "2522660900:0" {
		t.Fatalf("unexpected self-invite JOI %#v", selfJOI.Args)
	}
	selfRNG := aliceB.expect("RNG")
	aliceBSB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceBSB.send("ANS", "1", "alice@example.com;"+aliceGUIDB, selfRNG.Args[3], selfRNG.Args[0])
	aliceBSB.expect("ANS")
	endpointJOI := bobSB.expect("JOI")
	if len(endpointJOI.Args) != 3 || endpointJOI.Args[0] != "alice@example.com;{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}" || endpointJOI.Args[2] != "0:0" {
		t.Fatalf("unexpected secondary endpoint JOI args %#v", endpointJOI.Args)
	}

	bob.sendPayload("VAS", []string{"7", "alice@example.com", "1", "0"}, []byte("<x></x>"))
	vas := bob.expect("VAS")
	if len(vas.Args) != 1 || vas.Args[0] != "7" {
		t.Fatalf("unexpected VAS response %#v", vas.Args)
	}

	aliceB.send("CHG", "9", "NLN", "0:0")
	aliceB.expect("CHG")
	endpointNotification := []byte("please sync with ABCH")
	aliceA.sendPayload("UUN", []string{"10", "alice@example.com;{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}", "6"}, endpointNotification)
	uun := aliceA.expect("UUN")
	if len(uun.Args) != 2 || uun.Args[1] != "OK" {
		t.Fatalf("unexpected endpoint UUN response %#v", uun.Args)
	}
	ubn := aliceB.expect("UBN")
	if len(ubn.Args) != 2 || ubn.Args[0] != "alice@example.com;{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}" || ubn.Args[1] != "6" || string(ubn.Payload) != string(endpointNotification) {
		t.Fatalf("unexpected endpoint UBN %#v payload %q", ubn.Args, ubn.Payload)
	}
	broadcastNotification := []byte(`<SNM opcode="SNM" priority="1"/>`)
	aliceA.sendPayload("UUN", []string{"11", "alice@example.com", "1"}, broadcastNotification)
	aliceA.expect("UUN")
	broadcastUBN := aliceB.expect("UBN")
	if len(broadcastUBN.Args) != 2 || broadcastUBN.Args[0] != "alice@example.com;{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}" || broadcastUBN.Args[1] != "1" {
		t.Fatalf("unexpected untargeted endpoint UBN %#v", broadcastUBN.Args)
	}

	bobSB.conn.Close()
	endpointBYE := aliceSB.expect("BYE")
	if len(endpointBYE.Args) != 1 || endpointBYE.Args[0] != "bob@example.com;{cccccccc-cccc-cccc-cccc-cccccccccccc}" {
		t.Fatalf("unexpected endpoint BYE %#v", endpointBYE.Args)
	}
	bareBYE := aliceSB.expect("BYE")
	if len(bareBYE.Args) != 1 || bareBYE.Args[0] != "bob@example.com" {
		t.Fatalf("unexpected bare BYE %#v", bareBYE.Args)
	}
}

func TestMSNP16HiddenEndpointSynchronizesPrivateData(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	aliceA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer aliceA.conn.Close()
	aliceA.send("CHG", "5", "HDN", "2522660900:0")
	aliceA.expect("CHG")
	aliceB := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer aliceB.conn.Close()

	aliceA.sendPayload("UUX", []string{"6"}, []byte(`<PrivateEndpointData><EpName>HIDDEN-A</EpName><Idle>false</Idle><State>HDN</State></PrivateEndpointData>`))
	aliceA.expect("UUX")
	synchronized := ""
	for i := 0; i < 4; i++ {
		synchronized = string(aliceB.expect("UBX").Payload)
		if strings.Contains(synchronized, `<EpName>HIDDEN-A</EpName>`) {
			break
		}
	}
	if !strings.Contains(synchronized, `<EpName>HIDDEN-A</EpName>`) || !strings.Contains(synchronized, `<State>HDN</State>`) {
		t.Fatalf("hidden endpoint private data missing from UBX %s", synchronized)
	}
}

func TestMSNP16OldestEndpointSignoutRefreshesPresence(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	bobToken, bobSecret := rstTokenAndSecret(t, cfg, "bob@example.com", "secret")

	aliceA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", aliceToken, aliceSecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	aliceA.send("CHG", "5", "NLN", "111:1")
	aliceA.expect("CHG")
	aliceB := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", aliceToken, aliceSecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer aliceB.conn.Close()
	aliceB.send("CHG", "5", "BSY", "222:2")
	aliceB.expect("CHG")

	bob := loginMSNPSSO(t, cfg, "MSNP16", "bob@example.com", bobToken, bobSecret, "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}")
	defer bob.conn.Close()
	bob.send("CHG", "5", "NLN", "333:3")
	bob.expect("CHG")
	iln := bob.expect("ILN")
	if len(iln.Args) != 7 || iln.Args[1] != "NLN" || iln.Args[5] != "111:1" {
		t.Fatalf("unexpected initial endpoint presence %#v", iln.Args)
	}

	aliceA.conn.Close()
	updated := bob.expect("NLN")
	if len(updated.Args) != 6 || updated.Args[0] != "BSY" || updated.Args[4] != "222:2" {
		t.Fatalf("unexpected refreshed endpoint presence %#v", updated.Args)
	}
}

func TestMSNP16PartialEndpointLeaveDoesNotBareLegacyParticipant(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("carol@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	aliceToken, aliceSecret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	carolToken, carolSecret := rstTokenAndSecret(t, cfg, "carol@example.com", "secret")
	aliceGUIDA := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	aliceGUIDB := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"

	aliceA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", aliceToken, aliceSecret, aliceGUIDA)
	aliceA.send("CHG", "5", "NLN", "2522660900:0")
	aliceA.expect("CHG")
	aliceB := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", aliceToken, aliceSecret, aliceGUIDB)
	aliceB.send("CHG", "5", "NLN", "2522660900:0")
	aliceB.expect("CHG")
	carol := loginMSNPSSO(t, cfg, "MSNP15", "carol@example.com", carolToken, carolSecret, "")
	defer carol.conn.Close()
	carol.send("CHG", "5", "NLN", "1879048192")
	carol.expect("CHG")

	aliceA.send("XFR", "6", "SB")
	xfr := aliceA.expect("XFR")
	aliceASB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceASB.send("USR", "1", "alice@example.com;"+aliceGUIDA, xfr.Args[4])
	aliceASB.expect("USR")
	aliceASB.send("CAL", "2", "carol@example.com")
	aliceASB.expect("CAL")
	carolRNG := carol.expect("RNG")
	carolSB := dialTestClient(t, cfg.SwitchboardAddr)
	carolSB.send("ANS", "1", "carol@example.com", carolRNG.Args[3], carolRNG.Args[0])
	carolSB.expect("ANS")

	aliceASB.send("CAL", "3", "alice@example.com")
	aliceASB.expect("CAL")
	aliceASB.expect("JOI")
	aliceRNG := aliceB.expect("RNG")
	aliceBSB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceBSB.send("ANS", "1", "alice@example.com;"+aliceGUIDB, aliceRNG.Args[3], aliceRNG.Args[0])
	aliceBSB.expect("ANS")
	aliceASB.expect("JOI")
	carolSB.expect("JOI")

	aliceBSB.conn.Close()
	endpointBYE := aliceASB.expect("BYE")
	if len(endpointBYE.Args) != 1 || endpointBYE.Args[0] != "alice@example.com;{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}" {
		t.Fatalf("unexpected endpoint departure %#v", endpointBYE.Args)
	}

	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nstill here")
	aliceASB.sendPayload("MSG", []string{"4", "N"}, payload)
	frame := carolSB.expectAny()
	if frame.Command != "MSG" {
		t.Fatalf("legacy participant received %s before remaining endpoint message", frame.Command)
	}

	aliceASB.conn.Close()
	bye := carolSB.expect("BYE")
	if len(bye.Args) != 1 || bye.Args[0] != "alice@example.com" {
		t.Fatalf("unexpected final bare departure %#v", bye.Args)
	}
}

func TestMSNP16MPOPLoginSupersessionRules(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")

	legacy := loginMSNPSSO(t, cfg, "MSNP15", "alice@example.com", token, secret, "")
	endpointA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	legacyOut := legacy.expect("OUT")
	if len(legacyOut.Args) != 1 || legacyOut.Args[0] != "OTH" {
		t.Fatalf("unexpected legacy endpoint logout %#v", legacyOut.Args)
	}
	endpointB := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	endpointA.send("PNG")
	endpointA.expect("QNG")

	duplicateA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	duplicateOut := endpointA.expect("OUT")
	if len(duplicateOut.Args) != 1 || duplicateOut.Args[0] != "OTH" {
		t.Fatalf("unexpected duplicate endpoint logout %#v", duplicateOut.Args)
	}
	endpointB.send("PNG")
	endpointB.expect("QNG")

	legacyAgain := loginMSNPSSO(t, cfg, "MSNP15", "alice@example.com", token, secret, "")
	defer legacyAgain.conn.Close()
	for i, endpoint := range []*testClient{duplicateA, endpointB} {
		out := endpoint.expect("OUT")
		if len(out.Args) != 1 || out.Args[0] != "OTH" {
			t.Fatalf("unexpected MPOP endpoint %d logout %#v", i, out.Args)
		}
	}
}

func TestMSNP16MPOPAnnotationDisablesMultipleEndpoints(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetUserProperty("alice@example.com", "MSN.IM.MPOP", "0"); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")

	endpointA := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	profile := endpointA.expect("MSG")
	if !strings.Contains(string(profile.Payload), "MPOPEnabled: 0") {
		t.Fatalf("MPOP-disabled profile payload: %s", profile.Payload)
	}
	endpointB := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer endpointB.conn.Close()
	out := endpointA.expect("OUT")
	if len(out.Args) != 1 || out.Args[0] != "OTH" {
		t.Fatalf("MPOP-disabled first endpoint was not superseded %#v", out.Args)
	}
}

func TestMSNP16DuplicateEndpointIsSuperseded(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token, secret := rstTokenAndSecret(t, cfg, "alice@example.com", "secret")
	guid := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	first := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, guid)
	first.expect("MSG")
	first.expect("UBX")
	second := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, guid)
	defer second.conn.Close()
	out := first.expect("OUT")
	if len(out.Args) != 1 || out.Args[0] != "OTH" {
		t.Fatalf("unexpected duplicate endpoint logout %#v", out.Args)
	}
}

func TestMSNP12SwitchboardCapabilities(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP12", "alice@example.com", "secret")
	bob := loginMSNPTWN(t, cfg, "MSNP12", "bob@example.com", "secret")
	alice.send("CHG", "4", "NLN", "1073741824")
	alice.expect("CHG")
	bob.send("CHG", "4", "NLN", "1073791012")
	bob.expect("CHG")

	alice.send("XFR", "5", "SB")
	xfr := alice.expect("XFR")
	if len(xfr.Args) < 5 {
		t.Fatalf("unexpected XFR args %#v", xfr.Args)
	}
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "bob@example.com")
	aliceSB.expect("CAL")
	rng := bob.expect("RNG")
	if len(rng.Args) < 4 {
		t.Fatalf("unexpected RNG args %#v", rng.Args)
	}
	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	bobSB.send("ANS", "1", "bob@example.com", rng.Args[3], rng.Args[0])
	iro := bobSB.expect("IRO")
	if len(iro.Args) != 6 || iro.Args[5] != "1073741824" {
		t.Fatalf("unexpected MSNP12 IRO args %#v", iro.Args)
	}
	joi := aliceSB.expect("JOI")
	if len(joi.Args) != 3 || joi.Args[2] != "1073791012" {
		t.Fatalf("unexpected MSNP12 JOI args %#v", joi.Args)
	}
}

func TestParseRSTRequestPreservesPasswordWhitespace(t *testing.T) {
	body := []byte(`<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><wsse:Username xmlns:wsse="urn:test">alice@example.com</wsse:Username><wsse:Password xmlns:wsse="urn:test"> secret </wsse:Password><wsa:Address xmlns:wsa="urn:test">messengerclear.live.com</wsa:Address></S:Body></S:Envelope>`)
	email, password, domains, ok := parseRSTRequest(body)
	if !ok || email != "alice@example.com" || password != " secret " || len(domains) != 1 {
		t.Fatalf("unexpected parsed RST request %q %q %#v %v", email, password, domains, ok)
	}
}

func TestHiddenUUXDeliveredWhenVisibleAgain(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPTWN(t, cfg, "MSNP11", "alice@example.com", "secret")
	bob := loginMSNPTWN(t, cfg, "MSNP11", "bob@example.com", "secret")
	alice.send("CHG", "4", "NLN", "0")
	alice.expect("CHG")
	bob.send("CHG", "4", "NLN", "0")
	bob.expect("CHG")
	alice.send("CHG", "5", "HDN", "0")
	alice.expect("CHG")
	bob.expect("FLN")

	payload := []byte("<Data><PSM>hidden update</PSM><CurrentMedia></CurrentMedia></Data>")
	alice.sendPayload("UUX", []string{"6"}, payload)
	alice.expect("UUX")
	alice.send("CHG", "7", "NLN", "0")
	alice.expect("CHG")
	bob.expect("NLN")
	ubx := bob.expect("UBX")
	if string(ubx.Payload) != string(payload) {
		t.Fatalf("unexpected hidden UUX payload %q", ubx.Payload)
	}
}

func TestRSTAuthFailureIsSOAPBodyFault(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	body := strings.NewReader(`<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><wsse:Username xmlns:wsse="urn:test">alice@example.com</wsse:Username><wsse:Password xmlns:wsse="urn:test">wrong</wsse:Password></S:Body></S:Envelope>`)
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", body)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var envelope struct {
		Body struct {
			Fault struct {
				Code string `xml:"faultcode"`
			} `xml:"Fault"`
		} `xml:"Body"`
	}
	if err := xml.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(envelope.Body.Fault.Code, "FailedAuthentication") {
		t.Fatalf("unexpected SOAP fault %#v", envelope.Body.Fault)
	}
}

func TestLegacyServiceCommands(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SetUserProperty("bob@example.com", "MOB", "Y"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP11", "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVQ", "2", "0x0409", "winnt", "5.1", "i386", "MSMSGS", "7.0.0777", "msmsgs")
	cvq := dispatch.expect("CVQ")
	if len(cvq.Args) < 6 || cvq.Args[0] != "2" {
		t.Fatalf("unexpected CVQ response %#v", cvq.Args)
	}
	dispatch.conn.Close()

	bob := loginMSNPTWN(t, cfg, "MSNP11", "bob@example.com", "secret")
	defer bob.conn.Close()
	bob.expect("SBS")
	alice := loginMSNPTWN(t, cfg, "MSNP11", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.expect("SBS")
	bob.send("CHG", "3", "NLN", "1073791012")
	bob.expect("CHG")
	alice.send("CHG", "3", "NLN", "1073791012")
	alice.expect("CHG")

	alice.send("URL", "4", "COMPOSE", "bob@example.com")
	serviceURL := alice.expect("URL")
	if len(serviceURL.Args) != 4 || serviceURL.Args[0] != "4" || !strings.Contains(serviceURL.Args[1], "compose") || !strings.Contains(serviceURL.Args[2], "/ppsecure/md5auth.srf?lc=1033") {
		t.Fatalf("unexpected URL response %#v", serviceURL.Args)
	}
	alice.send("GSB", "5")
	gsb := alice.expect("SBS")
	if len(gsb.Args) != 2 || gsb.Args[0] != "5" || gsb.Args[1] != "null" {
		t.Fatalf("unexpected GSB response %#v", gsb.Args)
	}

	pagePayload := []byte(`<TEXT xml:space="preserve" enc="utf-8">hello &amp; &#x3A;</TEXT>`)
	alice.sendPayload("PGD", []string{"6", "bob@example.com", "1"}, pagePayload)
	incoming := bob.expect("IPG")
	if !strings.Contains(string(incoming.Payload), "hello &amp; :") || !strings.Contains(string(incoming.Payload), `name="alice@example.com"`) {
		t.Fatalf("unexpected incoming IPG payload %q", incoming.Payload)
	}
	ack := alice.expect("IPG")
	if !strings.Contains(string(ack.Payload), `<NOTIFICATION id="6"`) || !strings.Contains(string(ack.Payload), `<MSG pri="1" id="1"`) {
		t.Fatalf("unexpected PGD acknowledgement payload %q", ack.Payload)
	}
	if _, err := store.RemoveContact("bob@example.com", "AL", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "BL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	alice.sendPayload("PGD", []string{"11", "bob@example.com", "1"}, pagePayload)
	blockedAck := alice.expect("IPG")
	if !strings.Contains(string(blockedAck.Payload), `<MSG pri="1" id="413"`) {
		t.Fatalf("blocked PGD did not fail: %q", blockedAck.Payload)
	}
	if _, err := store.RemoveContact("bob@example.com", "BL", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	bob.send("IMS", "7", "OFF")
	ims := bob.expect("IMS")
	if len(ims.Args) != 3 || ims.Args[1] != "0" || ims.Args[2] != "OFF" {
		t.Fatalf("unexpected IMS response %#v", ims.Args)
	}
	alice.send("XFR", "8", "SB")
	xfr := alice.expect("XFR")
	if len(xfr.Args) < 5 {
		t.Fatalf("unexpected XFR response %#v", xfr.Args)
	}
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer aliceSB.conn.Close()
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "bob@example.com")
	cal := aliceSB.expect("217")
	if len(cal.Args) == 0 || cal.Args[0] != "2" {
		t.Fatalf("unexpected disabled IMS CAL response %#v", cal.Args)
	}
}

func TestMSNP13LoginPoliciesXFRAndProfile(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token := passportLoginToken(t, cfg, "alice@example.com", "secret")

	dispatch := dialTestClient(t, cfg.DispatchAddr)
	dispatch.send("VER", "1", "MSNP13", "CVR0")
	dispatch.expect("VER")
	dispatch.send("CVR", "2", "0x0409", "winnt", "5.1", "i386", "MSNMSGR", "8.0.0787", "msmsgs")
	cvr := dispatch.expect("CVR")
	if len(cvr.Args) < 3 || cvr.Args[1] != "8.0.0787" {
		t.Fatalf("unexpected MSNP13 CVR %#v", cvr.Args)
	}
	dispatch.send("USR", "3", "TWN", "I", "alice@example.com")
	xfr := dispatch.expect("XFR")
	if len(xfr.Args) != 5 || xfr.Args[1] != "NS" || xfr.Args[3] != "U" || xfr.Args[4] != "D" {
		t.Fatalf("unexpected MSNP13 XFR args %#v", xfr.Args)
	}
	dispatch.conn.Close()

	notification := dialTestClient(t, cfg.NotificationAddr)
	notification.send("VER", "1", "MSNP13", "CVR0")
	notification.expect("VER")
	notification.send("USR", "2", "TWN", "I", "alice@example.com")
	gcf := notification.expect("GCF")
	if len(gcf.Args) != 1 || gcf.Args[0] != "0" || !strings.Contains(string(gcf.Payload), `type="SHIELDS"`) || !strings.Contains(string(gcf.Payload), `type="ABCH"`) {
		t.Fatalf("unexpected MSNP13 GCF %#v payload %q", gcf.Args, gcf.Payload)
	}
	challenge := notification.expect("USR")
	if len(challenge.Args) < 4 || challenge.Args[1] != "TWN" || challenge.Args[2] != "S" {
		t.Fatalf("unexpected MSNP13 challenge %#v", challenge.Args)
	}
	notification.send("USR", "3", "TWN", "S", "t="+token)
	ok := notification.expect("USR")
	if len(ok.Args) < 5 || ok.Args[1] != "OK" {
		t.Fatalf("unexpected MSNP13 login response %#v", ok.Args)
	}
	profile := notification.expect("MSG")
	if !strings.Contains(string(profile.Payload), "MSPAuth: "+token) {
		t.Fatalf("MSNP13 profile missing MSPAuth credential %q", profile.Payload)
	}
	if !strings.Contains(string(profile.Payload), "ABCHMigrated: 1") || !strings.Contains(string(profile.Payload), "Nickname: Alice") {
		t.Fatalf("unexpected MSNP13 profile %q", profile.Payload)
	}

	notification.send("SYN", "4", "0", "0")
	notification.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, err := msnp.ReadMessage(notification.r); err != nil {
			break
		}
	}
}

func TestMSNP14PresenceNetworkIDsFQYAndXFR(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@test.org", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNPTWN(t, cfg, "MSNP14", "bob@example.com", "secret")
	bob.expect("SBS")
	bob.send("CHG", "4", "NLN", "1073791012")
	bob.expect("CHG")
	alice := loginMSNPTWN(t, cfg, "MSNP14", "alice@example.com", "secret")
	alice.expect("SBS")
	alice.send("CHG", "4", "NLN", "1073791012")
	alice.expect("CHG")
	alice.sendPayload("ADL", []string{"5"}, []byte(`<ml><d n="example.com"><c n="bob" l="3" t="1"/></d></ml>`))
	iln := alice.expect("ILN")
	alice.expect("ADL")
	if len(iln.Args) < 7 || iln.Args[1] != "NLN" || iln.Args[2] != "bob@example.com" || iln.Args[3] != "1" || iln.Args[4] != "Bob" || iln.Args[5] != "1073791012" {
		t.Fatalf("unexpected MSNP14 ILN args %#v", iln.Args)
	}

	uuxPayload := []byte("<Data><PSM>hello msnp14</PSM><CurrentMedia></CurrentMedia></Data>")
	bob.sendPayload("UUX", []string{"6"}, uuxPayload)
	bob.expect("UUX")
	ubx := alice.expect("UBX")
	if len(ubx.Args) != 2 || ubx.Args[0] != "bob@example.com" || ubx.Args[1] != "1" || string(ubx.Payload) != string(uuxPayload) {
		t.Fatalf("unexpected MSNP14 UBX args %#v payload %q", ubx.Args, ubx.Payload)
	}

	alice.sendPayload("FQY", []string{"6"}, []byte(`<ml><d n="example.com"><c n="bob"/></d></ml>`))
	fqy := alice.expect("FQY")
	if len(fqy.Args) != 1 || fqy.Args[0] != "6" || !strings.Contains(string(fqy.Payload), `<c n="bob" t="1" />`) {
		t.Fatalf("unexpected MSNP14 FQY args %#v payload %q", fqy.Args, fqy.Payload)
	}

	alice.sendPayload("FQY", []string{"61"}, []byte(`<ml><d n="example.com"><c n="alice"/><c n="bob"/></d><d n="test.org"><c n="carol"/></d></ml>`))
	multiFQY := alice.expect("FQY")
	if len(multiFQY.Args) != 1 || multiFQY.Args[0] != "61" || !strings.Contains(string(multiFQY.Payload), `<c n="alice" t="1" /><c n="bob" t="1" />`) || !strings.Contains(string(multiFQY.Payload), `<d n="test.org"><c n="carol" t="1" /></d>`) {
		t.Fatalf("unexpected multi-contact FQY response %#v payload %q", multiFQY.Args, multiFQY.Payload)
	}

	alice.send("XFR", "7", "SB")
	xfr := alice.expect("XFR")
	if len(xfr.Args) != 8 || xfr.Args[5] != "U" || xfr.Args[6] != "messenger.msn.com" || xfr.Args[7] != "1" {
		t.Fatalf("unexpected MSNP14 XFR args %#v", xfr.Args)
	}

	alice.sendPayload("UUM", []string{"8", "friend@yahoo.com", "32", "1"}, []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello"))
	uumError := alice.expect("217")
	if len(uumError.Args) != 1 || uumError.Args[0] != "8" {
		t.Fatalf("unexpected MSNP14 UUM error args %#v", uumError.Args)
	}

	bob.conn.Close()
	fln := alice.expect("FLN")
	if len(fln.Args) != 3 || fln.Args[0] != "bob@example.com" || fln.Args[1] != "1" || fln.Args[2] != "0" {
		t.Fatalf("unexpected MSNP14 FLN args %#v", fln.Args)
	}
}

func TestMSNP13ADLAndRML(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNPTWN(t, cfg, "MSNP13", "bob@example.com", "secret")
	bob.expect("SBS")
	bob.send("CHG", "4", "NLN", "1073791012")
	bob.expect("CHG")

	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")
	initialPayload := []byte(`<ml l="1"><d n="example.com"><c n="unknown" l="3" t="1"/></d></ml>`)
	alice.sendPayload("ADL", []string{"3"}, []byte(`<ml l="1"></ml>`))
	emptyInitial := alice.expect("ADL")
	if len(emptyInitial.Args) != 2 || emptyInitial.Args[1] != "OK" {
		t.Fatalf("unexpected empty initial ADL response %#v", emptyInitial.Args)
	}
	alice.sendPayload("ADL", []string{"4"}, initialPayload)
	initial := alice.expect("ADL")
	if len(initial.Args) != 2 || initial.Args[1] != "OK" {
		t.Fatalf("unexpected initial ADL response %#v", initial.Args)
	}
	if _, err := store.ContactFlags("alice@example.com", "unknown@example.com"); err != ErrContactMissing {
		t.Fatalf("initial ADL mutated the persistent list: %v", err)
	}

	addPayload := []byte(`<ml><d n="example.com"><c n="bob" l="3" t="1"/></d></ml>`)
	alice.sendPayload("ADL", []string{"5"}, addPayload)
	add := alice.expect("ADL")
	if len(add.Args) != 2 || add.Args[0] != "5" || add.Args[1] != "OK" {
		t.Fatalf("unexpected ADL response %#v", add.Args)
	}
	flags, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || !flags.Forward || !flags.Allow {
		t.Fatalf("ADL did not store list bits %#v: %v", flags, err)
	}

	servicePayload := []byte(`<ml><d n="example.com"><c n="alice" t="1"><s l="3" n="IM" /><s l="3" n="PE" /><s l="3" n="PD" /><s l="3" n="PF"/></c></d></ml>`)
	alice.sendPayload("ADL", []string{"55"}, servicePayload)
	service := alice.expect("ADL")
	if len(service.Args) != 2 || service.Args[0] != "55" || service.Args[1] != "OK" {
		t.Fatalf("unexpected service ADL response %#v", service.Args)
	}
	contactServicePayload := []byte(`<ml l="1"><d n="example.com"><c n="bob" t="1"><s l="3" n="IM" /><s l="3" n="PE" /><s l="3" n="PF"/></c></d></ml>`)
	alice.sendPayload("ADL", []string{"56"}, contactServicePayload)
	contactService := alice.expect("ADL")
	if len(contactService.Args) != 2 || contactService.Args[0] != "56" || contactService.Args[1] != "OK" {
		t.Fatalf("unexpected contact service ADL response %#v", contactService.Args)
	}
	unknownServicePayload := []byte(`<ml l="1"><d n="example.com"><c n="unknown" t="1"><s l="3" n="IM" /><s l="3" n="PE" /><s l="3" n="PD" /><s l="3" n="PF"/></c></d></ml>`)
	alice.sendPayload("ADL", []string{"57"}, unknownServicePayload)
	unknownService := alice.expect("ADL")
	if len(unknownService.Args) != 2 || unknownService.Args[0] != "57" || unknownService.Args[1] != "OK" {
		t.Fatalf("unexpected unknown-contact service ADL response %#v", unknownService.Args)
	}
	reverseADL := bob.expect("ADL")
	if len(reverseADL.Args) != 1 || reverseADL.Args[0] != "0" || !strings.Contains(string(reverseADL.Payload), `l="16"`) {
		t.Fatalf("unexpected pending ADL %#v payload %q", reverseADL.Args, reverseADL.Payload)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "bob@example.com", "Bob", group.ID); err != nil {
		t.Fatal(err)
	}

	removeAllowPayload := []byte(`<ml><d n="example.com"><c n="bob" l="2" t="1"/></d></ml>`)
	alice.sendPayload("RML", []string{"6"}, removeAllowPayload)
	removeAllow := alice.expect("RML")
	if len(removeAllow.Args) != 2 || removeAllow.Args[1] != "OK" {
		t.Fatalf("unexpected RML response %#v", removeAllow.Args)
	}
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || !flags.Forward || flags.Allow {
		t.Fatalf("RML did not clear AL %#v: %v", flags, err)
	}

	removeForwardPayload := []byte(`<ml><d n="example.com"><c n="bob" l="1" t="1"/></d></ml>`)
	alice.sendPayload("RML", []string{"7"}, removeForwardPayload)
	alice.expect("RML")
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || flags.Forward || flags.Deleted {
		t.Fatalf("RML did not preserve an active contact resource while clearing FL %#v: %v", flags, err)
	}
	groups, err := store.ContactGroups("alice@example.com", "bob@example.com")
	if err != nil || len(groups) != 1 || groups[0] != group.ID {
		t.Fatalf("RML discarded contact group membership %v: %v", groups, err)
	}
	reverseRML := bob.expect("RML")
	if len(reverseRML.Args) != 1 || reverseRML.Args[0] != "0" || !strings.Contains(string(reverseRML.Payload), `l="16"`) {
		t.Fatalf("unexpected pending RML %#v payload %q", reverseRML.Args, reverseRML.Payload)
	}
}

func TestMSNP13MembershipPayloadErrors(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")

	tests := []struct {
		trid    string
		payload string
		want    string
	}{
		{"4", `<ml></ml>`, "240"},
		{"5", `<ml><d n="example.com"><c n="bob" l="8" t="1"/></d></ml>`, "241"},
		{"6", `<ml><d n="example.com"><c n="bob" l="1" t="256"/></d></ml>`, "204"},
		{"7", `<ml><d><c n="bob" l="1" t="1"/></d></ml>`, "241"},
	}
	for _, test := range tests {
		alice.sendPayload("ADL", []string{test.trid}, []byte(test.payload))
		response := alice.expect(test.want)
		if len(response.Args) == 0 || response.Args[0] != test.trid {
			t.Fatalf("unexpected error response for %s: %#v", test.trid, response.Args)
		}
	}
}

func TestMSNP13ADLConflictingEntriesAreRejected(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")
	payload := []byte(`<ml><d n="example.com"><c n="bob" l="2" t="1"/><c n="bob" l="4" t="1"/></d></ml>`)
	alice.sendPayload("ADL", []string{"4"}, payload)
	response := alice.expect("219")
	if len(response.Args) == 0 || response.Args[0] != "4" {
		t.Fatalf("unexpected conflict response %#v", response.Args)
	}
	if _, err := store.ContactFlags("alice@example.com", "bob@example.com"); err != ErrContactMissing {
		t.Fatalf("conflicting batch partially mutated the contact: %v", err)
	}
}

func TestMSNP13UUNRelay(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	bob := loginMSNPTWN(t, cfg, "MSNP13", "bob@example.com", "secret")
	bob.expect("SBS")
	bob.send("CHG", "4", "NLN", "1073791012")
	bob.expect("CHG")

	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")
	payload := []byte(`<SNM opcode="SNM" csid="{2F39C0A4-BD46-A16C-78EF-4E2B52D62DFA}" priority="1"/>`)
	alice.sendPayload("UUN", []string{"4", "bob@example.com", "1"}, payload)
	response := alice.expect("UUN")
	if len(response.Args) != 2 || response.Args[0] != "4" || response.Args[1] != "OK" {
		t.Fatalf("unexpected UUN response %#v", response.Args)
	}
	ubn := bob.expect("UBN")
	if len(ubn.Args) != 2 || ubn.Args[0] != "alice@example.com" || ubn.Args[1] != "1" || string(ubn.Payload) != string(payload) {
		t.Fatalf("unexpected UBN %#v payload %q", ubn.Args, ubn.Payload)
	}
	alice.sendPayload("UUN", []string{"5", "bob@example.com", "4"}, []byte("goawyplzthxbye"))
	rejected := alice.expect("201")
	if len(rejected.Args) == 0 || rejected.Args[0] != "5" {
		t.Fatalf("unexpected remote endpoint-control rejection %#v", rejected.Args)
	}
}

func TestMSNP13UUNRejectsOlderOnlyRecipient(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	bob := loginMSNPTWN(t, cfg, "MSNP12", "bob@example.com", "secret")
	bob.expect("SBS")
	bob.send("CHG", "4", "NLN", "1073791012")
	bob.expect("CHG")

	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")
	alice.sendPayload("UUN", []string{"4", "bob@example.com", "1"}, []byte(`<SNM/>`))
	response := alice.expect("217")
	if len(response.Args) == 0 || response.Args[0] != "4" {
		t.Fatalf("unexpected older-recipient UUN response %#v", response.Args)
	}
}

func TestMSNP13CombinedRMLPreservesReverseRevision(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	bob := loginMSNPTWN(t, cfg, "MSNP9", "bob@example.com", "secret")
	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")

	alice.sendPayload("ADL", []string{"4"}, []byte(`<ml><d n="example.com"><c n="bob" l="3" t="1"/></d></ml>`))
	alice.expect("ADL")
	bob.expect("ADD")
	alice.sendPayload("RML", []string{"5"}, []byte(`<ml><d n="example.com"><c n="bob" l="3" t="1"/></d></ml>`))
	alice.expect("RML")
	removal := bob.expect("REM")
	if len(removal.Args) != 4 || removal.Args[1] != "RL" || removal.Args[2] == "0" || removal.Args[3] != "alice@example.com" {
		t.Fatalf("unexpected reverse REM args %#v", removal.Args)
	}
}

func TestPrivacyPresenceIncludesModernPresenceDetails(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "BL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	bob := loginMSNPTWN(t, cfg, "MSNP9", "bob@example.com", "secret")
	alice := loginMSNPTWN(t, cfg, "MSNP13", "alice@example.com", "secret")
	alice.expect("SBS")
	alice.send("CHG", "4", "NLN", "42", "<msnobj/>")
	alice.expect("CHG")
	alice.sendPayload("RML", []string{"5"}, []byte(`<ml><d n="example.com"><c n="bob" l="4" t="1"/></d></ml>`))
	alice.expect("RML")

	nln := bob.expect("NLN")
	if len(nln.Args) != 5 || nln.Args[0] != "NLN" || nln.Args[1] != "alice@example.com" || nln.Args[3] != "42" || nln.Args[4] != "<msnobj/>" {
		t.Fatalf("unexpected privacy NLN args %#v", nln.Args)
	}
}

func assertSOAPXMLWellFormed(t *testing.T, data []byte) {
	t.Helper()
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	for {
		_, err := decoder.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("malformed SOAP XML: %v\n%s", err, data)
		}
	}
}

func soapServiceRequest(t *testing.T, cfg Config, path, action, token, bodyXML string) *http.Response {
	t.Helper()
	return soapServiceRequestWithCookie(t, cfg, path, action, token, bodyXML, "")
}

func soapServiceRequestWithCookie(t *testing.T, cfg Config, path, action, token, bodyXML, mspAuthCookie string) *http.Response {
	t.Helper()
	body := `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header><ABApplicationHeader xmlns="http://www.msn.com/webservices/AddressBook"><ApplicationID>996CDE1E-AA53-4477-B943-2BE802EA6166</ApplicationID><IsMigration>false</IsMigration><PartnerScenario>Initial</PartnerScenario></ABApplicationHeader><ABAuthHeader xmlns="http://www.msn.com/webservices/AddressBook"><ManagedGroupRequest>false</ManagedGroupRequest><TicketToken>t=` + token + `&amp;p=</TicketToken></ABAuthHeader></soap:Header><soap:Body><` + action + ` xmlns="http://www.msn.com/webservices/AddressBook">` + bodyXML + `</` + action + `></soap:Body></soap:Envelope>`
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/xml")
	if mspAuthCookie != "" {
		request.AddCookie(&http.Cookie{Name: "MSPAuth", Value: mspAuthCookie})
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func rsiRequest(t *testing.T, cfg Config, action, token, bodyXML string) *http.Response {
	t.Helper()
	body := `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header><PassportCookie xmlns="http://www.hotmail.msn.com/ws/2004/09/oim/rsi"><t>` + xmlEscape(token+mspAuthTicketSuffix) + `</t><p></p></PassportCookie></soap:Header><soap:Body><` + action + ` xmlns="http://www.hotmail.msn.com/ws/2004/09/oim/rsi">` + bodyXML + `</` + action + `></soap:Body></soap:Envelope>`
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/rsi/rsi.asmx", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/xml")
	request.Header.Set("SOAPAction", "http://www.hotmail.msn.com/ws/2004/09/oim/rsi/"+action)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func oimStoreRequest(t *testing.T, cfg Config, action, token, appid, lockkey, sequenceNumber, content string) *http.Response {
	t.Helper()
	body := `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><From memberName="bob@example.com" friendlyName="` + xmlEscape(rfc2047("Bobby")) + `" xml:lang="en-us" proxy="MSNMSGR" xmlns="http://messenger.msn.com/ws/2004/09/oim/" msnpVer="MSNP14" buildVer="8.0.0787"/><To memberName="alice@example.com" xmlns="http://messenger.msn.com/ws/2004/09/oim/"/><Ticket passport="t=` + token + `&amp;p=" appid="` + xmlEscape(appid) + `" lockkey="` + xmlEscape(lockkey) + `" xmlns="http://messenger.msn.com/ws/2004/09/oim/"/><Sequence xmlns="http://schemas.xmlsoap.org/ws/2003/03/rm"><Identifier xmlns="http://schemas.xmlsoap.org/ws/2002/07/utility">http://messenger.msn.com</Identifier><MessageNumber>` + sequenceNumber + `</MessageNumber></Sequence></soap:Header><soap:Body><MessageType xmlns="http://messenger.msn.com/ws/2004/09/oim/">text</MessageType><Content xmlns="http://messenger.msn.com/ws/2004/09/oim/">` + xmlEscape(content) + `</Content></soap:Body></soap:Envelope>`
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/OimWS/oim.asmx", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/xml; charset=utf-8")
	request.Header.Set("SOAPAction", action)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func readRawResponseBody(t *testing.T, response *http.Response) []byte {
	t.Helper()
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func extractOIMLockKeyChallenge(t *testing.T, faultBody []byte) string {
	t.Helper()
	text := string(faultBody)
	start := strings.Index(text, "<LockKeyChallenge")
	if start < 0 {
		t.Fatalf("lock-key challenge missing from %s", text)
	}
	start += strings.Index(text[start:], ">") + 1
	end := strings.Index(text[start:], "</LockKeyChallenge>")
	if end < 0 {
		t.Fatalf("lock-key challenge terminator missing from %s", text)
	}
	challenge := text[start : start+end]
	if len(challenge) != 20 {
		t.Fatalf("unexpected lock-key challenge %q", challenge)
	}
	for _, c := range challenge {
		if c < '0' || c > '9' {
			t.Fatalf("non-numeric lock-key challenge %q", challenge)
		}
	}
	return challenge
}

func readResponseBody(t *testing.T, response *http.Response) []byte {
	t.Helper()
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("unexpected HTTP status %d: %s", response.StatusCode, data)
	}
	assertSOAPXMLWellFormed(t, data)
	return data
}

func TestOIMWSStoreOfflineMessage(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	tokens, _ := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	token := tokens[tokenDomainMessenger]
	appid := "PROD0112J1LW7%NB"
	runID := "{62554900-7F16-489B-8484-B2C49DA78FD6}"
	content := "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\nX-OIM-Message-Type: OfflineMessage\nX-OIM-Run-Id: " + runID + "\nX-OIM-Sequence-Num: 1\n\n" + base64.StdEncoding.EncodeToString([]byte("soap hello"))

	first := oimStoreRequest(t, cfg, "https://messenger.msn.com/ws/2004/09/oim/Store", token, appid, "", "1", content)
	if first.StatusCode != http.StatusInternalServerError {
		t.Fatalf("unexpected unauthenticated OimWS status %d", first.StatusCode)
	}
	faultBody := readRawResponseBody(t, first)
	assertSOAPXMLWellFormed(t, faultBody)
	faultText := string(faultBody)
	if !strings.Contains(faultText, "q0:AuthenticationFailed") || !strings.Contains(faultText, "TweenerChallenge") {
		t.Fatalf("unexpected OimWS authentication fault %s", faultText)
	}
	challenge := extractOIMLockKeyChallenge(t, faultBody)
	lockkey := solveMSNP11Challenge(appid, msnp6ChallengeKeys[appid], challenge)

	second := oimStoreRequest(t, cfg, "https://messenger.msn.com/ws/2004/09/oim/Store", token, appid, lockkey, "1", content)
	responseBody := readResponseBody(t, second)
	responseText := string(responseBody)
	for _, expected := range []string{"SequenceAcknowledgment", `Upper="1"`, `Lower="1"`, `StoreResponse xmlns="http://messenger.msn.com/ws/2004/09/oim/"`, "<PointsConsumed>0</PointsConsumed>"} {
		if !strings.Contains(responseText, expected) {
			t.Fatalf("OimWS response missing %s: %s", expected, responseText)
		}
	}
	messages, err := store.OfflineMessages("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 || messages[0].Body != "soap hello" || messages[0].SenderEmail != "bob@example.com" || messages[0].SenderName != "Bobby" || messages[0].RunID != strings.ToLower(strings.Trim(runID, "{}")) {
		t.Fatalf("unexpected stored OimWS messages %#v", messages)
	}

	content2 := strings.Replace(content, "X-OIM-Sequence-Num: 1", "X-OIM-Sequence-Num: 2", 1)
	firstStore2 := oimStoreRequest(t, cfg, "http://messenger.live.com/ws/2006/09/oim/Store2", token, appid, "", "2", content2)
	if firstStore2.StatusCode != http.StatusInternalServerError {
		t.Fatalf("unexpected Store2 challenge status %d", firstStore2.StatusCode)
	}
	store2Challenge := extractOIMLockKeyChallenge(t, readRawResponseBody(t, firstStore2))
	store2Lockkey := solveMSNP11Challenge(appid, msnp6ChallengeKeys[appid], store2Challenge)
	secondStore2 := oimStoreRequest(t, cfg, "http://messenger.live.com/ws/2006/09/oim/Store2", token, appid, store2Lockkey, "2", content2)
	store2Response := string(readResponseBody(t, secondStore2))
	if !strings.Contains(store2Response, `StoreResponse xmlns="http://messenger.live.com/ws/2006/09/oim/"`) || !strings.Contains(store2Response, `Upper="2"`) {
		t.Fatalf("unexpected Store2 response %s", store2Response)
	}
	messages, err = store.OfflineMessages("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 2 {
		t.Fatalf("Store2 message was not stored: %#v", messages)
	}
	sequences := make(map[int]bool)
	for _, message := range messages {
		sequences[message.Sequence] = true
		if message.Sequence == 2 && !strings.Contains(formatOfflineMessage(&message), "X-OIM-Sequence-Num: 2\r\n") {
			t.Fatalf("formatted OimWS message lost sequence number: %#v", message)
		}
	}
	if !sequences[1] || !sequences[2] {
		t.Fatalf("unexpected stored OimWS sequences %#v", messages)
	}
}

func TestMSNP18OfflineMessageRetrieval(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SetPrivacy("carol@example.com", "BLP", "BL"); err != nil {
		t.Fatal(err)
	}
	aliceTokens, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	aliceToken := aliceTokens[tokenDomainMessengerClear]
	aliceInboxToken := aliceTokens[tokenDomainMessenger]
	bobToken, bobSecret := rstTokenAndSecret(t, cfg, "bob@example.com", "secret")

	bob := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobToken, bobSecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	bob.expect("MSG")
	bob.expect("UBX")
	bob.send("CHG", "5", "NLN", "2788999228:48")
	bob.expect("CHG")
	offlinePayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nDest-Agent: client\r\n\r\noffline hello")
	bob.sendPayload("UUM", []string{"6", "carol@example.com", "1", "1"}, offlinePayload)
	if nak := bob.expect("217"); nak.Args[0] != "6" {
		t.Fatalf("unexpected blocked offline-message acknowledgement %#v", nak)
	}
	if messages, err := store.OfflineMessages("carol@example.com"); err != nil || len(messages) != 0 {
		t.Fatalf("blocked offline message was stored: %#v, %v", messages, err)
	}
	bob.sendPayload("UUM", []string{"7", "alice@example.com", "1", "1"}, offlinePayload)
	sentNotification := bob.expect("MSG")
	if !strings.Contains(string(sentNotification.Payload), "text/x-msmsgsoimnotification") {
		t.Fatalf("unexpected offline send notification %q", sentNotification.Payload)
	}
	bob.conn.Close()

	messages, err := store.OfflineMessages("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("expected one offline message, got %#v", messages)
	}
	messageID := messages[0].ID

	alice := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", aliceToken, aliceSecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer alice.conn.Close()
	alice.expect("MSG")
	alice.expect("UBX")
	alice.send("CHG", "5", "NLN", "2788999228:48")
	alice.expect("CHG")
	initial := alice.expect("MSG")
	initialText := string(initial.Payload)
	if !strings.Contains(initialText, "text/x-msmsgsinitialmdatanotification") || !strings.Contains(initialText, "<I>"+messageID+"</I>") || !strings.Contains(initialText, "<E>bob@example.com</E>") {
		t.Fatalf("unexpected initial offline metadata %q", initialText)
	}

	metadata := string(readResponseBody(t, rsiRequest(t, cfg, "GetMetadata", aliceInboxToken, "")))
	for _, want := range []string{"<MD>", "<I>" + messageID + "</I>", "<E>bob@example.com</E>", "<RS>0</RS>"} {
		if !strings.Contains(metadata, want) {
			t.Fatalf("GetMetadata missing %q:\n%s", want, metadata)
		}
	}

	messageBody := `<messageId>` + messageID + `</messageId><alsoMarkAsRead>true</alsoMarkAsRead>`
	messageText := string(readResponseBody(t, rsiRequest(t, cfg, "GetMessage", aliceInboxToken, messageBody)))
	encodedOfflineText := base64.StdEncoding.EncodeToString([]byte("offline hello"))
	for _, want := range []string{"GetMessageResponse", "X-OIM-Message-Type: OfflineMessage", encodedOfflineText} {
		if !strings.Contains(messageText, want) {
			t.Fatalf("GetMessage missing %q:\n%s", want, messageText)
		}
	}

	metadata = string(readResponseBody(t, rsiRequest(t, cfg, "GetMetadata", aliceInboxToken, "")))
	if !strings.Contains(metadata, "<RS>1</RS>") {
		t.Fatalf("GetMessage did not mark offline message read:\n%s", metadata)
	}
	readStateBody := `<messageId>` + messageID + `</messageId><readState>false</readState>`
	unreadResponse := string(readResponseBody(t, rsiRequest(t, cfg, "UpdateReadState", aliceInboxToken, readStateBody)))
	if !strings.Contains(unreadResponse, "UpdateReadStateResponse") {
		t.Fatalf("unexpected UpdateReadState response %s", unreadResponse)
	}
	metadata = string(readResponseBody(t, rsiRequest(t, cfg, "GetMetadata", aliceInboxToken, "")))
	if !strings.Contains(metadata, "<RS>0</RS>") {
		t.Fatalf("UpdateReadState did not mark offline message unread:\n%s", metadata)
	}

	deleteBody := `<messageIds><messageId>` + messageID + `</messageId></messageIds>`
	deleteResponse := string(readResponseBody(t, rsiRequest(t, cfg, "DeleteMessages", aliceInboxToken, deleteBody)))
	if !strings.Contains(deleteResponse, "DeleteMessagesResponse") {
		t.Fatalf("unexpected DeleteMessages response %s", deleteResponse)
	}
	deletion := alice.expect("MSG")
	if !strings.Contains(string(deletion.Payload), "text/x-msmsgsactivemailnotification") || !strings.Contains(string(deletion.Payload), "Message-Delta: 1") {
		t.Fatalf("unexpected deletion notification %q", deletion.Payload)
	}
	metadata = string(readResponseBody(t, rsiRequest(t, cfg, "GetMetadata", aliceInboxToken, "")))
	if strings.Contains(metadata, "<M>") {
		t.Fatalf("offline message remained after deletion:\n%s", metadata)
	}
}

func TestInitialMailDataNotificationIncludesEmptyMailbox(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	alice := loginMSNPTWN(t, cfg, "MSNP11", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.expect("MSG")
	alice.send("CHG", "4", "NLN", "0")
	alice.expect("CHG")
	initial := alice.expect("MSG")
	text := string(initial.Payload)
	for _, expected := range []string{"text/x-msmsgsinitialmdatanotification", "<MD><E><I>0</I><IU>0</IU><O>0</O><OU>0</OU></E>", "Inbox-URL: /cgi-bin/HoTMaiL", "Folders-URL: /cgi-bin/folders", "Post-URL: http://www.hotmail.com"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("empty initial mail notification missing %q: %q", expected, text)
		}
	}
}

func TestABFindAllReturnsContactsGroupsAndMe(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "bob@example.com", "Bob", group.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}

	response := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, `<abId>00000000-0000-0000-0000-000000000000</abId><abView>Full</abView><deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("ABFindAll status %d", response.StatusCode)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, data)
	text := string(data)
	for _, want := range []string{
		"ABFindAllResponse",
		"<name>Friends</name>",
		"<contactId>" + userUUID("bob@example.com") + "</contactId>",
		"<guid>" + group.GUID + "</guid>",
		"<contactType>Me</contactType>",
		"<ownerEmail>alice@example.com</ownerEmail>",
		"<Name>MSN.IM.BLP</Name><Value>1</Value>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("ABFindAll response missing %q:\n%s", want, text)
		}
	}

	if strings.Contains(text, "<name>Other Contacts</name>") {
		t.Fatalf("ABFindAll exposes the implicit default group as a SOAP group:\n%s", text)
	}

	cookieResponse := soapServiceRequestWithCookie(t, cfg, "/abservice/abservice.asmx", "ABFindAll", "", `<abId>00000000-0000-0000-0000-000000000000</abId>`, token+mspAuthTicketSuffix)
	defer cookieResponse.Body.Close()
	if cookieResponse.StatusCode != http.StatusOK {
		t.Fatalf("cookie-authenticated ABFindAll status %d", cookieResponse.StatusCode)
	}

	delta := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, `<abId>00000000-0000-0000-0000-000000000000</abId><deltasOnly>true</deltasOnly>`)
	defer delta.Body.Close()
	deltaBody, err := io.ReadAll(delta.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, deltaBody)
	if !strings.Contains(string(deltaBody), "<errorcode xmlns=\"http://www.msn.com/webservices/AddressBook\">FullSyncRequired</errorcode>") {
		t.Fatalf("delta request missing FullSyncRequired fault:\n%s", deltaBody)
	}

	ancient := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, `<abId>00000000-0000-0000-0000-000000000000</abId><deltasOnly>true</deltasOnly><lastChange>2000-01-01T00:00:00Z</lastChange>`))
	if !strings.Contains(ancient, "FullSyncRequired") {
		t.Fatalf("pre-migration delta missing FullSyncRequired fault:\n%s", ancient)
	}
	initial := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, `<abId>00000000-0000-0000-0000-000000000000</abId><deltasOnly>true</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`))
	if strings.Contains(initial, "FullSyncRequired") || !strings.Contains(initial, "<contactType>Me</contactType>") {
		t.Fatalf("initial delta did not fall back to full sync:\n%s", initial)
	}

	bad := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", "bad-token", `<abId>00000000-0000-0000-0000-000000000000</abId>`)
	defer bad.Body.Close()
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthenticated ABFindAll status %d", bad.StatusCode)
	}
}

func TestABFindContactsPagedIssuesCircleTicketForSHA(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "bob@example.com", "Bob", group.ID); err != nil {
		t.Fatal(err)
	}
	tokens, binarySecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	contactsToken := tokens[tokenDomainContacts]
	ssoToken := tokens[tokenDomainMessengerClear]

	response := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", contactsToken, `<abView>MessengerClient8</abView><extendedContent>AB AllGroups CircleResult</extendedContent>`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("ABFindContactsPaged status %d", response.StatusCode)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, data)
	text := string(data)
	for _, want := range []string{
		"ABFindContactsPagedResponse",
		"<Groups>",
		"<name>Friends</name>",
		"<contactId>" + userUUID("bob@example.com") + "</contactId>",
		"<CircleResult><CircleTicket>&lt;?xml",
		"<AddressBookType>Individual</AddressBookType>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("ABFindContactsPaged response missing %q:\n%s", want, text)
		}
	}
	meContact := ""
	for _, contactXML := range strings.Split(text, "<Contact>")[1:] {
		if strings.Contains(contactXML, "<contactType>Me</contactType>") {
			meContact = contactXML
			break
		}
	}
	if meContact == "" || strings.Count(meContact, "<IsPassportNameHidden>") != 1 || strings.Count(meContact, "<IsNotMobileVisible>") != 1 {
		t.Fatalf("ABFindContactsPaged Me contact has malformed duplicate identity fields:\n%s", text)
	}
	filtered := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", contactsToken, `<abView>MessengerClient8</abView><extendedContent>CircleResult</extendedContent>`)
	defer filtered.Body.Close()
	filteredData, err := io.ReadAll(filtered.Body)
	if err != nil {
		t.Fatal(err)
	}
	filteredText := string(filteredData)
	if strings.Contains(filteredText, "<Groups>") || strings.Contains(filteredText, "<Ab>") || !strings.Contains(filteredText, "<CircleResult>") {
		t.Fatalf("ABFindContactsPaged ignored extendedContent filtering:\n%s", filteredText)
	}

	root, err := parseXMLTree(data)
	if err != nil {
		t.Fatal(err)
	}
	ticketXML := xmlText(xmlFind(root, "CircleTicket"))
	if !strings.HasPrefix(ticketXML, `<?xml version="1.0" encoding="utf-16"?><SignedTicket`) {
		t.Fatalf("unexpected CircleTicket content %q", ticketXML)
	}

	notification := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", ssoToken, binarySecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer notification.conn.Close()
	notification.expect("MSG")
	notification.expect("UBX")

	notification.send("USR", "9", "SHA", "A", base64.StdEncoding.EncodeToString([]byte("not a signed ticket")))
	if failure := notification.expectAny(); failure.Command != "911" {
		t.Fatalf("invalid CircleTicket did not receive 911: %#v", failure)
	}
	notification.send("USR", "10", "SHA", "A", base64.StdEncoding.EncodeToString([]byte(ticketXML)))
	ok := notification.expect("USR")
	if len(ok.Args) != 5 || ok.Args[1] != "OK" || ok.Args[2] != "alice@example.com" || ok.Args[3] != "1" || ok.Args[4] != "0" {
		t.Fatalf("unexpected CircleTicket authentication response %#v", ok.Args)
	}
}

func TestFindMembershipReturnsPrivacyAndReverseLists(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "BL", "carol@example.com", "Carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("dave@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}

	response := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembership", token, `<serviceFilter><Types><ServiceType>Messenger</ServiceType></Types></serviceFilter><View>Full</View><deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("FindMembership status %d", response.StatusCode)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, data)
	text := string(data)
	checks := []struct{ role, email string }{
		{"Allow", "bob@example.com"},
		{"Block", "carol@example.com"},
		{"Reverse", "dave@example.com"},
	}
	for _, check := range checks {
		roleIndex := strings.Index(text, "<MemberRole>"+check.role+"</MemberRole>")
		emailIndex := strings.Index(text, "<PassportName>"+check.email+"</PassportName>")
		if roleIndex < 0 || emailIndex < roleIndex {
			t.Fatalf("FindMembership missing %s member %s:\n%s", check.role, check.email, text)
		}
	}
	if !strings.Contains(text, "<MembershipId>Pending/"+userUUID("dave@example.com")+"</MembershipId>") || !strings.Contains(text, "<State>Pending</State>") {
		t.Fatalf("FindMembership missing pending membership for dave:\n%s", text)
	}
	if !strings.Contains(text, "<CreatorPassportName>alice@example.com</CreatorPassportName>") {
		t.Fatalf("FindMembership missing owner namespace:\n%s", text)
	}
}

func membershipMemberSection(t *testing.T, text, role, email string) string {
	t.Helper()
	roleIndex := strings.Index(text, "<MemberRole>"+role+"</MemberRole>")
	if roleIndex < 0 {
		t.Fatalf("membership response missing role %s:\n%s", role, text)
	}
	roleEnd := strings.Index(text[roleIndex:], "</Membership>")
	if roleEnd < 0 {
		t.Fatalf("membership role %s is unterminated:\n%s", role, text)
	}
	roleText := text[roleIndex : roleIndex+roleEnd]
	memberIndex := strings.Index(roleText, "<MembershipId>"+role+"/"+userUUID(email)+"</MembershipId>")
	if memberIndex < 0 {
		return ""
	}
	memberEnd := strings.Index(roleText[memberIndex:], "</Member>")
	if memberEnd < 0 {
		t.Fatalf("membership member %s/%s is unterminated:\n%s", role, email, text)
	}
	return roleText[memberIndex : memberIndex+memberEnd]
}

func soapSectionLastChange(t *testing.T, text, section string) string {
	t.Helper()
	index := strings.Index(text, "<"+section+">")
	if index < 0 {
		t.Fatalf("SOAP response missing section %s:\n%s", section, text)
	}
	rest := text[index:]
	start := strings.Index(rest, "<lastChange>")
	if start < 0 {
		start = strings.Index(rest, "<LastChange>")
		if start < 0 {
			t.Fatalf("SOAP section %s missing last change:\n%s", section, text)
		}
		start += len("<LastChange>")
		end := strings.Index(rest[start:], "</LastChange>")
		if end < 0 {
			t.Fatalf("SOAP section %s has unterminated last change:\n%s", section, text)
		}
		return rest[start : start+end]
	}
	start += len("<lastChange>")
	end := strings.Index(rest[start:], "</lastChange>")
	if end < 0 {
		t.Fatalf("SOAP section %s has unterminated last change:\n%s", section, text)
	}
	return rest[start : start+end]
}

func readSOAPText(t *testing.T, response *http.Response) string {
	t.Helper()
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, data)
	return string(data)
}

func TestAddressBookDeltaSync(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}

	pagedBody := `<abView>MessengerClient8</abView><extendedContent>AB AllGroups</extendedContent><filterOptions><DeltasOnly>false</DeltasOnly><LastChanged>0001-01-01T00:00:00</LastChanged></filterOptions>`
	full := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, pagedBody))
	if !strings.Contains(full, "<contactId>"+userUUID("bob@example.com")+"</contactId>") || !strings.Contains(full, "<name>Friends</name>") {
		t.Fatalf("full paged sync missing baseline objects:\n%s", full)
	}
	baseline := soapSectionLastChange(t, full, "Ab")

	deltaBody := `<abView>MessengerClient8</abView><extendedContent>AB AllGroups</extendedContent><filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + xmlEscape(baseline) + `</LastChanged></filterOptions>`
	unchanged := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, deltaBody))
	if strings.Contains(unchanged, "<contactId>"+userUUID("bob@example.com")+"</contactId>") || strings.Contains(unchanged, "<name>Friends</name>") {
		t.Fatalf("unchanged delta returned stale contact or group:\n%s", unchanged)
	}
	if !strings.Contains(unchanged, "<contactType>Me</contactType>") {
		t.Fatalf("delta response missing Me contact:\n%s", unchanged)
	}
	baseline = soapSectionLastChange(t, unchanged, "Ab")

	if _, err := store.AddContact("bob@example.com", "FL", "carol@example.com", "Carol"); err != nil {
		t.Fatal(err)
	}
	unchanged = readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, deltaBody))
	if nextBaseline := soapSectionLastChange(t, unchanged, "Ab"); nextBaseline != baseline {
		t.Fatalf("unrelated account activity advanced Alice cursor from %q to %q", baseline, nextBaseline)
	}

	if _, err := store.AddContact("alice@example.com", "FL", "carol@example.com", "Carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveGroup("alice@example.com", group.ID); err != nil {
		t.Fatal(err)
	}
	deltaBody = `<abView>MessengerClient8</abView><extendedContent>AB AllGroups</extendedContent><filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + xmlEscape(baseline) + `</LastChanged></filterOptions>`
	changed := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, deltaBody))
	if !strings.Contains(changed, "<contactId>"+userUUID("carol@example.com")+"</contactId>") || strings.Contains(changed, "<contactId>"+userUUID("bob@example.com")+"</contactId>") {
		t.Fatalf("delta did not select only the changed contact:\n%s", changed)
	}
	groupIndex := strings.Index(changed, "<groupId>"+group.GUID+"</groupId>")
	deletedIndex := strings.Index(changed, "<fDeleted>true</fDeleted>")
	if groupIndex < 0 || deletedIndex < groupIndex {
		t.Fatalf("delta did not return deleted group tombstone:\n%s", changed)
	}
	baseline = soapSectionLastChange(t, changed, "Ab")

	if _, err := store.RemoveContact("alice@example.com", "FL", "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteContactResource("alice@example.com", "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	deltaBody = `<abView>MessengerClient8</abView><extendedContent>AB AllGroups</extendedContent><filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + xmlEscape(baseline) + `</LastChanged></filterOptions>`
	deletedContact := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, deltaBody))
	contactIndex := strings.Index(deletedContact, "<contactId>"+userUUID("carol@example.com")+"</contactId>")
	contactDeletedIndex := strings.Index(deletedContact, "<fDeleted>true</fDeleted>")
	if contactIndex < 0 || contactDeletedIndex < contactIndex {
		t.Fatalf("delta did not return deleted contact tombstone:\n%s", deletedContact)
	}
	baseline = soapSectionLastChange(t, deletedContact, "Ab")

	legacyBody := `<abId>00000000-0000-0000-0000-000000000000</abId><abView>Full</abView><deltasOnly>true</deltasOnly><lastChange>` + xmlEscape(baseline) + `</lastChange>`
	legacy := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, legacyBody))
	if strings.Contains(legacy, "<contactId>"+userUUID("carol@example.com")+"</contactId>") {
		t.Fatalf("legacy delta returned contact already included in prior watermark:\n%s", legacy)
	}
}

func TestAddressBookDeltaSyncCircleTombstone(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	circle, err := store.CreateCircle("bob@example.com", "Circle One", "Bob", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddCircleMember(circle.ID, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circle.ID, "bob@example.com", "alice@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptCircleInvite(circle.ID, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}

	circleContactID := "<contactId>" + circleGUID(circle.ID) + "</contactId>"
	pagedBody := `<abView>MessengerClient8</abView><extendedContent>AB</extendedContent><filterOptions><DeltasOnly>false</DeltasOnly><LastChanged>0001-01-01T00:00:00</LastChanged></filterOptions>`
	full := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, pagedBody))
	if !strings.Contains(full, circleContactID) {
		t.Fatalf("full sync missing active circle contact:\n%s", full)
	}
	baseline := soapSectionLastChange(t, full, "Ab")
	if err := store.LeaveCircle(circle.ID, "alice@example.com"); err != nil {
		t.Fatal(err)
	}

	deltaBody := `<abView>MessengerClient8</abView><extendedContent>AB</extendedContent><filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + xmlEscape(baseline) + `</LastChanged></filterOptions>`
	delta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, deltaBody))
	contactIndex := strings.Index(delta, circleContactID)
	deletedIndex := strings.Index(delta, "<fDeleted>true</fDeleted>")
	if contactIndex < 0 || deletedIndex < contactIndex {
		t.Fatalf("delta missing departed circle tombstone:\n%s", delta)
	}
}

func TestFindMembershipDeltaSync(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
		{"erin@example.com", "Erin"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("dave@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("erin@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}

	membershipBody := `<serviceFilter><Types><ServiceType>Messenger</ServiceType></Types></serviceFilter><View>Full</View><deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`
	full := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembership", token, membershipBody))
	if !strings.Contains(full, "<MemberRole>Allow</MemberRole>") || !strings.Contains(full, "dave@example.com") {
		t.Fatalf("full membership sync missing baseline members:\n%s", full)
	}
	if pendingDave := membershipMemberSection(t, full, "Pending", "dave@example.com"); !strings.Contains(pendingDave, "<State>Pending</State>") {
		t.Fatalf("full membership sync does not expose dave as pending:\n%s", full)
	}
	if reverseDave := membershipMemberSection(t, full, "Reverse", "dave@example.com"); reverseDave != "" {
		t.Fatalf("full membership sync exposes an unhandled invitation as reverse:\n%s", full)
	}
	baseline := soapSectionLastChange(t, full, "OwnerNamespace")

	if _, err := store.ClearPendingMembership("alice@example.com", "erin@example.com", true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveContact("alice@example.com", "AL", "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveContact("dave@example.com", "FL", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("carol@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	deltaBody := `<serviceFilter><Types><ServiceType>Messenger</ServiceType></Types></serviceFilter><View>Full</View><deltasOnly>true</deltasOnly><lastChange>` + xmlEscape(baseline) + `</lastChange>`
	delta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembership", token, deltaBody))
	for _, want := range []string{
		"<MemberRole>Allow</MemberRole>",
		"<PassportName>bob@example.com</PassportName>",
		"<PassportName>dave@example.com</PassportName>",
		"<PassportName>carol@example.com</PassportName>",
		"<MembershipIsComplete>false</MembershipIsComplete>",
	} {
		if !strings.Contains(delta, want) {
			t.Fatalf("membership delta missing %q:\n%s", want, delta)
		}
	}
	if !strings.Contains(delta, "<MemberRole>Reverse</MemberRole>") {
		t.Fatalf("membership delta missing reverse role:\n%s", delta)
	}
	pendingDave := membershipMemberSection(t, delta, "Pending", "dave@example.com")
	if !strings.Contains(pendingDave, "<Deleted>true</Deleted>") {
		t.Fatalf("membership delta missing pending withdrawal tombstone:\n%s", delta)
	}
	pendingCarol := membershipMemberSection(t, delta, "Pending", "carol@example.com")
	if !strings.Contains(pendingCarol, "<State>Pending</State>") || !strings.Contains(pendingCarol, "<Deleted>false</Deleted>") {
		t.Fatalf("membership delta missing new pending invitation:\n%s", delta)
	}
	if reverseDave := membershipMemberSection(t, delta, "Reverse", "dave@example.com"); reverseDave != "" {
		t.Fatalf("membership delta reports an unhandled invitation as reverse:\n%s", delta)
	}
	if reverseCarol := membershipMemberSection(t, delta, "Reverse", "carol@example.com"); reverseCarol != "" {
		t.Fatalf("membership delta reports a new unhandled invitation as reverse:\n%s", delta)
	}
	reverseErin := membershipMemberSection(t, delta, "Reverse", "erin@example.com")
	if !strings.Contains(reverseErin, "<State>Accepted</State>") || !strings.Contains(reverseErin, "<Deleted>false</Deleted>") {
		t.Fatalf("membership delta missing accepted reverse membership:\n%s", delta)
	}
}

func TestSOAPReverseMembershipSendsABNotification(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	bob := loginMSNPTWN(t, cfg, "MSNP13", "bob@example.com", "secret")
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	createContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "CreateContact", token, `<contactHandle><Email>bob@example.com</Email></contactHandle>`)
	defer createContact.Body.Close()
	if createContact.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(createContact.Body)
		t.Fatalf("CreateContact status %d response %s", createContact.StatusCode, body)
	}
	manageConnection := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ManageWLConnection", token, `<contactId>`+userUUID("bob@example.com")+`</contactId><connection>true</connection><presence>true</presence><action>1</action><relationshipType>1</relationshipType><relationshipRole>0</relationshipRole>`)
	defer manageConnection.Body.Close()
	if manageConnection.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(manageConnection.Body)
		t.Fatalf("ManageWLConnection status %d response %s", manageConnection.StatusCode, body)
	}
	bob.expect("ADL")
	notification := bob.expect("NOT")
	payload := string(notification.Payload)
	if !strings.Contains(payload, "<TO pid=") || !strings.Contains(payload, `name="bob@example.com"`) || !strings.Contains(payload, "&lt;Service&gt;ABCHInternal&lt;/Service&gt;") || !strings.Contains(payload, "&lt;CID&gt;"+deterministicCID("bob@example.com")+"&lt;/CID&gt;") || !strings.Contains(payload, "&lt;HasNewItem&gt;false&lt;/HasNewItem&gt;") {
		t.Fatalf("unexpected address-book notification payload %q", payload)
	}
	assertSOAPXMLWellFormed(t, notification.Payload)
}

func TestSOAPContactAndGroupMutations(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
		{"erin@example.com", "Erin"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	abID := `<abId>00000000-0000-0000-0000-000000000000</abId>`

	createContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "CreateContact", token, `<contactHandle><Email>erin@example.com</Email><Cid>0</Cid><Puid>0</Puid><CircleId>00000000-0000-0000-0000-000000000000</CircleId></contactHandle>`)
	defer createContact.Body.Close()
	createContactBody, err := io.ReadAll(createContact.Body)
	if err != nil {
		t.Fatal(err)
	}
	if createContact.StatusCode != http.StatusOK || !strings.Contains(string(createContactBody), "<contactId>"+userUUID("erin@example.com")+"</contactId>") {
		t.Fatalf("CreateContact status %d response %s", createContact.StatusCode, createContactBody)
	}
	flags, err := store.ContactFlags("alice@example.com", "erin@example.com")
	if err != nil || flags.Forward || flags.Deleted {
		t.Fatalf("created contact is not an independent active resource: %#v %v", flags, err)
	}
	manageConnection := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ManageWLConnection", token, `<contactId>`+userUUID("erin@example.com")+`</contactId><connection>true</connection><presence>true</presence><action>1</action><relationshipType>1</relationshipType><relationshipRole>0</relationshipRole>`)
	defer manageConnection.Body.Close()
	if manageConnection.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(manageConnection.Body)
		t.Fatalf("individual ManageWLConnection status %d response %s", manageConnection.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "erin@example.com")
	if err != nil || !flags.Forward {
		t.Fatalf("ManageWLConnection did not add forward membership: %#v %v", flags, err)
	}
	independentSync := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID+`<deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`))
	erinIndex := strings.Index(independentSync, "<contactId>"+userUUID("erin@example.com")+"</contactId>")
	if erinIndex < 0 {
		t.Fatalf("full sync omitted an active independent contact:\n%s", independentSync)
	}
	erinEnd := strings.Index(independentSync[erinIndex:], "</Contact>")
	if erinEnd < 0 || strings.Contains(independentSync[erinIndex:erinIndex+erinEnd], "<fDeleted>true</fDeleted>") {
		t.Fatalf("full sync tombstoned an active independent contact:\n%s", independentSync)
	}
	removeConnection := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ManageWLConnection", token, `<contactId>`+userUUID("erin@example.com")+`</contactId><connection>true</connection><presence>true</presence><action>2</action><relationshipType>1</relationshipType><relationshipRole>0</relationshipRole>`)
	defer removeConnection.Body.Close()
	if removeConnection.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(removeConnection.Body)
		t.Fatalf("individual ManageWLConnection removal status %d response %s", removeConnection.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "erin@example.com")
	if err != nil || flags.Forward || flags.Deleted {
		t.Fatalf("connection removal tombstoned the contact resource: %#v %v", flags, err)
	}

	addContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactAdd", token, abID+`<contacts><Contact><contactInfo><passportName>bob@example.com</passportName><isMessengerUser>true</isMessengerUser><contactType>LivePending</contactType></contactInfo></Contact></contacts><options><EnableAllowListManagement>true</EnableAllowListManagement></options>`)
	defer addContact.Body.Close()
	addContactBody, err := io.ReadAll(addContact.Body)
	if err != nil {
		t.Fatal(err)
	}
	if addContact.StatusCode != http.StatusOK || !strings.Contains(string(addContactBody), "<guid>"+userUUID("bob@example.com")+"</guid>") {
		t.Fatalf("ABContactAdd status %d response %s", addContact.StatusCode, addContactBody)
	}
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || !flags.Forward {
		t.Fatalf("contact was not added forward: %#v %v", flags, err)
	}

	addGroup := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupAdd", token, abID+`<groupInfo><GroupInfo><name>Friends</name><IsFavorite>true</IsFavorite></GroupInfo></groupInfo>`)
	defer addGroup.Body.Close()
	addGroupBody, err := io.ReadAll(addGroup.Body)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := store.Groups("alice@example.com")
	if err != nil || len(groups) != 2 {
		t.Fatalf("groups after ABGroupAdd: %#v %v", groups, err)
	}
	var addedGroup Group
	for _, group := range groups {
		if group.Name == "Friends" {
			addedGroup = group
		}
	}
	if addedGroup.ID == 0 || !addedGroup.IsFavorite {
		t.Fatalf("added favorite group missing: %#v", groups)
	}
	groupGUID := addedGroup.GUID
	if addGroup.StatusCode != http.StatusOK || !strings.Contains(string(addGroupBody), "<guid>"+groupGUID+"</guid>") {
		t.Fatalf("ABGroupAdd status %d response %s", addGroup.StatusCode, addGroupBody)
	}
	findGroups := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID+`<deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`))
	if !strings.Contains(findGroups, "<IsFavorite>true</IsFavorite>") {
		t.Fatalf("ABFindAll omitted favorite group flag:\n%s", findGroups)
	}

	standaloneGroupAdd := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupContactAdd", token, abID+`<groupFilter><groupIds><guid>`+groupGUID+`</guid></groupIds></groupFilter><contacts><Contact><contactId>`+userUUID("erin@example.com")+`</contactId></Contact></contacts>`)
	defer standaloneGroupAdd.Body.Close()
	if standaloneGroupAdd.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(standaloneGroupAdd.Body)
		t.Fatalf("standalone ABGroupContactAdd status %d response %s", standaloneGroupAdd.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "erin@example.com")
	if err != nil || flags.Forward || flags.Deleted {
		t.Fatalf("grouping a standalone contact changed its connection or resource state: %#v %v", flags, err)
	}
	erinGroups, err := store.ContactGroups("alice@example.com", "erin@example.com")
	if err != nil || len(erinGroups) != 1 || erinGroups[0] != addedGroup.ID {
		t.Fatalf("standalone contact was not grouped: %#v %v", erinGroups, err)
	}

	groupContactAdd := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupContactAdd", token, abID+`<groupFilter><groupIds><guid>`+groupGUID+`</guid></groupIds></groupFilter><contacts><Contact><contactId>`+userUUID("bob@example.com")+`</contactId></Contact><Contact><contactInfo><passportName>carol@example.com</passportName><isMessengerUser>true</isMessengerUser><contactType>LivePending</contactType></contactInfo></Contact></contacts>`)
	defer groupContactAdd.Body.Close()
	if groupContactAdd.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(groupContactAdd.Body)
		t.Fatalf("ABGroupContactAdd status %d response %s", groupContactAdd.StatusCode, body)
	}
	for _, email := range []string{"bob@example.com", "carol@example.com"} {
		contactGroups, err := store.ContactGroups("alice@example.com", email)
		if err != nil || len(contactGroups) != 1 || contactGroups[0] != addedGroup.ID {
			t.Fatalf("contact groups after add for %s: %#v %v", email, contactGroups, err)
		}
	}

	unwrappedGroupContactAdd := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupContactAdd", token, abID+`<groupFilter><groupIds><guid>`+groupGUID+`</guid></groupIds></groupFilter><contactInfo><passportName>dave@example.com</passportName><isMessengerUser>true</isMessengerUser><contactType>LivePending</contactType></contactInfo>`)
	defer unwrappedGroupContactAdd.Body.Close()
	if unwrappedGroupContactAdd.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(unwrappedGroupContactAdd.Body)
		t.Fatalf("unwrapped ABGroupContactAdd status %d response %s", unwrappedGroupContactAdd.StatusCode, body)
	}

	emptyGroupContactAdd := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupContactAdd", token, abID+`<groupFilter><groupIds><guid>`+groupGUID+`</guid></groupIds></groupFilter><contacts></contacts><contactId></contactId>`)
	defer emptyGroupContactAdd.Body.Close()
	if emptyGroupContactAdd.StatusCode != http.StatusInternalServerError {
		body, _ := io.ReadAll(emptyGroupContactAdd.Body)
		t.Fatalf("empty ABGroupContactAdd status %d response %s", emptyGroupContactAdd.StatusCode, body)
	}
	contactGroups, err := store.ContactGroups("alice@example.com", "dave@example.com")
	if err != nil || len(contactGroups) != 1 || contactGroups[0] != addedGroup.ID {
		t.Fatalf("contact groups after unwrapped add: %#v %v", contactGroups, err)
	}

	updateContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactUpdate", token, abID+`<contacts><Contact><contactId>`+userUUID("bob@example.com")+`</contactId><contactInfo><quickName>Bobby</quickName></contactInfo><propertiesChanged>ContactQuickName</propertiesChanged></Contact></contacts>`)
	defer updateContact.Body.Close()
	if updateContact.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(updateContact.Body)
		t.Fatalf("ABContactUpdate status %d response %s", updateContact.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || flags.DisplayName != "Bobby" {
		t.Fatalf("contact nickname after update: %#v %v", flags, err)
	}

	updateSelf := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactUpdate", token, abID+`<contacts><Contact><contactId>`+userUUID("alice@example.com")+`</contactId><contactInfo><annotations><Annotation><Name>MSN.IM.GTC</Name><Value>2</Value></Annotation><Annotation><Name>MSN.IM.BLP</Name><Value>2</Value></Annotation></annotations></contactInfo><propertiesChanged>Annotation</propertiesChanged></Contact></contacts>`)
	defer updateSelf.Body.Close()
	if updateSelf.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(updateSelf.Body)
		t.Fatalf("self ABContactUpdate status %d response %s", updateSelf.StatusCode, body)
	}
	privacyUser, err := store.GetUser("alice@example.com")
	if err != nil || privacyUser.GTC != "N" || privacyUser.BLP != "BL" {
		t.Fatalf("privacy after self update: %#v %v", privacyUser, err)
	}

	updateGroup := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupUpdate", token, abID+`<groups><Group><groupId>`+groupGUID+`</groupId><groupInfo><name>Close Friends</name><IsFavorite>false</IsFavorite></groupInfo><propertiesChanged>GroupName</propertiesChanged></Group></groups>`)
	defer updateGroup.Body.Close()
	if updateGroup.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(updateGroup.Body)
		t.Fatalf("ABGroupUpdate status %d response %s", updateGroup.StatusCode, body)
	}
	groups, err = store.Groups("alice@example.com")
	if err != nil || len(groups) != 2 {
		t.Fatalf("group after rename: %#v %v", groups, err)
	}
	renamed := false
	stillFavorite := false
	for _, group := range groups {
		renamed = renamed || group.Name == "Close Friends"
		stillFavorite = stillFavorite || group.IsFavorite
	}
	if !renamed || stillFavorite {
		t.Fatalf("group after rename and favorite update: %#v", groups)
	}

	groupContactDelete := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupContactDelete", token, abID+`<groupFilter><groupIds><guid>`+groupGUID+`</guid></groupIds></groupFilter><contacts><Contact><contactId>`+userUUID("bob@example.com")+`</contactId></Contact><Contact><contactId>`+userUUID("carol@example.com")+`</contactId></Contact><Contact><contactId>`+userUUID("dave@example.com")+`</contactId><contactInfo><quickName>Davey</quickName></contactInfo></Contact></contacts>`)
	defer groupContactDelete.Body.Close()
	if groupContactDelete.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(groupContactDelete.Body)
		t.Fatalf("ABGroupContactDelete status %d response %s", groupContactDelete.StatusCode, body)
	}
	for _, email := range []string{"bob@example.com", "carol@example.com", "dave@example.com"} {
		contactGroups, err := store.ContactGroups("alice@example.com", email)
		if err != nil || len(contactGroups) != 0 {
			t.Fatalf("contact groups after delete for %s: %#v %v", email, contactGroups, err)
		}
	}
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || !flags.Forward {
		t.Fatalf("ungrouped connected contact lost forward membership: %#v %v", flags, err)
	}
	flags, err = store.ContactFlags("alice@example.com", "carol@example.com")
	if err != nil || flags.Forward || flags.Deleted {
		t.Fatalf("ungrouped resource-only contact has incorrect state: %#v %v", flags, err)
	}
	abAdd := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABAdd", token, `<abInfo><name/><ownerPuid>0</ownerPuid><ownerEmail>alice@example.com</ownerEmail><fDefault>true</fDefault></abInfo>`)
	defer abAdd.Body.Close()
	abAddBody, err := io.ReadAll(abAdd.Body)
	if err != nil {
		t.Fatal(err)
	}
	if abAdd.StatusCode != http.StatusOK || !strings.Contains(string(abAddBody), "<ABAddResult>00000000-0000-0000-0000-000000000000</ABAddResult>") {
		t.Fatalf("ABAdd status %d response %s", abAdd.StatusCode, abAddBody)
	}

	abFind := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFind", token, `<ownerPuid>0</ownerPuid>`)
	defer abFind.Body.Close()
	abFindBody, err := io.ReadAll(abFind.Body)
	if err != nil {
		t.Fatal(err)
	}
	if abFind.StatusCode != http.StatusOK || !strings.Contains(string(abFindBody), "<ABFindResult>") || !strings.Contains(string(abFindBody), "<ownerEmail>alice@example.com</ownerEmail>") {
		t.Fatalf("ABFind status %d response %s", abFind.StatusCode, abFindBody)
	}
	abUpdate := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABUpdate", token, `<ab><abId>00000000-0000-0000-0000-000000000000</abId><abInfo><name>My Address Book</name><ownerPuid>0</ownerPuid><ownerEmail>alice@example.com</ownerEmail><fDefault>true</fDefault><IsBot>false</IsBot></abInfo><propertiesChanged>Name </propertiesChanged></ab>`)
	defer abUpdate.Body.Close()
	if abUpdate.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(abUpdate.Body)
		t.Fatalf("ABUpdate status %d response %s", abUpdate.StatusCode, body)
	}

	if _, err := store.AddContact("alice@example.com", "AL", "dave@example.com", "Dave"); err != nil {
		t.Fatal(err)
	}
	breakConnection := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "BreakConnection", token, `<contactId>`+userUUID("dave@example.com")+`</contactId><deleteContact>true</deleteContact><blockContact>true</blockContact>`)
	defer breakConnection.Body.Close()
	if breakConnection.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(breakConnection.Body)
		t.Fatalf("contact BreakConnection status %d response %s", breakConnection.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "dave@example.com")
	if err != nil || flags.Forward || flags.Allow || !flags.Block {
		t.Fatalf("contact after break connection: %#v %v", flags, err)
	}

	deleteContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactDelete", token, abID+`<contacts><Contact><contactId>`+userUUID("bob@example.com")+`</contactId></Contact></contacts>`)
	defer deleteContact.Body.Close()
	if deleteContact.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteContact.Body)
		t.Fatalf("ABContactDelete status %d response %s", deleteContact.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "bob@example.com")
	if err == nil && flags.Forward {
		t.Fatalf("contact after delete: %#v %v", flags, err)
	}

	deleteGroup := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABGroupDelete", token, abID+`<groupFilter><groupIds><guid>`+groupGUID+`</guid></groupIds></groupFilter>`)
	defer deleteGroup.Body.Close()
	if deleteGroup.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteGroup.Body)
		t.Fatalf("ABGroupDelete status %d response %s", deleteGroup.StatusCode, body)
	}
	groups, err = store.Groups("alice@example.com")
	if err != nil || len(groups) != 1 || groups[0].ID != 0 {
		t.Fatalf("groups after delete: %#v %v", groups, err)
	}

	addTelephone := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactAdd", token, abID+`<contacts><Contact><contactInfo><phones><ContactPhone><contactPhoneType>ContactPhoneMobile</contactPhoneType><number>+15551234567</number><isMessengerEnabled>true</isMessengerEnabled></ContactPhone></phones><isSmtp>true</isSmtp><contactType>Regular</contactType></contactInfo></Contact></contacts>`)
	defer addTelephone.Body.Close()
	if addTelephone.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(addTelephone.Body)
		t.Fatalf("telephone ABContactAdd status %d response %s", addTelephone.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "tel:+15551234567")
	if err != nil || !flags.Forward {
		t.Fatalf("telephone contact after add: %#v %v", flags, err)
	}

	createTelephone := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "CreateContact", token, `<contactInfo><phones><ContactPhone><contactPhoneType>ContactPhoneMobile</contactPhoneType><number>+15557654321</number></ContactPhone></phones></contactInfo>`)
	defer createTelephone.Body.Close()
	if createTelephone.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(createTelephone.Body)
		t.Fatalf("telephone CreateContact status %d response %s", createTelephone.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "tel:+15557654321")
	if err != nil || flags.Forward || flags.Deleted {
		t.Fatalf("created telephone contact is not an independent active resource: %#v %v", flags, err)
	}

	breakTelephone := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "BreakConnection", token, `<contactId>`+userUUID("tel:+15557654321")+`</contactId><deleteContact>true</deleteContact><blockContact>true</blockContact>`)
	defer breakTelephone.Body.Close()
	if breakTelephone.StatusCode != http.StatusInternalServerError {
		body, _ := io.ReadAll(breakTelephone.Body)
		t.Fatalf("telephone BreakConnection block status %d response %s", breakTelephone.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "tel:+15557654321")
	if err != nil || flags.Deleted {
		t.Fatalf("failed telephone break connection deleted contact resource: %#v %v", flags, err)
	}

	deleteTelephone := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "DeleteContact", token, `<contactId>`+userUUID("tel:+15551234567")+`</contactId>`)
	defer deleteTelephone.Body.Close()
	if deleteTelephone.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteTelephone.Body)
		t.Fatalf("DeleteContact status %d response %s", deleteTelephone.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "tel:+15551234567")
	if err == nil && flags.Forward {
		t.Fatalf("telephone contact after delete: %#v %v", flags, err)
	}
}

func TestSOAPDynamicItemsAndFindFriendsInCommon(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, contact := range []struct{ owner, email, name string }{
		{"alice@example.com", "bob@example.com", "Bob"},
		{"alice@example.com", "carol@example.com", "Carol"},
		{"bob@example.com", "carol@example.com", "Carol"},
		{"bob@example.com", "alice@example.com", "Alice"},
	} {
		if _, err := store.AddContact(contact.owner, "FL", contact.email, contact.name); err != nil {
			t.Fatal(err)
		}
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	abID := `<abId>00000000-0000-0000-0000-000000000000</abId>`
	notifications := `<Notifications><NotificationData><StoreService><Info><Handle><Id>0</Id><Type>Profile</Type><ForeignId>MyProfile</ForeignId></Handle><InverseRequired>false</InverseRequired><IsBot>false</IsBot></Info><Changes /><LastChange>0001-01-01T00:00:00</LastChange><Deleted>false</Deleted></StoreService><Status>Exist Access</Status><LastChanged>2026-02-08T18:10:16Z</LastChanged><Gleam>false</Gleam><InstanceId>0</InstanceId></NotificationData></Notifications>`
	updateBody := abID + `<dynamicItems><DynamicItem><Type>Passport</Type><PassportName>alice@example.com</PassportName>` + notifications + `<Changes>Notifications</Changes></DynamicItem></dynamicItems>`
	initialUpdate := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "UpdateDynamicItem", token, updateBody)
	if initialUpdate.StatusCode != http.StatusOK {
		t.Fatalf("auto-provisioned dynamic item update status %d response %s", initialUpdate.StatusCode, readSOAPText(t, initialUpdate))
	}
	readSOAPText(t, initialUpdate)
	addBody := abID + `<dynamicItems><DynamicItem><Type>Passport</Type><PassportName>alice@example.com</PassportName></DynamicItem></dynamicItems>`
	add := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "AddDynamicItem", token, addBody)
	if add.StatusCode != http.StatusOK {
		t.Fatalf("AddDynamicItem status %d response %s", add.StatusCode, readSOAPText(t, add))
	}
	readSOAPText(t, add)
	update := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "UpdateDynamicItem", token, updateBody)
	if update.StatusCode != http.StatusOK {
		t.Fatalf("UpdateDynamicItem status %d response %s", update.StatusCode, readSOAPText(t, update))
	}
	readSOAPText(t, update)

	findAll := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID+`<deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`))
	for _, want := range []string{
		`<DynamicItems>`,
		`<DynamicItem xsi:type="PassportDynamicItem">`,
		`<Status>Exist Access</Status>`,
		`<Changes>Notifications</Changes>`,
	} {
		if !strings.Contains(findAll, want) {
			t.Fatalf("ABFindAll dynamic item missing %q:\n%s", want, findAll)
		}
	}
	if strings.Contains(findAll, `<DynamicItemLastChanged>0001-01-01T00:00:00</DynamicItemLastChanged>`) {
		t.Fatalf("ABFindAll dynamic item timestamp was not updated:\n%s", findAll)
	}

	beforeDelta := soapTimeFromMilli(time.Now().UnixMilli())
	delta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID+`<deltasOnly>true</deltasOnly><lastChange>`+beforeDelta+`</lastChange><dynamicItemLastChange>`+beforeDelta+`</dynamicItemLastChange>`))
	if strings.Contains(delta, `<DynamicItems>`) {
		t.Fatalf("unchanged dynamic item appeared in later delta:\n%s", delta)
	}
	paged := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, abID+`<filterOptions><DeltasOnly>false</DeltasOnly><LastChanged>0001-01-01T00:00:00</LastChanged></filterOptions><extendedContent>AB AllGroups CircleResult</extendedContent>`))
	if strings.Contains(paged, `<DynamicItems>`) {
		t.Fatalf("paged sync incorrectly embedded dynamic items:\n%s", paged)
	}
	if strings.Contains(paged, `<DynamicItemLastChanged>0001-01-01T00:00:00</DynamicItemLastChanged>`) {
		t.Fatalf("paged sync missing dynamic item timestamp:\n%s", paged)
	}

	friendsBody := `<targetAB><Puid>0</Puid><Cid>` + deterministicCID("bob@example.com") + `</Cid></targetAB><domainID>1</domainID><view>Full</view><maxResults>10</maxResults><options>List Count Matched Unmatched </options>`
	friends := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "FindFriendsInCommon", token, friendsBody))
	for _, want := range []string{
		`<MatchedCount>1</MatchedCount>`,
		`<passportName>carol@example.com</passportName>`,
		`<passportName>bob@example.com</passportName>`,
	} {
		if !strings.Contains(friends, want) {
			t.Fatalf("FindFriendsInCommon missing %q:\n%s", want, friends)
		}
	}
}

func TestSOAPContactRichProfiles(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	abID := `<abId>00000000-0000-0000-0000-000000000000</abId>`

	addBody := abID + `<contacts><Contact><contactInfo><passportName>bob@example.com</passportName><isMessengerUser>true</isMessengerUser><contactType>LivePending</contactType><firstName>Robert</firstName><lastName>Example</lastName><comment>first note</comment><emails><ContactEmail><contactEmailType>ContactEmailPersonal</contactEmailType><email>bob@example.com</email><isMessengerEnabled>true</isMessengerEnabled></ContactEmail></emails><phones><ContactPhone><contactPhoneType>ContactPhoneMobile</contactPhoneType><number>+1555000111</number><isMessengerEnabled>false</isMessengerEnabled></ContactPhone></phones><annotations><Annotation><Name>AB.JobTitle</Name><Value>Engineer</Value></Annotation></annotations></contactInfo></Contact></contacts><options><EnableAllowListManagement>true</EnableAllowListManagement></options>`
	add := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactAdd", token, addBody)
	defer add.Body.Close()
	if add.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(add.Body)
		t.Fatalf("rich ABContactAdd status %d response %s", add.StatusCode, body)
	}

	find := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID))
	for _, want := range []string{
		"<firstName>Robert</firstName>",
		"<lastName>Example</lastName>",
		"<comment>first note</comment>",
		"<contactEmailType>ContactEmailPersonal</contactEmailType>",
		"<number>+1555000111</number>",
		"<Name>AB.JobTitle</Name><Value>Engineer</Value>",
	} {
		if !strings.Contains(find, want) {
			t.Fatalf("initial rich profile missing %q:\n%s", want, find)
		}
	}

	updateBody := abID + `<contacts><Contact><contactId>` + userUUID("bob@example.com") + `</contactId><contactInfo><comment>updated note</comment><annotations><Annotation><Name>AB.NickName</Name><Value>Bobby</Value></Annotation><Annotation><Name>AB.JobTitle</Name><Value>Architect</Value></Annotation></annotations></contactInfo><propertiesChanged>Comment Annotation</propertiesChanged></Contact></contacts>`
	update := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactUpdate", token, updateBody)
	defer update.Body.Close()
	if update.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(update.Body)
		t.Fatalf("rich ABContactUpdate status %d response %s", update.StatusCode, body)
	}

	find = readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID))
	for _, want := range []string{
		"<comment>updated note</comment>",
		"<lastName>Example</lastName>",
		"<displayName>Bobby</displayName>",
		"<Name>AB.JobTitle</Name><Value>Architect</Value>",
		"<Name>AB.NickName</Name><Value>Bobby</Value>",
	} {
		if !strings.Contains(find, want) {
			t.Fatalf("updated rich profile missing %q:\n%s", want, find)
		}
	}
	if strings.Contains(find, "<comment>first note</comment>") {
		t.Fatalf("old comment survived update:\n%s", find)
	}

	selfUpdateBody := abID + `<contacts><Contact><contactId>` + userUUID("alice@example.com") + `</contactId><contactInfo><contactType>Me</contactType><firstName>Alice</firstName><comment>self note</comment><annotations><Annotation><Name>MSN.IM.MPOP</Name><Value>0</Value></Annotation></annotations></contactInfo><propertiesChanged>FirstName Comment Annotation</propertiesChanged></Contact></contacts>`
	selfUpdate := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactUpdate", token, selfUpdateBody)
	defer selfUpdate.Body.Close()
	if selfUpdate.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(selfUpdate.Body)
		t.Fatalf("self rich ABContactUpdate status %d response %s", selfUpdate.StatusCode, body)
	}
	find = readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID))
	if !strings.Contains(find, "<comment>self note</comment>") {
		t.Fatalf("self rich profile missing comment:\n%s", find)
	}
	if !strings.Contains(find, "<Name>MSN.IM.MPOP</Name><Value>0</Value>") {
		t.Fatalf("self rich profile missing MPOP annotation:\n%s", find)
	}
	mpop, err := store.UserProperty("alice@example.com", "MSN.IM.MPOP")
	if err != nil || mpop != "0" {
		t.Fatalf("MPOP property after self update %q %v", mpop, err)
	}

	deleteBody := abID + `<contacts><Contact><contactId>` + userUUID("bob@example.com") + `</contactId></Contact></contacts>`
	deleteContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABContactDelete", token, deleteBody)
	defer deleteContact.Body.Close()
	if deleteContact.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteContact.Body)
		t.Fatalf("rich ABContactDelete status %d response %s", deleteContact.StatusCode, body)
	}
	fragments, err := store.ContactProfileFragments("alice@example.com", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(fragments) != 0 {
		t.Fatalf("profile fragments survived contact delete: %#v", fragments)
	}
}

func TestSOAPABDeleteRemovesAddressBookState(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "BL", "carol@example.com", "Carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("dave@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "bob@example.com", "Bob", group.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	abID := `<abId>00000000-0000-0000-0000-000000000000</abId>`
	watermarkMS, err := store.addressBookMaxSyncTime("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	syncCursor := soapTimeFromMilli(watermarkMS)
	deleteAB := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABDelete", token, abID)
	defer deleteAB.Body.Close()
	deleteBody, err := io.ReadAll(deleteAB.Body)
	if err != nil {
		t.Fatal(err)
	}
	if deleteAB.StatusCode != http.StatusOK || !strings.Contains(string(deleteBody), "<ABDeleteResponse") {
		t.Fatalf("ABDelete status %d response %s", deleteAB.StatusCode, deleteBody)
	}

	for _, email := range []string{"bob@example.com", "carol@example.com"} {
		flags, err := store.ContactFlags("alice@example.com", email)
		if err != nil {
			t.Fatalf("contact %s missing deletion tombstone: %v", email, err)
		}
		if !flags.Deleted || flags.Forward || flags.Allow || flags.Block {
			t.Fatalf("contact %s after ABDelete: %#v", email, flags)
		}
	}
	groups, err := store.Groups("alice@example.com")
	if err != nil || len(groups) != 1 || groups[0].ID != 0 {
		t.Fatalf("groups after ABDelete: %#v %v", groups, err)
	}
	contactGroups, err := store.ContactGroups("alice@example.com", "bob@example.com")
	if err != nil || len(contactGroups) != 0 {
		t.Fatalf("group memberships after ABDelete: %#v %v", contactGroups, err)
	}
	pending, err := store.IsPendingMembership("dave@example.com", "alice@example.com")
	if err != nil || pending {
		t.Fatalf("outgoing pending membership after ABDelete: %v %v", pending, err)
	}

	find := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindAll", token, abID+`<deltasOnly>true</deltasOnly><lastChange>`+syncCursor+`</lastChange>`))
	if !strings.Contains(find, userUUID("bob@example.com")) || !strings.Contains(find, group.GUID) || strings.Count(find, "<fDeleted>true</fDeleted>") < 2 {
		t.Fatalf("ABFindAll omitted ABDelete tombstones:\n%s", find)
	}
}

func TestSOAPMembershipMutations(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
		{"dave@example.com", "Dave"},
		{"eve@example.com", "Eve"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("dave@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("eve@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	membershipBody := func(role, email string) string {
		return `<memberships><Membership><MemberRole>` + role + `</MemberRole><Members><Member xsi:type="PassportMember"><Type>Passport</Type><State>Accepted</State><Deleted>false</Deleted><PassportName>` + email + `</PassportName></Member></Members></Membership></memberships>`
	}

	addAllow := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, membershipBody("Allow", "bob@example.com"))
	defer addAllow.Body.Close()
	if addAllow.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(addAllow.Body)
		t.Fatalf("AddMember Allow status %d response %s", addAllow.StatusCode, body)
	}
	flags, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || !flags.Allow {
		t.Fatalf("allow member after AddMember: %#v %v", flags, err)
	}

	addBlock := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, membershipBody("Block", "carol@example.com"))
	defer addBlock.Body.Close()
	if addBlock.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(addBlock.Body)
		t.Fatalf("AddMember Block status %d response %s", addBlock.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "carol@example.com")
	if err != nil || !flags.Block {
		t.Fatalf("block member after AddMember: %#v %v", flags, err)
	}

	deleteBlock := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, membershipBody("Block", "carol@example.com"))
	defer deleteBlock.Body.Close()
	if deleteBlock.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteBlock.Body)
		t.Fatalf("DeleteMember Block status %d response %s", deleteBlock.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "carol@example.com")
	if err == nil && flags.Block {
		t.Fatalf("block member after DeleteMember: %#v %v", flags, err)
	}

	if _, err := store.CreateContactResource("alice@example.com", "carol@example.com", "Carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "BL", "carol@example.com", "Carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteContactResource("alice@example.com", "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	membershipIDBody := `<memberships><Membership><MemberRole>Block</MemberRole><Members><Member xsi:type="PassportMember"><MembershipId>Block/` + userUUID("carol@example.com") + `</MembershipId><Type>Passport</Type><State>Accepted</State><Deleted>false</Deleted></Member></Members></Membership></memberships>`
	deleteDeletedBlock := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, membershipIDBody)
	defer deleteDeletedBlock.Body.Close()
	if deleteDeletedBlock.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteDeletedBlock.Body)
		t.Fatalf("DeleteMember by membership ID status %d response %s", deleteDeletedBlock.StatusCode, body)
	}
	flags, err = store.ContactFlags("alice@example.com", "carol@example.com")
	if err != nil || flags.Block {
		t.Fatalf("membership ID delete did not clear tombstoned block membership %#v: %v", flags, err)
	}

	addReverse := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, membershipBody("Reverse", "dave@example.com"))
	defer addReverse.Body.Close()
	if addReverse.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(addReverse.Body)
		t.Fatalf("AddMember Reverse status %d response %s", addReverse.StatusCode, body)
	}
	pending, err := store.IsPendingMembership("alice@example.com", "dave@example.com")
	if err != nil || pending {
		t.Fatalf("AddMember Reverse did not clear pending membership: %v %v", pending, err)
	}

	deletePending := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, membershipBody("Pending", "eve@example.com"))
	defer deletePending.Body.Close()
	if deletePending.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deletePending.Body)
		t.Fatalf("DeleteMember Pending status %d response %s", deletePending.StatusCode, body)
	}
	pending, err = store.IsPendingMembership("alice@example.com", "eve@example.com")
	if err != nil || pending {
		t.Fatalf("DeleteMember Pending did not clear pending membership: %v %v", pending, err)
	}
	contacts, err := store.CombinedContacts("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, contact := range contacts {
		if contact.Email == "eve@example.com" {
			t.Fatalf("dismissed SOAP pending contact remains visible: %#v", contacts)
		}
	}
}

func TestSharingServiceCircleMembersAndNamespaces(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	circle, err := store.CreateCircle("alice@example.com", "Circle One", "Alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddCircleMember(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circle.ID, "alice@example.com", "bob@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptCircleInvite(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	guid := circleGUID(circle.ID)
	circleMemberBody := `<memberships><Membership><MemberRole>Block</MemberRole><Members><Member xsi:type="CircleMember"><MembershipId>Block/` + guid + `</MembershipId><Type>Circle</Type><State>Accepted</State><CircleId>` + guid + `</CircleId></Member></Members></Membership></memberships>`
	add := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, circleMemberBody)
	addText := readSOAPText(t, add)
	if !strings.Contains(addText, `<AddMemberResponse`) {
		t.Fatalf("CircleMember AddMember failed: %s", addText)
	}
	membership, err := store.CircleMembership(circle.ID, "alice@example.com")
	if err != nil || !membership.Blocking {
		t.Fatalf("circle was not blocked: %#v %v", membership, err)
	}

	fullBody := `<serviceFilter><Types><ServiceType>Messenger</ServiceType></Types></serviceFilter><View>Full</View><deltasOnly>false</deltasOnly><lastChange>0001-01-01T00:00:00</lastChange>`
	full := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembership", token, fullBody))
	for _, want := range []string{`<Member xsi:type="CircleMember">`, `<MembershipId>Block/` + guid + `</MembershipId>`, `<CircleId>` + guid + `</CircleId>`, `<Deleted>false</Deleted>`} {
		if !strings.Contains(full, want) {
			t.Fatalf("FindMembership missing %q:\n%s", want, full)
		}
	}
	blockedSince := soapTimeFromMilli(membership.BlockingChangedAt)

	deleteResponse := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, circleMemberBody)
	deleteText := readSOAPText(t, deleteResponse)
	if !strings.Contains(deleteText, `<DeleteMemberResponse`) {
		t.Fatalf("CircleMember DeleteMember failed: %s", deleteText)
	}
	membership, err = store.CircleMembership(circle.ID, "alice@example.com")
	if err != nil || membership.Blocking {
		t.Fatalf("circle remained blocked: %#v %v", membership, err)
	}
	deltaBody := `<serviceFilter><Types><ServiceType>Messenger</ServiceType></Types></serviceFilter><View>Full</View><deltasOnly>true</deltasOnly><lastChange>` + blockedSince + `</lastChange>`
	delta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembership", token, deltaBody))
	if !strings.Contains(delta, `<Member xsi:type="CircleMember">`) || !strings.Contains(delta, `<CircleId>`+guid+`</CircleId>`) || !strings.Contains(delta, `<Deleted>true</Deleted>`) {
		t.Fatalf("FindMembership delta missing circle unblock tombstone:\n%s", delta)
	}
	if deltaWatermark := soapSectionLastChange(t, delta, "Service"); deltaWatermark == blockedSince {
		t.Fatalf("circle unblock did not advance the membership watermark: %s", deltaWatermark)
	}

	namespaceBody := `<nsInfo><DisplayName>Test Namespace</DisplayName><CircleAttributes><IsPresenceEnabled>true</IsPresenceEnabled><Domain>WindowsLive</Domain></CircleAttributes></nsInfo><roleIds><RoleId>Admin</RoleId></roleIds>`
	created := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddNamespace", token, namespaceBody))
	createdXML, err := parseXMLTree([]byte(created))
	if err != nil {
		t.Fatal(err)
	}
	namespaceID := xmlText(xmlFind(createdXML, "AddNamespaceResult"))
	if namespaceID == "" {
		t.Fatalf("AddNamespace returned no id:\n%s", created)
	}
	if _, err := store.SharingNamespace(namespaceID); err != nil {
		t.Fatalf("namespace was not persisted: %v", err)
	}
	namespaceMemberBody := func(email, role, state string) string {
		return `<nsHandle><Id>` + namespaceID + `</Id></nsHandle><serviceHandle><Id>0</Id><Type>Namespace</Type><ForeignId></ForeignId></serviceHandle><memberships><Membership><MemberRole>` + role + `</MemberRole><Members><Member xsi:type="PassportMember"><Type>Passport</Type><State>` + state + `</State><PassportName>` + email + `</PassportName></Member></Members></Membership></memberships>`
	}
	addNamespaceMember := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, namespaceMemberBody("bob@example.com", "Member", "Pending")))
	if !strings.Contains(addNamespaceMember, `<AddMemberResponse`) {
		t.Fatalf("namespace AddMember failed: %s", addNamespaceMember)
	}
	role, state, err := store.SharingNamespaceRole(namespaceID, "bob@example.com")
	if err != nil || role != "Member" || state != "Pending" {
		t.Fatalf("unexpected namespace role %q %q: %v", role, state, err)
	}
	pendingLastAdmin := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, namespaceMemberBody("alice@example.com", "Admin", "Pending")))
	if !strings.Contains(pendingLastAdmin, "sharing namespace requires an administrator") {
		t.Fatalf("last namespace administrator became pending: %s", pendingLastAdmin)
	}
	namespaceFindBody := func(deltasOnly, lastChange string) string {
		return `<nsHandle><Id>` + namespaceID + `</Id></nsHandle><serviceFilter><Handles><ServiceHandle><Id>0</Id><Type>Namespace</Type><ForeignId></ForeignId></ServiceHandle></Handles></serviceFilter><View>Full</View><deltasOnly>` + deltasOnly + `</deltasOnly><lastChange>` + lastChange + `</lastChange>`
	}
	findNamespace := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "FindMembership", token, namespaceFindBody("false", "0001-01-01T00:00:00")))
	if !strings.Contains(findNamespace, `<Type>Namespace</Type>`) || !strings.Contains(findNamespace, `<DisplayName>Test Namespace</DisplayName>`) || !strings.Contains(findNamespace, `<PassportName>bob@example.com</PassportName>`) || !strings.Contains(findNamespace, `<State>Pending</State>`) || !strings.Contains(findNamespace, `<MembershipId>`+userUUID("bob@example.com")+`</MembershipId>`) {
		t.Fatalf("namespace memberships were not rendered: %s", findNamespace)
	}
	namespaceXML, err := parseXMLTree([]byte(findNamespace))
	if err != nil {
		t.Fatal(err)
	}
	namespaceWatermark := xmlText(xmlFind(namespaceXML, "LastChange"))
	if namespaceWatermark == "" {
		t.Fatalf("namespace membership response had no watermark: %s", findNamespace)
	}
	deleteLastAdmin := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, namespaceMemberBody("alice@example.com", "Admin", "Accepted")))
	if !strings.Contains(deleteLastAdmin, "sharing namespace requires an administrator") {
		t.Fatalf("last namespace administrator was not protected: %s", deleteLastAdmin)
	}
	promoteNamespaceMember := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", token, namespaceMemberBody("bob@example.com", "Admin", "Accepted")))
	if !strings.Contains(promoteNamespaceMember, `<AddMemberResponse`) {
		t.Fatalf("namespace role update failed: %s", promoteNamespaceMember)
	}
	role, state, err = store.SharingNamespaceRole(namespaceID, "bob@example.com")
	if err != nil || role != "Admin" || state != "Accepted" {
		t.Fatalf("namespace role was not updated %q %q: %v", role, state, err)
	}
	namespaceDeleteByIDBody := `<nsHandle><Id>` + namespaceID + `</Id></nsHandle><serviceHandle><Id>0</Id><Type>Namespace</Type><ForeignId></ForeignId></serviceHandle><memberships><Membership><MemberRole>Admin</MemberRole><Members><Member xsi:type="PassportMember"><Type>Passport</Type><State>Accepted</State><MembershipId>` + userUUID("bob@example.com") + `</MembershipId></Member></Members></Membership></memberships>`
	deleteNamespaceMember := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, namespaceDeleteByIDBody))
	if !strings.Contains(deleteNamespaceMember, `<DeleteMemberResponse`) {
		t.Fatalf("namespace DeleteMember failed: %s", deleteNamespaceMember)
	}
	if _, _, err := store.SharingNamespaceRole(namespaceID, "bob@example.com"); !errors.Is(err, ErrNamespaceMemberMissing) {
		t.Fatalf("deleted namespace role lookup error %v", err)
	}
	findNamespaceDelta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "FindMembership", token, namespaceFindBody("true", namespaceWatermark)))
	if !strings.Contains(findNamespaceDelta, `<PassportName>bob@example.com</PassportName>`) || !strings.Contains(findNamespaceDelta, `<State>Deleted</State>`) || !strings.Contains(findNamespaceDelta, `<Deleted>true</Deleted>`) {
		t.Fatalf("namespace deletion delta was not rendered: %s", findNamespaceDelta)
	}
	deleteNamespace := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", token, `<nsHandle><Id>`+namespaceID+`</Id></nsHandle>`))
	if strings.Contains(deleteNamespace, `<DeleteMemberResponse`) {
		t.Fatalf("namespace delete body was accepted by DeleteMember: %s", deleteNamespace)
	}
	deleteNamespace = readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteNamespace", token, `<nsHandle><Id>`+namespaceID+`</Id></nsHandle>`))
	if !strings.Contains(deleteNamespace, `<DeleteNamespaceResponse`) {
		t.Fatalf("DeleteNamespace failed: %s", deleteNamespace)
	}
	if _, err := store.SharingNamespace(namespaceID); !errors.Is(err, ErrNamespaceNotFound) {
		t.Fatalf("deleted namespace lookup error %v", err)
	}
}

func fetchCircleTicket(t *testing.T, cfg Config, contactsToken string) (string, string) {
	t.Helper()
	response := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", contactsToken, `<abView>MessengerClient8</abView><extendedContent>CircleResult</extendedContent>`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("ABFindContactsPaged status %d", response.StatusCode)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, data)
	root, err := parseXMLTree(data)
	if err != nil {
		t.Fatal(err)
	}
	return xmlText(xmlFind(root, "CircleTicket")), string(data)
}

func TestCircleAddressBookDeltaSync(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	circle, err := store.CreateCircle("alice@example.com", "Circle One", "Alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddCircleMember(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circle.ID, "alice@example.com", "bob@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptCircleInvite(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	guid := circleGUID(circle.ID)
	circleABBody := func(filter string) string {
		return `<abId>` + guid + `</abId><abView>MessengerClient8</abView><extendedContent>AB</extendedContent>` + filter
	}
	initial := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, circleABBody("")))
	if !strings.Contains(initial, userUUID("alice@example.com")) || !strings.Contains(initial, userUUID("bob@example.com")) {
		t.Fatalf("initial circle roster missing members:\n%s", initial)
	}
	watermarkMS, err := store.CircleMaxMembershipSyncTime(circle.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddCircleMember(circle.ID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circle.ID, "alice@example.com", "carol@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptCircleInvite(circle.ID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	filter := `<filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + soapTimeFromMilli(watermarkMS) + `</LastChanged></filterOptions>`
	delta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, circleABBody(filter)))
	if !strings.Contains(delta, userUUID("carol@example.com")) {
		t.Fatalf("circle delta missing new member:\n%s", delta)
	}
	if strings.Contains(delta, userUUID("alice@example.com")) || strings.Contains(delta, userUUID("bob@example.com")) {
		t.Fatalf("circle delta repeated unchanged members:\n%s", delta)
	}
	acceptWatermark, err := store.CircleMaxMembershipSyncTime(circle.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LeaveCircle(circle.ID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	filter = `<filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + soapTimeFromMilli(acceptWatermark) + `</LastChanged></filterOptions>`
	leaveDelta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, circleABBody(filter)))
	if !strings.Contains(leaveDelta, userUUID("carol@example.com")) || !strings.Contains(leaveDelta, `<fDeleted>true</fDeleted>`) {
		t.Fatalf("circle leave delta missing tombstone:\n%s", leaveDelta)
	}
	invalidDelta := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, circleABBody(`<filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>not-a-date</LastChanged></filterOptions>`))
	invalidText := readSOAPText(t, invalidDelta)
	if !strings.Contains(invalidText, `<errorcode xmlns="http://www.msn.com/webservices/AddressBook">FullSyncRequired</errorcode>`) {
		t.Fatalf("invalid circle delta did not require full sync:\n%s", invalidText)
	}
}

func TestIndividualAddressBookIncludesCircleMembershipDeltas(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	rootABBody := func(filter string) string {
		return `<abView>MessengerClient8</abView><extendedContent>AB</extendedContent>` + filter
	}
	initial := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, rootABBody("")))
	watermark := soapSectionLastChange(t, initial, "Ab")
	circle, err := store.CreateCircle("alice@example.com", "Circle One", "Alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddCircleMember(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circle.ID, "alice@example.com", "bob@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	filter := `<filterOptions><DeltasOnly>true</DeltasOnly><LastChanged>` + watermark + `</LastChanged></filterOptions>`
	delta := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", token, rootABBody(filter)))
	if !strings.Contains(delta, `<contactType>Circle</contactType>`) || !strings.Contains(delta, circleGUID(circle.ID)) {
		t.Fatalf("individual address-book delta missing circle membership:\n%s", delta)
	}
}

func TestMSNP18CircleCreationRosterAndPresence(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	aliceTokens, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	carolTokens, _ := rstTokensAndSecret(t, cfg, "carol@example.com", "secret")

	createBody := `<Domain>1</Domain><HostedDomain>live.com</HostedDomain><Type>2</Type><IsPresenceEnabled>true</IsPresenceEnabled><MembershipAccess>0</MembershipAccess><DisplayName>Circle One</DisplayName><PublicDisplayName>Alice</PublicDisplayName>`
	created := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "CreateCircle", aliceTokens[tokenDomainContacts], createBody)
	defer created.Body.Close()
	if created.StatusCode != http.StatusOK {
		t.Fatalf("CreateCircle status %d", created.StatusCode)
	}
	createdData, err := io.ReadAll(created.Body)
	if err != nil {
		t.Fatal(err)
	}
	assertSOAPXMLWellFormed(t, createdData)
	createdXML, err := parseXMLTree(createdData)
	if err != nil {
		t.Fatal(err)
	}
	guid := xmlText(xmlFind(createdXML, "Id"))
	if len(guid) != len("00000000-0000-0000-0009-")+12 || !strings.HasPrefix(guid, "00000000-0000-0000-0009-") {
		t.Fatalf("unexpected circle id %q", guid)
	}
	circleID := guid[len(guid)-12:]
	createContact := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "CreateContact", aliceTokens[tokenDomainContacts], `<ABId>`+guid+`</ABId><Email>bob@example.com</Email>`)
	createContactData, err := io.ReadAll(createContact.Body)
	createContact.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if createContact.StatusCode != http.StatusOK {
		t.Fatalf("circle CreateContact status %d: %s", createContact.StatusCode, createContactData)
	}
	assertSOAPXMLWellFormed(t, createContactData)
	inviteBody := `<ABId>` + guid + `</ABId><contactId>` + userUUID("bob@example.com") + `</contactId><connection>true</connection><relationshipType>5</relationshipType><relationshipRole>3</relationshipRole><action>1</action><annotations><Annotation><Name>MSN.IM.InviteMessage</Name><Value>join</Value></Annotation></annotations>`
	invite := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ManageWLConnection", aliceTokens[tokenDomainContacts], inviteBody)
	inviteData, err := io.ReadAll(invite.Body)
	invite.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if invite.StatusCode != http.StatusOK {
		t.Fatalf("circle invite status %d: %s", invite.StatusCode, inviteData)
	}
	assertSOAPXMLWellFormed(t, inviteData)
	acceptBody := `<ABId>00000000-0000-0000-0000-000000000000</ABId><contactId>` + guid + `</contactId><connection>true</connection><relationshipType>5</relationshipType><relationshipRole>0</relationshipRole><action>1</action>`
	accept := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ManageWLConnection", bobTokens[tokenDomainContacts], acceptBody)
	acceptData, err := io.ReadAll(accept.Body)
	accept.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if accept.StatusCode != http.StatusOK {
		t.Fatalf("circle accept status %d: %s", accept.StatusCode, acceptData)
	}
	assertSOAPXMLWellFormed(t, acceptData)

	circleAB := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", aliceTokens[tokenDomainContacts], `<abId>`+guid+`</abId><abView>MessengerClient8</abView><extendedContent>AB</extendedContent>`)
	circleABData, err := io.ReadAll(circleAB.Body)
	circleAB.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if circleAB.StatusCode != http.StatusOK {
		t.Fatalf("circle ABFindContactsPaged status %d: %s", circleAB.StatusCode, circleABData)
	}
	assertSOAPXMLWellFormed(t, circleABData)
	for _, want := range []string{`<contactId>` + userUUID("alice@example.com") + `</contactId>`, `<contactId>` + userUUID("bob@example.com") + `</contactId>`, `<contactType>Me</contactType>`, `<AddressBookType>Circle</AddressBookType>`} {
		if !strings.Contains(string(circleABData), want) {
			t.Fatalf("circle address book missing %q:\n%s", want, circleABData)
		}
	}

	aliceTicket, aliceCircleResult := fetchCircleTicket(t, cfg, aliceTokens[tokenDomainContacts])
	bobTicket, _ := fetchCircleTicket(t, cfg, bobTokens[tokenDomainContacts])
	if !strings.Contains(aliceCircleResult, "<CircleInverseInfo>") || !strings.Contains(aliceCircleResult, "<DisplayName>Circle One</DisplayName>") || !strings.Contains(aliceCircleResult, "<Role>Admin</Role><State>Accepted</State>") || !strings.Contains(aliceCircleResult, "<contactType>Circle</contactType>") || !strings.Contains(aliceCircleResult, strings.ToUpper(guid)+"@hotmail.com") {
		t.Fatalf("circle inverse info missing:\n%s", aliceCircleResult)
	}
	for email, ticket := range map[string]string{"alice": aliceTicket, "bob": bobTicket} {
		signed, err := parseUTF16DeclaredXML([]byte(ticket))
		if err != nil {
			t.Fatalf("%s signed ticket XML: %v", email, err)
		}
		data, err := base64.StdEncoding.DecodeString(xmlText(xmlChild(signed, "Data")))
		if err != nil {
			t.Fatalf("%s signed ticket data: %v", email, err)
		}
		if !strings.Contains(string(data), `<Circle Id="`+guid+`" HostedDomain="live.com" />`) {
			t.Fatalf("%s ticket does not include circle %s: %s", email, guid, data)
		}
	}

	if err := store.AddCircleMember(circleID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circleID, "alice@example.com", "carol@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptCircleInvite(circleID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}

	alice := loginMSNPSSO(t, cfg, "MSNP18", "alice@example.com", aliceTokens[tokenDomainMessengerClear], aliceSecret, "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	defer alice.conn.Close()
	alice.expect("MSG")
	alice.expect("UBX")
	alice.send("CHG", "5", "NLN", "2788999228:48")
	alice.expect("CHG")
	bob := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}")
	defer bob.conn.Close()
	bob.expect("MSG")
	bob.expect("UBX")
	bob.send("CHG", "5", "NLN", "2788999228:48")
	bob.expect("CHG")

	for _, login := range []struct {
		client *testClient
		ticket string
		email  string
	}{
		{alice, aliceTicket, "alice@example.com"},
		{bob, bobTicket, "bob@example.com"},
	} {
		login.client.send("USR", "7", "SHA", "A", base64.StdEncoding.EncodeToString([]byte(login.ticket)))
		ok := login.client.expect("USR")
		if len(ok.Args) != 5 || ok.Args[1] != "OK" || ok.Args[2] != login.email {
			t.Fatalf("unexpected SHA response for %s: %#v", login.email, ok.Args)
		}
		bootstrap := login.client.expect("NFY")
		bootstrapText := string(bootstrap.Payload)
		if len(bootstrap.Args) != 1 || bootstrap.Args[0] != "PUT" || !strings.Contains(bootstrapText, "From: 9:"+guid+"@live.com") || !strings.Contains(bootstrapText, "Content-Length: 0") {
			t.Fatalf("unexpected circle bootstrap NFY for %s: %#v %q", login.email, bootstrap.Args, bootstrapText)
		}
	}

	adlPayload := []byte(`<ml><d n="live.com"><c n="` + circleGUID(circleID) + `" l="1" t="9"/></d></ml>`)
	alice.sendPayload("ADL", []string{"8"}, adlPayload)
	if ok := alice.expect("ADL"); len(ok.Args) != 2 || ok.Args[0] != "8" || ok.Args[1] != "OK" {
		t.Fatalf("unexpected circle ADL response %#v", ok.Args)
	}
	props := alice.expect("NFY")
	if !strings.Contains(string(props.Payload), "<MFN>Circle One</MFN>") || !strings.Contains(string(props.Payload), `Uri: /circle`) {
		t.Fatalf("unexpected circle props NFY %q", props.Payload)
	}
	roster := alice.expect("NFY")
	if !strings.Contains(string(roster.Payload), "<roster><id>IM</id>") || !strings.Contains(string(roster.Payload), "<id>1:alice@example.com</id>") {
		t.Fatalf("unexpected initial circle roster NFY %q", roster.Payload)
	}

	bob.sendPayload("ADL", []string{"8"}, adlPayload)
	bob.expect("ADL")
	bob.expect("NFY")
	initialPresence := bob.expect("NLN")
	aliceCircleAddress := "1:alice@example.com;via=9:" + guid + "@live.com"
	if len(initialPresence.Args) < 3 || initialPresence.Args[0] != "NLN" || initialPresence.Args[1] != aliceCircleAddress || initialPresence.Args[2] != "Alice" {
		t.Fatalf("missing initial circle member presence %#v", initialPresence.Args)
	}
	bobRoster := bob.expect("NFY")
	for _, want := range []string{"<id>1:alice@example.com</id>", "<id>1:bob@example.com</id>"} {
		if !strings.Contains(string(bobRoster.Payload), want) {
			t.Fatalf("bob circle roster missing %q: %q", want, bobRoster.Payload)
		}
	}
	joinNLN := alice.expect("NLN")
	circleAddress := "1:bob@example.com;via=9:" + guid + "@live.com"
	if len(joinNLN.Args) < 3 || joinNLN.Args[0] != "NLN" || joinNLN.Args[1] != circleAddress || joinNLN.Args[2] != "Bob" {
		t.Fatalf("unexpected circle join NLN %#v", joinNLN.Args)
	}
	updatedRoster := alice.expect("NFY")
	if !strings.Contains(string(updatedRoster.Payload), "<id>1:bob@example.com</id>") {
		t.Fatalf("alice roster update missing bob: %q", updatedRoster.Payload)
	}

	bob.send("CHG", "9", "BSY", "2788999228:48")
	bob.expect("CHG")
	presence := alice.expect("NLN")
	if len(presence.Args) < 3 || presence.Args[0] != "BSY" || presence.Args[1] != circleAddress {
		t.Fatalf("unexpected circle presence update %#v", presence.Args)
	}
	for client, name := range map[*testClient]string{alice: "alice", bob: "bob"} {
		statusRoster := client.expect("NFY")
		if !strings.Contains(string(statusRoster.Payload), "<roster><id>IM</id>") {
			t.Fatalf("%s did not receive circle roster after status update: %q", name, statusRoster.Payload)
		}
	}

	alice.sendPayload("UUX", []string{"9"}, []byte(`<Data><PSM>circle personal message</PSM><CurrentMedia></CurrentMedia></Data>`))
	alice.expect("UUX")
	circleUBX := (*msnp.Message)(nil)
	for circleUBX == nil {
		frame := bob.expectAny()
		if frame.Command == "UBX" && len(frame.Args) > 0 && frame.Args[0] == aliceCircleAddress {
			circleUBX = frame
		}
	}
	if !strings.Contains(string(circleUBX.Payload), "<PSM>circle personal message</PSM>") {
		t.Fatalf("unexpected circle UBX payload %q", circleUBX.Payload)
	}

	putBody := `<circle><props><presence dtype="xml"><Data><UTL></UTL><MFN>Circle One</MFN><PSM>circle status</PSM><CurrentMedia>circle media</CurrentMedia></Data></presence></props></circle>`
	putPayload := []byte("Routing: 1.0\r\nTo: 9:" + guid + "@live.com\r\nFrom: 1:alice@example.com\r\n\r\nReliability: 1.0\r\nStream: 1\r\nSegment: 0\r\n\r\nPublication: 1.0\r\nUri: /circle\r\nNotifType: Partial\r\nContent-Type: application/circles+xml\r\nContent-Length: " + fmt.Sprint(len(putBody)) + "\r\n\r\n" + putBody)
	alice.sendPayload("PUT", []string{"10"}, putPayload)
	alice.expect("PUT")
	propsUpdate := bob.expect("NFY")
	if !strings.Contains(string(propsUpdate.Payload), "<PSM>circle status</PSM>") || !strings.Contains(string(propsUpdate.Payload), "<CurrentMedia>circle media</CurrentMedia>") {
		t.Fatalf("unexpected circle props update %q", propsUpdate.Payload)
	}
	updatedCircle, err := store.Circle(circleID)
	if err != nil || updatedCircle.PSM != "circle status" || updatedCircle.CurrentMedia != "circle media" {
		t.Fatalf("circle properties were not persisted: %#v %v", updatedCircle, err)
	}

	sdgBody := "hello circle"
	sdgPayload := []byte("Routing: 1.0\r\nTo: 9:" + guid + "@live.com;path=IM\r\nFrom: 1:bob@example.com;epid={BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}\r\n\r\nReliability: 1.0\r\nStream: 0\r\nSegment: 0\r\n\r\nMessaging: 1.0\r\nMessage-Type: Text\r\nContent-Length: " + fmt.Sprint(len(sdgBody)) + "\r\nContent-Type: text/plain; charset=UTF-8\r\nMIME-Version: 1.0\r\n\r\n" + sdgBody)
	bob.sendPayload("SDG", []string{"10"}, sdgPayload)
	circleMessage := alice.expect("SDG")
	if len(circleMessage.Args) != 1 || circleMessage.Args[0] != "0" || !bytes.Equal(circleMessage.Payload, sdgPayload) {
		t.Fatalf("unexpected circle SDG relay %#v %q", circleMessage.Args, circleMessage.Payload)
	}

	bobSecond := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}")
	defer bobSecond.conn.Close()
	bobSecond.expect("MSG")
	bobSecond.expect("UBX")
	bobSecond.send("CHG", "5", "NLN", "2788999228:48")
	bobSecond.expect("CHG")
	bobSecond.send("USR", "7", "SHA", "A", base64.StdEncoding.EncodeToString([]byte(bobTicket)))
	bobSecond.expect("USR")
	bobSecond.expect("NFY")
	bobSecond.sendPayload("ADL", []string{"8"}, adlPayload)
	bobSecond.expect("ADL")
	bobSecond.expect("NFY")
	bobSecond.expect("NFY")

	blockPayload := []byte(`<ml><d n="live.com"><c n="` + circleGUID(circleID) + `" l="4" t="9"/></d></ml>`)
	bob.sendPayload("ADL", []string{"10"}, blockPayload)
	bob.expect("ADL")
	secondDeviceRoster := bobSecond.expect("NFY")
	if !strings.Contains(string(secondDeviceRoster.Payload), "<id>1:alice@example.com</id>") {
		t.Fatalf("second device did not receive updated circle roster: %q", secondDeviceRoster.Payload)
	}
	offline := alice.expect("FLN")
	if len(offline.Args) != 2 || offline.Args[0] != circleAddress || offline.Args[1] != "0:0" {
		t.Fatalf("unexpected circle block FLN %#v", offline.Args)
	}
	blockedRoster := alice.expect("NFY")
	if strings.Contains(string(blockedRoster.Payload), "<id>1:bob@example.com</id>") || !strings.Contains(string(blockedRoster.Payload), "<id>1:alice@example.com</id>") {
		t.Fatalf("unexpected blocked circle roster %q", blockedRoster.Payload)
	}
	bob.sendPayload("RML", []string{"11"}, blockPayload)
	bob.expect("RML")
	unblocked := alice.expect("NLN")
	if len(unblocked.Args) < 3 || unblocked.Args[0] != "BSY" || unblocked.Args[1] != circleAddress {
		t.Fatalf("unexpected circle unblock NLN %#v", unblocked.Args)
	}

	breakBody := `<abHandle><abId>` + guid + `</abId><Puid>0</Puid><Cid>0</Cid></abHandle><contactId>` + userUUID("bob@example.com") + `</contactId><deleteContact>true</deleteContact><blockContact>false</blockContact>`
	breakResponse := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "BreakConnection", bobTokens[tokenDomainContacts], breakBody)
	breakData, err := io.ReadAll(breakResponse.Body)
	breakResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if breakResponse.StatusCode != http.StatusOK || !strings.Contains(string(breakData), "<BreakConnectionResponse") {
		t.Fatalf("circle BreakConnection status %d: %s", breakResponse.StatusCode, breakData)
	}
	leftOffline := alice.expect("FLN")
	if len(leftOffline.Args) != 2 || leftOffline.Args[0] != circleAddress {
		t.Fatalf("unexpected circle leave FLN %#v", leftOffline.Args)
	}
	leftNotification := alice.expect("NFY")
	if len(leftNotification.Args) != 1 || leftNotification.Args[0] != "DEL" || !strings.Contains(string(leftNotification.Payload), "Uri: /circle/roster(IM)/user(1:bob@example.com)") {
		t.Fatalf("unexpected circle leave NFY %#v %q", leftNotification.Args, leftNotification.Payload)
	}
	leftRoster := alice.expect("NFY")
	if strings.Contains(string(leftRoster.Payload), "<id>1:bob@example.com</id>") {
		t.Fatalf("circle leave roster still contains bob: %q", leftRoster.Payload)
	}

	carolBreakBody := `<abHandle><abId>` + guid + `</abId><Puid>0</Puid><Cid>0</Cid></abHandle><contactId>` + userUUID("carol@example.com") + `</contactId><deleteContact>true</deleteContact><blockContact>false</blockContact>`
	carolBreakResponse := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "BreakConnection", carolTokens[tokenDomainContacts], carolBreakBody)
	carolBreakData, err := io.ReadAll(carolBreakResponse.Body)
	carolBreakResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if carolBreakResponse.StatusCode != http.StatusOK || !strings.Contains(string(carolBreakData), "<BreakConnectionResponse") {
		t.Fatalf("unsubscribed circle BreakConnection status %d: %s", carolBreakResponse.StatusCode, carolBreakData)
	}
	unsubscribedNotification := alice.expect("NFY")
	if len(unsubscribedNotification.Args) != 1 || unsubscribedNotification.Args[0] != "DEL" || !strings.Contains(string(unsubscribedNotification.Payload), "Uri: /circle/roster(IM)/user(1:carol@example.com)") {
		t.Fatalf("unsubscribed circle leave did not notify deletion %#v %q", unsubscribedNotification.Args, unsubscribedNotification.Payload)
	}
	bob.conn.Close()
}

func TestCircleRosterRejectsDeclinedInvitee(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	aliceTokens, _ := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	carolTokens, _ := rstTokensAndSecret(t, cfg, "carol@example.com", "secret")
	created := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "CreateCircle", aliceTokens[tokenDomainContacts], `<Domain>1</Domain><HostedDomain>live.com</HostedDomain><Type>2</Type><IsPresenceEnabled>true</IsPresenceEnabled><MembershipAccess>0</MembershipAccess><DisplayName>Circle One</DisplayName><PublicDisplayName>Alice</PublicDisplayName>`)
	createdData, err := io.ReadAll(created.Body)
	created.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	createdXML, err := parseXMLTree(createdData)
	if err != nil {
		t.Fatal(err)
	}
	guid := xmlText(xmlFind(createdXML, "Id"))
	circleID := guid[len(guid)-12:]
	if err := store.AddCircleMember(circleID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.InviteCircleMember(circleID, "alice@example.com", "carol@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeclineCircleInvite(circleID, "carol@example.com"); err != nil {
		t.Fatal(err)
	}
	response := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindContactsPaged", carolTokens[tokenDomainContacts], `<abId>`+guid+`</abId><abView>MessengerClient8</abView><extendedContent>AB</extendedContent>`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("declined invitee circle roster status %d", response.StatusCode)
	}
}

func TestAddressBookSyncSignalBridgesAcrossEndpointDialects(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	tokens, secret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	token := tokens[tokenDomainMessengerClear]
	modernEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	legacyEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	modern := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", token, secret, modernEndpoint)
	legacy := loginMSNPSSO(t, cfg, "MSNP16", "alice@example.com", token, secret, legacyEndpoint)
	legacy.send("CHG", "5", "NLN", "0:0")
	legacy.expect("CHG")

	legacyPayload := []byte("please sync with ABCH")
	legacy.sendPayload("UUN", []string{"7", "alice@example.com", "6"}, legacyPayload)
	legacy.expect("UUN")
	modernFrame := modern.expect("SDG")
	if !strings.Contains(string(modernFrame.Payload), "Message-Type: Signal/ForceAbchSync") || !bytes.HasSuffix(modernFrame.Payload, legacyPayload) {
		t.Fatalf("legacy address-book sync notification did not bridge to MSNP21 %q", modernFrame.Payload)
	}

	modernPayload := []byte("sync again")
	sdg := []byte("Routing: 1.0\r\nTo: 1:alice@example.com\r\nFrom: 1:alice@example.com;epid=" + modernEndpoint + "\r\nService-Channel: PD\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/ForceAbchSync\r\nContent-Length: " + fmt.Sprint(len(modernPayload)) + "\r\n\r\n" + string(modernPayload))
	modern.sendPayload("SDG", []string{"31"}, sdg)
	legacyFrame := legacy.expect("UBN")
	if len(legacyFrame.Args) != 2 || legacyFrame.Args[1] != "6" || !bytes.Equal(legacyFrame.Payload, modernPayload) {
		t.Fatalf("MSNP21 address-book sync signal did not bridge to legacy %#v %q", legacyFrame.Args, legacyFrame.Payload)
	}

	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	bobModernEndpoint := "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}"
	bobLegacyEndpoint := "{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"
	bobModern := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobModernEndpoint)
	bobModernSecondEndpoint := "{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}"
	bobModernSecond := loginMSNPSSO(t, cfg, "MSNP21", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobModernSecondEndpoint)
	bobLegacy := loginMSNPSSO(t, cfg, "MSNP16", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobLegacyEndpoint)
	crossPayload := []byte("cross-account sync")
	crossSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid=" + modernEndpoint + "\r\nService-Channel: PD\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/ForceAbchSync\r\nContent-Length: " + fmt.Sprint(len(crossPayload)) + "\r\n\r\n" + string(crossPayload))
	modern.sendPayload("SDG", []string{"32"}, crossSDG)
	modern.expect("201")
	selfPayload := []byte("bob self sync")
	selfSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:bob@example.com;epid=" + bobModernEndpoint + "\r\nService-Channel: PD\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/ForceAbchSync\r\nContent-Length: " + fmt.Sprint(len(selfPayload)) + "\r\n\r\n" + string(selfPayload))
	bobModern.sendPayload("SDG", []string{"33"}, selfSDG)
	bobModernFrame := bobModernSecond.expect("SDG")
	if !bytes.HasSuffix(bobModernFrame.Payload, selfPayload) {
		t.Fatalf("cross-account address-book sync signal reached a modern endpoint %q", bobModernFrame.Payload)
	}
	bobLegacyFrame := bobLegacy.expect("UBN")
	if !bytes.Equal(bobLegacyFrame.Payload, selfPayload) {
		t.Fatalf("cross-account address-book sync signal reached a legacy endpoint %q", bobLegacyFrame.Payload)
	}
}

func TestMSNP21SwitchboardInterop(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, membership := range []struct{ owner, email, name string }{
		{"alice@example.com", "bob@example.com", "Bob"},
		{"bob@example.com", "alice@example.com", "Alice"},
	} {
		if _, err := store.AddContact(membership.owner, "FL", membership.email, membership.name); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddContact(membership.owner, "AL", membership.email, membership.name); err != nil {
			t.Fatal(err)
		}
	}
	aliceTokens, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceTokens[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	defer alice.conn.Close()
	sendMSNP21UserPUT(t, alice, "alice@example.com", aliceEndpoint, "5", `<user><s n="IM"><Status>NLN</Status></s></user>`)
	bob := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer bob.conn.Close()
	bob.send("CHG", "5", "NLN", "2788999228:48")
	bob.expect("CHG")

	firstBody := "hello legacy switchboard"
	firstSDG := msnp21GroupSDGPayload("1:bob@example.com", "alice@example.com", aliceEndpoint, firstBody)
	alice.sendPayload("SDG", []string{"6"}, firstSDG)
	rng := bob.expect("RNG")
	if len(rng.Args) < 6 || rng.Args[4] != "alice@example.com" {
		t.Fatalf("unexpected bridge RNG args %#v", rng.Args)
	}
	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer bobSB.conn.Close()
	bobSB.send("ANS", "1", "bob@example.com;"+bobEndpoint, rng.Args[3], rng.Args[0])
	iro := bobSB.expect("IRO")
	if len(iro.Args) < 5 || iro.Args[3] != "alice@example.com" {
		t.Fatalf("unexpected bridge roster entry %#v", iro.Args)
	}
	bobSB.expect("ANS")
	bridgedText := bobSB.expect("MSG")
	if len(bridgedText.Args) < 2 || bridgedText.Args[0] != "alice@example.com" || !strings.Contains(string(bridgedText.Payload), firstBody) {
		t.Fatalf("unexpected MSNP21-to-switchboard message %#v %q", bridgedText.Args, bridgedText.Payload)
	}

	legacyBody := "hello msnp21"
	legacyPayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nX-MMS-IM-Format: FN=Segoe%20UI; EF=; CO=0; CS=86; PF=22\r\n\r\n" + legacyBody)
	bobSB.sendPayload("MSG", []string{"2", "A"}, legacyPayload)
	bobSB.expect("ACK")
	sdg := alice.expect("SDG")
	sdgText := string(sdg.Payload)
	if !strings.Contains(sdgText, "From: 1:bob@example.com;epid="+msnp21ZeroEndpoint) || !strings.Contains(sdgText, "Message-Type: Text") || !strings.HasSuffix(sdgText, legacyBody) {
		t.Fatalf("unexpected switchboard-to-MSNP21 message %q", sdgText)
	}
	zeroReplyBody := "reply to zero endpoint"
	zeroReply := msnp21GroupSDGPayload("1:bob@example.com;epid="+msnp21ZeroEndpoint, "alice@example.com", aliceEndpoint, zeroReplyBody)
	alice.sendPayload("SDG", []string{"60"}, zeroReply)
	zeroLegacy := bobSB.expect("MSG")
	if !strings.Contains(string(zeroLegacy.Payload), zeroReplyBody) {
		t.Fatalf("zero-endpoint MSNP21 reply did not bridge %q", zeroLegacy.Payload)
	}

	typingPayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/x-msmsgscontrol\r\nTypingUser: bob@example.com\r\n\r\n\r\n")
	bobSB.sendPayload("MSG", []string{"20", "A"}, typingPayload)
	bobSB.expect("ACK")
	typingSDG := alice.expect("SDG")
	if !strings.Contains(string(typingSDG.Payload), "Message-Type: Control/Typing") {
		t.Fatalf("legacy typing notification did not bridge %q", typingSDG.Payload)
	}
	nudgeBody := "\r\n"
	nudgeSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid=" + aliceEndpoint + "\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Nudge\r\nContent-Type: Text/plain; charset=UTF-8\r\nContent-Length: " + fmt.Sprint(len(nudgeBody)) + "\r\n\r\n" + nudgeBody)
	alice.sendPayload("SDG", []string{"61"}, nudgeSDG)
	nudgeMSG := bobSB.expect("MSG")
	if !strings.Contains(string(nudgeMSG.Payload), "Content-Type: text/x-msnmsgr-datacast") || !strings.Contains(string(nudgeMSG.Payload), "ID: 1") {
		t.Fatalf("MSNP21 nudge did not bridge %q", nudgeMSG.Payload)
	}

	emoticonBody := "smile\t<msnobj Creator=\"bob@example.com\" Type=\"2\" SHA1D=\"abc\"/>"
	emoticonPayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/x-mms-emoticon\r\n\r\n" + emoticonBody)
	bobSB.sendPayload("MSG", []string{"21", "A"}, emoticonPayload)
	bobSB.expect("ACK")
	emoticonSDG := alice.expect("SDG")
	if !strings.Contains(string(emoticonSDG.Payload), "Message-Type: CustomEmoticon") || !strings.Contains(string(emoticonSDG.Payload), "Content-Type: text/x-mms-emoticon") || !strings.HasSuffix(string(emoticonSDG.Payload), emoticonBody) {
		t.Fatalf("legacy custom emoticon did not bridge %q", emoticonSDG.Payload)
	}
	legacyWinkObject := `<msnobj Creator="bob@example.com" Type="8" SHA1D="winkdata" Location="0" Friendly="wink"/>`
	legacyWinkPayload := []byte("MIME-Version: 1.0\r\nContent-Type: text/x-msnmsgr-datacast\r\n\r\nID: 2\r\nData: " + legacyWinkObject + "\r\n")
	bobSB.sendPayload("MSG", []string{"22", "A"}, legacyWinkPayload)
	bobSB.expect("ACK")
	legacyWinkSDG := alice.expect("SDG")
	if !strings.Contains(string(legacyWinkSDG.Payload), "Message-Type: Wink") || !strings.HasSuffix(string(legacyWinkSDG.Payload), legacyWinkObject) {
		t.Fatalf("legacy wink did not bridge %q", legacyWinkSDG.Payload)
	}
	winkObject := `<msnobj Creator="alice@example.com" Type="8" SHA1D="winkdata" Location="0" Friendly="wink"/>`
	winkSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid=" + aliceEndpoint + "\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Wink\r\nContent-Type: Text/plain; charset=UTF-8\r\nContent-Length: " + fmt.Sprint(len(winkObject)) + "\r\n\r\n" + winkObject)
	alice.sendPayload("SDG", []string{"62"}, winkSDG)
	winkMSG := bobSB.expect("MSG")
	if !strings.Contains(string(winkMSG.Payload), "Content-Type: text/x-msnmsgr-datacast") || !strings.Contains(string(winkMSG.Payload), "ID: 2\r\nData: "+winkObject) {
		t.Fatalf("MSNP21 wink did not bridge %q", winkMSG.Payload)
	}

	legacyP2PFrame := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	legacyP2P := append([]byte("MIME-Version: 1.0\r\nContent-Type: application/x-msnmsgrp2p\r\nP2P-Dest: alice@example.com\r\n\r\n"), legacyP2PFrame...)
	bobSB.sendPayload("MSG", []string{"23", "D"}, legacyP2P)
	bobSB.expect("ACK")
	p2pSDG := alice.expect("SDG")
	if !strings.Contains(string(p2pSDG.Payload), "Message-Type: Data") || !strings.Contains(string(p2pSDG.Payload), "Bridging-Offsets: 0") || !bytes.HasSuffix(p2pSDG.Payload, legacyP2PFrame) {
		t.Fatalf("legacy P2P data did not bridge %q", p2pSDG.Payload)
	}
	p2pChunks := []byte("aaaabbbbb")
	p2pDataSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid=" + aliceEndpoint + "\r\nService-Channel: PE\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Data\r\nContent-Type: application/x-msnmsgrp2p\r\nContent-Transfer-Encoding: binary\r\nBridging-Offsets: 0,4\r\nContent-Length: " + fmt.Sprint(len(p2pChunks)) + "\r\n\r\n" + string(p2pChunks))
	alice.sendPayload("SDG", []string{"63"}, p2pDataSDG)
	firstP2P := bobSB.expect("MSG")
	if !strings.Contains(string(firstP2P.Payload), "P2P-Dest: bob@example.com") || !bytes.HasSuffix(firstP2P.Payload, []byte("aaaa")) {
		t.Fatalf("first MSNP21 P2P chunk did not bridge %q", firstP2P.Payload)
	}
	secondP2P := bobSB.expect("MSG")
	if !bytes.HasSuffix(secondP2P.Payload, []byte("bbbbb")) {
		t.Fatalf("second MSNP21 P2P chunk did not bridge %q", secondP2P.Payload)
	}

	slp := []byte("INVITE MSNMSGR:bob@example.com MSNSLP/1.0\r\nTo: <msnmsgr:bob@example.com>\r\nFrom: <msnmsgr:alice@example.com>\r\nContent-Length: 0\r\n\r\n")
	signalSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid=" + aliceEndpoint + "\r\nService-Channel: PE\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/P2P\r\nContent-Length: " + fmt.Sprint(len(slp)) + "\r\n\r\n" + string(slp))
	alice.sendPayload("SDG", []string{"64"}, signalSDG)
	signalUBN := bob.expect("UBN")
	if len(signalUBN.Args) != 2 || signalUBN.Args[1] != "3" || string(signalUBN.Payload) != string(slp) {
		t.Fatalf("MSNP21 P2P signal did not bridge %#v %q", signalUBN.Args, signalUBN.Payload)
	}
	bob.sendPayload("UUN", []string{"7", "alice@example.com", "3"}, slp)
	bob.expect("UUN")
	reverseSignal := alice.expect("SDG")
	if !strings.Contains(string(reverseSignal.Payload), "Message-Type: Signal/P2P") || !strings.Contains(string(reverseSignal.Payload), "From: 1:bob@example.com;epid="+msnp21ZeroEndpoint) || !bytes.HasSuffix(reverseSignal.Payload, slp) {
		t.Fatalf("legacy P2P signal did not bridge %q", reverseSignal.Payload)
	}

	turnPayload := []byte("ACK MSNMSGR:alice@example.com MSNSLP/1.0\r\nContent-Type: application/x-msnmsgr-turnsetup\r\nContent-Length: 0\r\n\r\n")
	bob.sendPayload("UUN", []string{"8", "alice@example.com", "10"}, turnPayload)
	bob.expect("UUN")
	turnSignal := alice.expect("SDG")
	if !strings.Contains(string(turnSignal.Payload), "Message-Type: Signal/Turn") || !bytes.HasSuffix(turnSignal.Payload, turnPayload) {
		t.Fatalf("legacy TURN setup did not bridge %q", turnSignal.Payload)
	}
	reverseTurnSDG := []byte("Routing: 1.0\r\nTo: 1:bob@example.com\r\nFrom: 1:alice@example.com;epid=" + aliceEndpoint + "\r\nService-Channel: PE\r\nOptions: 0\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Signal/Turn\r\nContent-Length: " + fmt.Sprint(len(turnPayload)) + "\r\n\r\n" + string(turnPayload))
	alice.sendPayload("SDG", []string{"65"}, reverseTurnSDG)
	reverseTurnUBN := bob.expect("UBN")
	if len(reverseTurnUBN.Args) != 2 || reverseTurnUBN.Args[1] != "10" || string(reverseTurnUBN.Payload) != string(turnPayload) {
		t.Fatalf("MSNP21 TURN setup did not bridge %#v %q", reverseTurnUBN.Args, reverseTurnUBN.Payload)
	}

	bobSB.send("OUT")
	bobSB.expectClosed()

	bob.send("XFR", "6", "SB")
	xfr := bob.expect("XFR")
	if len(xfr.Args) < 5 {
		t.Fatalf("unexpected legacy switchboard XFR %#v", xfr.Args)
	}
	creatorSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer creatorSB.conn.Close()
	creatorSB.send("USR", "1", "bob@example.com;"+bobEndpoint, xfr.Args[4])
	creatorSB.expect("USR")
	creatorSB.send("CAL", "2", "alice@example.com")
	creatorSB.expect("CAL")
	creatorSB.sendPayload("MSG", []string{"3", "A"}, legacyPayload)
	creatorSB.expect("ACK")
	invitedSDG := alice.expect("SDG")
	if !strings.Contains(string(invitedSDG.Payload), legacyBody) {
		t.Fatalf("legacy invitation message did not reach MSNP21 %q", invitedSDG.Payload)
	}
	replyBody := "reply through bridge"
	alice.sendPayload("SDG", []string{"7"}, msnp21GroupSDGPayload("1:bob@example.com", "alice@example.com", aliceEndpoint, replyBody))
	reply := creatorSB.expect("MSG")
	if !strings.Contains(string(reply.Payload), replyBody) {
		t.Fatalf("MSNP21 reply did not reach inviting switchboard %q", reply.Payload)
	}
	alice.conn.Close()
	bye := creatorSB.expect("BYE")
	if len(bye.Args) == 0 || bye.Args[0] != "alice@example.com" {
		t.Fatalf("unexpected bridge signout BYE %#v", bye.Args)
	}
}

func TestBridgeReinvitesReplacementLegacySession(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, membership := range []struct{ owner, email, name string }{
		{"alice@example.com", "bob@example.com", "Bob"},
		{"bob@example.com", "alice@example.com", "Alice"},
	} {
		if _, err := store.AddContact(membership.owner, "FL", membership.email, membership.name); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddContact(membership.owner, "AL", membership.email, membership.name); err != nil {
			t.Fatal(err)
		}
	}
	aliceTokens, aliceSecret := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	bobTokens, bobSecret := rstTokensAndSecret(t, cfg, "bob@example.com", "secret")
	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	alice := loginMSNPSSO(t, cfg, "MSNP21", "alice@example.com", aliceTokens[tokenDomainMessengerClear], aliceSecret, aliceEndpoint)
	defer alice.conn.Close()
	sendMSNP21UserPUT(t, alice, "alice@example.com", aliceEndpoint, "5", `<user><s n="IM"><Status>NLN</Status></s></user>`)
	bob := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	bob.send("CHG", "5", "NLN", "2788999228:48")
	bob.expect("CHG")

	firstBody := "first bridged message"
	alice.sendPayload("SDG", []string{"6"}, msnp21GroupSDGPayload("1:bob@example.com", "alice@example.com", aliceEndpoint, firstBody))
	firstRNG := bob.expect("RNG")
	if len(firstRNG.Args) < 6 || firstRNG.Args[4] != "alice@example.com" {
		t.Fatalf("unexpected initial bridge RNG %#v", firstRNG.Args)
	}
	bob.send("OUT")
	bob.expectEventuallyClosed()

	replacement := loginMSNPSSO(t, cfg, "MSNP18", "bob@example.com", bobTokens[tokenDomainMessengerClear], bobSecret, bobEndpoint)
	defer replacement.conn.Close()
	replacement.send("CHG", "5", "NLN", "2788999228:48")
	replacement.expect("CHG")
	secondBody := "second bridged message"
	alice.sendPayload("SDG", []string{"7"}, msnp21GroupSDGPayload("1:bob@example.com", "alice@example.com", aliceEndpoint, secondBody))
	secondRNG := replacement.expect("RNG")
	if len(secondRNG.Args) < 6 || secondRNG.Args[4] != "alice@example.com" || secondRNG.Args[3] == firstRNG.Args[3] {
		t.Fatalf("replacement legacy session was not reinvited %#v first=%#v", secondRNG.Args, firstRNG.Args)
	}
}

type gatewayTestClient struct {
	t         *testing.T
	baseURL   string
	sessionID string
	incoming  bytes.Buffer
	reader    *bufio.Reader
	closed    bool
}

func openGatewayTestClient(t *testing.T, cfg Config, serverType string) *gatewayTestClient {
	t.Helper()
	return openGatewayTestClientWithBody(t, cfg, serverType, nil)
}

func openGatewayTestClientWithBody(t *testing.T, cfg Config, serverType string, body []byte) *gatewayTestClient {
	t.Helper()
	g := &gatewayTestClient{t: t, baseURL: "http://" + cfg.HTTPAuthAddr + "/gateway/gateway.dll"}
	g.reader = bufio.NewReader(&g.incoming)
	g.post("Action=open&Server="+serverType+"&IP=127.0.0.1", body, nil)
	if g.sessionID == "" {
		t.Fatal("gateway response did not include a session ID")
	}
	return g
}

func (g *gatewayTestClient) post(action string, body []byte, headers map[string]string) {
	g.t.Helper()
	endpoint := g.baseURL + "?" + action
	if action != "" {
		endpoint += "&"
	}
	if g.sessionID != "" {
		endpoint += "SessionID=" + g.sessionID
	}
	wireBody := body
	if strings.EqualFold(headers["Content-Encoding"], "gzip") {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(body); err != nil {
			g.t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			g.t.Fatal(err)
		}
		wireBody = compressed.Bytes()
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(wireBody))
	if err != nil {
		g.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-msn-messenger")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		g.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		g.t.Fatalf("gateway status %d: %s", resp.StatusCode, string(responseBody))
	}
	for _, part := range strings.Split(resp.Header.Get("X-MSN-Messenger"), ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(key, "SessionID") {
			g.sessionID = value
		}
		if strings.EqualFold(key, "Session") && strings.EqualFold(value, "close") {
			g.closed = true
		}
	}
	_, _ = g.incoming.Write(responseBody)
}

func (g *gatewayTestClient) send(command string, args ...string) {
	g.t.Helper()
	var buf bytes.Buffer
	if err := msnp.WriteMessage(bufio.NewWriter(&buf), command, args...); err != nil {
		g.t.Fatal(err)
	}
	g.post("", buf.Bytes(), nil)
}

func (g *gatewayTestClient) sendWithHeaders(command string, args []string, headers map[string]string) {
	g.t.Helper()
	var buf bytes.Buffer
	if err := msnp.WriteMessage(bufio.NewWriter(&buf), command, args...); err != nil {
		g.t.Fatal(err)
	}
	g.post("", buf.Bytes(), headers)
}

func (g *gatewayTestClient) sendPayload(command string, args []string, payload []byte) {
	g.t.Helper()
	g.sendPayloadWithHeaders(command, args, payload, nil)
}

func (g *gatewayTestClient) sendPayloadWithHeaders(command string, args []string, payload []byte, headers map[string]string) {
	g.t.Helper()
	var buf bytes.Buffer
	if err := msnp.WritePayload(bufio.NewWriter(&buf), command, args, payload); err != nil {
		g.t.Fatal(err)
	}
	g.post("", buf.Bytes(), headers)
}

func (g *gatewayTestClient) poll(lifespan int) {
	g.t.Helper()
	action := "Action=poll"
	if lifespan > 0 {
		action += "&Lifespan=" + fmt.Sprint(lifespan)
	}
	g.post(action, nil, nil)
}

func (g *gatewayTestClient) expect(command string) *msnp.Message {
	g.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		msg, err := msnp.ReadMessage(g.reader)
		if err == nil {
			if msg.Command == command {
				return msg
			}
			continue
		}
		lastErr = err
		g.poll(0)
		time.Sleep(10 * time.Millisecond)
	}
	g.t.Fatalf("waiting for %s: %v", command, lastErr)
	return nil
}

func TestHTTPGatewayLegacyLogin(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	alice := openGatewayTestClient(t, cfg, "NS")
	alice.send("VER", "1", "MSNP5", "CVR0")
	alice.expect("VER")
	alice.send("INF", "2")
	alice.expect("INF")
	alice.send("USR", "3", "MD5", "I", "alice@example.com")
	challenge := alice.expect("USR")
	if len(challenge.Args) < 4 {
		t.Fatalf("unexpected gateway challenge args %#v", challenge.Args)
	}
	user, err := store.GetUser("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	alice.send("USR", "4", "MD5", "S", LegacyMD5(user.Salt, "secret"))
	response := alice.expect("USR")
	if len(response.Args) < 3 || response.Args[1] != "OK" || response.Args[2] != "alice@example.com" {
		t.Fatalf("unexpected gateway login response %#v", response.Args)
	}
}

func TestHTTPGatewayWEBLogin(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token := passportLoginToken(t, cfg, "alice@example.com", "secret")
	alice := openGatewayTestClient(t, cfg, "NS")
	alice.send("VER", "1", "MSNP16", "CVR0")
	alice.expect("VER")
	alice.sendWithHeaders("USR", []string{"2", "WEB", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"}, map[string]string{
		"X-MSN-Auth":         "Use-X-MSN-SslAuthToken",
		"X-MSN-SslAuthToken": token,
	})
	response := alice.expect("USR")
	if len(response.Args) < 3 || response.Args[1] != "OK" || response.Args[2] != "alice@example.com" {
		t.Fatalf("unexpected WEB login response %#v", response.Args)
	}
	profile := alice.expect("MSG")
	profileText := string(profile.Payload)
	if strings.Contains(profileText, "MSPAuth: "+token) {
		t.Fatalf("WEB profile reused the short-lived sign-in token %q", profile.Payload)
	}
	if !strings.Contains(profileText, "ClientIP: 127.0.0.1") || strings.Contains(profileText, "ClientPort: \r") {
		t.Fatalf("WEB profile missing gateway client endpoint %q", profileText)
	}
	mspAuthStart := strings.Index(profileText, "MSPAuth: ")
	if mspAuthStart < 0 {
		t.Fatalf("WEB profile missing MSPAuth credential %q", profileText)
	}
	profileTokenStart := mspAuthStart + len("MSPAuth: ")
	if len(profileText) < profileTokenStart+authTokenLength {
		t.Fatalf("WEB profile MSPAuth credential is truncated %q", profileText)
	}
	profileToken := profileText[profileTokenStart : profileTokenStart+authTokenLength]
	cookieResponse := soapServiceRequestWithCookie(t, cfg, "/abservice/abservice.asmx", "ABFindAll", "", `<abId>00000000-0000-0000-0000-000000000000</abId>`, profileToken+mspAuthTicketSuffix)
	cookieResponse.Body.Close()
	if cookieResponse.StatusCode != http.StatusOK {
		t.Fatalf("WEB profile MSPAuth cookie rejected by address book: %d", cookieResponse.StatusCode)
	}

	second := openGatewayTestClient(t, cfg, "NS")
	second.send("VER", "1", "MSNP16", "CVR0")
	second.expect("VER")
	second.sendWithHeaders("USR", []string{"2", "WEB", "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"}, map[string]string{
		"X-MSN-Auth":         "Use-X-MSN-SslAuthToken",
		"X-MSN-SslAuthToken": profileToken,
	})
	second.expect("911")

	alice.send("XFR", "9", "NS")
	xfr := alice.expect("XFR")
	if len(xfr.Args) != 5 || xfr.Args[1] != "NS" || xfr.Args[2] != cfg.HTTPAuthAddr || xfr.Args[3] != "G" || xfr.Args[4] != "D" {
		t.Fatalf("unexpected gateway XFR NS args %#v", xfr.Args)
	}
}

func TestHTTPGatewayMSNP22WEBLogin(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token := passportLoginToken(t, cfg, "alice@example.com", "secret")
	alice := openGatewayTestClient(t, cfg, "NS")
	alice.sendWithHeaders("VER", []string{"1", "MSNP22", "CVR0"}, map[string]string{"Content-Encoding": "gzip"})
	ver := alice.expect("VER")
	if len(ver.Args) != 2 || ver.Args[1] != "MSNP22" {
		t.Fatalf("unexpected MSNP22 VER response %#v", ver.Args)
	}
	alice.send("CVR", "2", "0x0809", "winnt", "6.2.0", "i386", "MoShClient", "16.4.4206.0722", "MoShClient", "alice@example.com", "0")
	cvr := alice.expect("CVR")
	if len(cvr.Args) != 6 || cvr.Args[1] != "1.0.0000" || cvr.Args[2] != "1.0.0000" || cvr.Args[3] != "1.0.0000" {
		t.Fatalf("unexpected MSNP22 CVR response %#v", cvr.Args)
	}
	alice.sendWithHeaders("USR", []string{"3", "WEB", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"}, map[string]string{
		"X-MSN-Auth":         "Use-X-MSN-SslAuthToken",
		"X-MSN-SslAuthToken": token,
	})
	response := alice.expect("USR")
	if len(response.Args) < 4 || response.Args[1] != "OK" || response.Args[2] != "alice@example.com" {
		t.Fatalf("unexpected MSNP22 WEB login response %#v", response.Args)
	}
	alice.send("FSL", "4", "1025", "3")
	fsl := alice.expect("FSL")
	if len(fsl.Args) != 1 || fsl.Args[0] != "4" {
		t.Fatalf("unexpected MSNP22 FSL response %#v", fsl.Args)
	}
}

func TestSkypeWebTokenProfilesAndContacts(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	personalStatus := "feeling nostalgic"
	if err := store.UpdateStorageProfile("bob@example.com", nil, &personalStatus); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveUserTile("bob@example.com", "image/png", []byte("fake-static-png"), []byte("fake-small-png"), "", nil); err != nil {
		t.Fatal(err)
	}
	accessToken, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainSkype, "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.PostForm("http://"+cfg.HTTPAuthAddr+"/rps/skypetoken", url.Values{
		"access_token":  {accessToken},
		"partner":       {"999"},
		"scopes":        {"client"},
		"clientVersion": {"0/7.12.0.101/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tokenResponse struct {
		SkypeToken string `json:"skypetoken"`
		ExpiresIn  int    `json:"expiresIn"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResponse); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || tokenResponse.SkypeToken == "" || tokenResponse.ExpiresIn <= 0 {
		t.Fatalf("unexpected Skype token response status=%d body=%+v", resp.StatusCode, tokenResponse)
	}

	request, err := http.NewRequest(http.MethodGet, "http://"+cfg.HTTPAuthAddr+"/users/self/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Skypetoken", tokenResponse.SkypeToken)
	resp, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&profile); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || profile["username"] != "live:alice" || profile["displayname"] != "Alice" {
		t.Fatalf("unexpected Skype self profile status=%d body=%v", resp.StatusCode, profile)
	}

	request, err = http.NewRequest(http.MethodGet, "http://"+cfg.HTTPAuthAddr+"/contacts/v2/users/live:alice/contacts", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Skypetoken", tokenResponse.SkypeToken)
	resp, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var contactsResponse struct {
		Contacts []struct {
			MRI         string `json:"mri"`
			DisplayName string `json:"display_name"`
			Authorized  bool   `json:"authorized"`
			Blocked     bool   `json:"blocked"`
			Profile     struct {
				Mood      string `json:"mood"`
				AvatarURL string `json:"avatar_url"`
			} `json:"profile"`
		} `json:"contacts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&contactsResponse); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(contactsResponse.Contacts) != 1 || contactsResponse.Contacts[0].MRI != "8:live:bob" || contactsResponse.Contacts[0].DisplayName != "Bob" || !contactsResponse.Contacts[0].Authorized || contactsResponse.Contacts[0].Blocked {
		t.Fatalf("unexpected Skype contacts status=%d body=%+v", resp.StatusCode, contactsResponse)
	}
	if contactsResponse.Contacts[0].Profile.Mood != personalStatus || !strings.Contains(contactsResponse.Contacts[0].Profile.AvatarURL, "/storage/usertile/"+deterministicCID("bob@example.com")+"/static") {
		t.Fatalf("Skype contacts missing roaming mood/avatar: %+v", contactsResponse.Contacts[0].Profile)
	}
	tileResp, err := http.Get("http://" + cfg.HTTPAuthAddr + "/storage/usertile/" + deterministicCID("bob@example.com") + "/static")
	if err != nil {
		t.Fatal(err)
	}
	tileBytes, err := io.ReadAll(tileResp.Body)
	tileResp.Body.Close()
	if err != nil || tileResp.StatusCode != http.StatusOK || !bytes.Equal(tileBytes, []byte("fake-static-png")) {
		t.Fatalf("Skype avatar tile URL did not serve tile bytes: status=%v err=%v", tileResp.StatusCode, err)
	}

	request, err = http.NewRequest(http.MethodGet, "http://"+cfg.HTTPAuthAddr+"/users/live:bob/profile/public", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Skypetoken", tokenResponse.SkypeToken)
	resp, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var publicProfile map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&publicProfile); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || publicProfile["mood"] != personalStatus || !strings.Contains(publicProfile["avatarUrl"], "/storage/usertile/") {
		t.Fatalf("unexpected Skype public profile status=%d body=%v", resp.StatusCode, publicProfile)
	}
}

func TestSkypeLegacyLoginToken(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	verifier := skypeLoginVerifier("alice", "secret")
	for _, username := range []string{"alice", "live:alice"} {
		if username == "live:alice" {
			verifier = skypeLoginVerifier("live:alice", "secret")
		}
		resp, err := http.PostForm("http://"+cfg.HTTPAuthAddr+"/login/skypetoken", url.Values{
			"username":     {username},
			"passwordHash": {verifier},
			"scopes":       {"client"},
		})
		if err != nil {
			t.Fatal(err)
		}
		var tokenResponse struct {
			SkypeToken string `json:"skypetoken"`
			ExpiresIn  int    `json:"expiresIn"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&tokenResponse); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || tokenResponse.SkypeToken == "" {
			t.Fatalf("legacy Skype login for %s failed status=%d body=%+v", username, resp.StatusCode, tokenResponse)
		}
		if _, err := store.AuthenticateTokenIdentity(tokenResponse.SkypeToken, tokenDomainSkypeWeb); err != nil {
			t.Fatalf("legacy Skype token not accepted for %s: %v", username, err)
		}
	}
	wrongVerifier := skypeLoginVerifier("alice", "wrong-password")
	resp, err := http.PostForm("http://"+cfg.HTTPAuthAddr+"/login/skypetoken", url.Values{
		"username":     {"alice"},
		"passwordHash": {wrongVerifier},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong Skype password status %d", resp.StatusCode)
	}

	if err := store.UpdatePassword("alice@example.com", "rotated"); err != nil {
		t.Fatal(err)
	}
	resp, err = http.PostForm("http://"+cfg.HTTPAuthAddr+"/login/skypetoken", url.Values{
		"username":     {"alice"},
		"passwordHash": {skypeLoginVerifier("alice", "rotated")},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotated Skype password status %d", resp.StatusCode)
	}
	resp, err = http.PostForm("http://"+cfg.HTTPAuthAddr+"/login/skypetoken", url.Values{
		"username":     {"alice"},
		"passwordHash": {skypeLoginVerifier("alice", "secret")},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale Skype verifier accepted after password rotation, status %d", resp.StatusCode)
	}
}

func TestSkypeWebContactMutations(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	aliceToken, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainSkypeWeb, "")
	if err != nil {
		t.Fatal(err)
	}
	carolToken, err := store.CreateAuthTokenWithSecret("carol@example.com", time.Hour, tokenDomainSkypeWeb, "")
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, token string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+cfg.HTTPAuthAddr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Skypetoken", token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	if resp := request(http.MethodPut, "/users/self/contacts/auth-request/live:carol", aliceToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("Skype contact request status %d", resp.StatusCode)
	}
	if pending, err := store.IsPendingMembership("carol@example.com", "alice@example.com"); err != nil || !pending {
		t.Fatalf("Skype contact request did not create pending membership: %v %v", pending, err)
	}
	if resp := request(http.MethodPut, "/users/self/contacts/auth-request/live:alice/accept", carolToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("Skype contact accept status %d", resp.StatusCode)
	}
	if pending, err := store.IsPendingMembership("carol@example.com", "alice@example.com"); err != nil || pending {
		t.Fatalf("Skype contact accept did not clear pending membership: %v %v", pending, err)
	}
	if flags, err := store.ContactFlags("carol@example.com", "alice@example.com"); err != nil || !flags.Forward {
		t.Fatalf("Skype contact accept did not add forward contact: %#v %v", flags, err)
	}
	if resp := request(http.MethodDelete, "/users/self/contacts/live:alice", carolToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("Skype contact delete status %d", resp.StatusCode)
	}
	if flags, err := store.ContactFlags("carol@example.com", "alice@example.com"); err != nil || flags.Forward {
		t.Fatalf("Skype contact delete left forward membership: %#v %v", flags, err)
	}

	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if resp := request(http.MethodPut, "/users/self/contacts/live:bob/block", aliceToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("Skype contact block status %d", resp.StatusCode)
	}
	if flags, err := store.ContactFlags("alice@example.com", "bob@example.com"); err != nil || flags.Allow || !flags.Block {
		t.Fatalf("Skype contact block produced wrong lists: %#v %v", flags, err)
	}
	if resp := request(http.MethodPut, "/users/self/contacts/live:bob/unblock", aliceToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("Skype contact unblock status %d", resp.StatusCode)
	}
	if flags, err := store.ContactFlags("alice@example.com", "bob@example.com"); err != nil || flags.Block {
		t.Fatalf("Skype contact unblock left block membership: %#v %v", flags, err)
	}

	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.IsPendingMembership("alice@example.com", "bob@example.com"); err != nil || !pending {
		t.Fatalf("test setup missing incoming contact request: %v %v", pending, err)
	}
	if resp := request(http.MethodPut, "/users/self/contacts/auth-request/live:bob/decline", aliceToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("Skype contact decline status %d", resp.StatusCode)
	}
	if pending, err := store.IsPendingMembership("alice@example.com", "bob@example.com"); err != nil || pending {
		t.Fatalf("Skype contact decline did not clear pending membership: %v %v", pending, err)
	}
}

func TestHTTPGatewayMSNP24ConnectAuthAndBind(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token := passportLoginToken(t, cfg, "alice@example.com", "secret")
	client := openGatewayTestClient(t, cfg, "NS")

	connectBody := `<connect><ver>2</ver><agent><os>winnt</os><osVer>5.2</osVer><proc>x86</proc><lcid>en-us</lcid></agent></connect>`
	client.sendPayload("CNT", []string{"1", "CON"}, msnp24Payload(nil, connectBody))
	cnt := client.expect("CNT")
	if len(cnt.Args) != 2 || cnt.Args[0] != "1" || cnt.Args[1] != "CON" || !bytes.HasPrefix(cnt.Payload, []byte("\r\n<connect-response>")) || !bytes.Contains(cnt.Payload, []byte("<nonce>")) {
		t.Fatalf("unexpected MSNP24 CNT response args=%#v payload=%q", cnt.Args, cnt.Payload)
	}

	cookie := "MSPAuth=" + url.QueryEscape("t="+token+"&p=")
	authBody := `<user><uic>dGVzdA==</uic><web-compact-ticket /></user>`
	client.sendPayloadWithHeaders("ATH", []string{"2", `CON\USER`}, msnp24Payload(nil, authBody), map[string]string{
		"X-MSN-Auth": "Use-Cookie",
		"Cookie":     cookie,
	})
	ath := client.expect("ATH")
	if len(ath.Args) != 2 || !bytes.Contains(ath.Payload, []byte("<new-thread-allowed>true</new-thread-allowed>")) {
		t.Fatalf("unexpected MSNP24 ATH response args=%#v payload=%q", ath.Args, ath.Payload)
	}

	endpoint := "{006213CD-00B8-7E9C-0022-DF0D0013802A}"
	bindBody := `<msgr><ver>2</ver><client><name>msgrliboutlook</name><ver>6.4.0.0</ver></client><epid>` + endpoint + `</epid></msgr>`
	client.sendPayload("BND", []string{"3", `CON\MSGR`}, msnp24Payload(nil, bindBody))
	bnd := client.expect("BND")
	for _, expected := range [][]byte{
		[]byte("UtcTime: "),
		[]byte("\r\nSet-Registration: "),
		[]byte("\r\nRegistration-Token-Expiry: "),
		[]byte("\r\nContext: "),
		[]byte("<msgr-response><ver>2</ver>"),
	} {
		if !bytes.Contains(bnd.Payload, expected) {
			t.Fatalf("MSNP24 BND response missing %q in %q", expected, bnd.Payload)
		}
	}

	bndHeaders, bndBody := msnp24SplitPayload(bnd.Payload)
	registration := bndHeaders["set-registration"]
	if registration == "" {
		t.Fatalf("MSNP24 BND response missing registration header %q", bnd.Payload)
	}
	bindResponse, err := parseXMLTree(bndBody)
	if err != nil {
		t.Fatalf("MSNP24 BND response XML invalid: %v", err)
	}
	nonce := xmlText(xmlChild(bindResponse, "nonce"))
	if nonce == "" {
		t.Fatalf("MSNP24 BND response missing nonce %q", bnd.Payload)
	}
	challengeResponse := solveMSNP11Challenge("PROD0090YUAUV{2B", msnp6ChallengeKeys["PROD0090YUAUV{2B"], nonce)
	challengeBody := `<challenge><appId>PROD0090YUAUV{2B</appId><response>` + challengeResponse + `</response></challenge>`
	registrationHeaders := []msnp24Header{{name: "Registration", value: registration}}
	client.sendPayload("PUT", []string{"4", `MSGR\CHALLENGE`}, msnp24Payload(registrationHeaders, challengeBody))
	bound := client.expect("ATH")
	if len(bound.Args) != 2 || bound.Args[0] != "0" || bound.Args[1] != "CON" || !bytes.Contains(bound.Payload, []byte("<new-thread-allowed>true</new-thread-allowed>")) {
		t.Fatalf("MSNP24 challenge did not complete bind args=%#v payload=%q", bound.Args, bound.Payload)
	}

	client.sendPayload("PUT", []string{"5", `MSGR\ACTIVEENDPOINT`}, msnp24Payload(registrationHeaders, `<activeendpoint><timeout>135</timeout></activeendpoint>`))
	active := client.expect("PUT")
	if len(active.Args) != 2 || active.Args[0] != "5" || active.Args[1] != `MSGR\ACTIVEENDPOINT` {
		t.Fatalf("unexpected MSNP24 ACTIVEENDPOINT response %#v", active.Args)
	}

	client.sendPayload("GET", []string{"6", `MSGR\RECENTCONVERSATIONS`}, msnp24Payload(registrationHeaders, `<recentconversations><start>0</start><pagesize>100</pagesize></recentconversations>`))
	recent := client.expect("GET")
	if len(recent.Args) != 2 || recent.Args[0] != "6" || recent.Args[1] != "MSGR" || !bytes.Contains(recent.Payload, []byte("<hasmore>False</hasmore>")) {
		t.Fatalf("unexpected MSNP24 recent-conversations response args=%#v payload=%q", recent.Args, recent.Payload)
	}

	client.sendPayloadWithHeaders("ATH", []string{"7", `CON\USER`}, msnp24Payload(nil, `<user><web-compact-ticket /></user>`), map[string]string{
		"X-MSN-Auth": "Use-Cookie",
		"Cookie":     cookie,
	})
	refreshed := client.expect("ATH")
	if len(refreshed.Args) != 2 || refreshed.Args[0] != "7" {
		t.Fatalf("MSNP24 ATH refresh failed %#v", refreshed.Args)
	}

	versionOne := openGatewayTestClient(t, cfg, "NS")
	connectV1 := `<connect><ver>1</ver><agent><os>winnt</os><osVer>5.2</osVer><proc>x86</proc><lcid>en-us</lcid></agent></connect>`
	versionOne.sendPayload("CNT", []string{"1", "CON"}, msnp24Payload(nil, connectV1))
	cntV1 := versionOne.expect("CNT")
	if bytes.Contains(cntV1.Payload, []byte("<nonce>")) {
		t.Fatalf("MSNP24 version 1 CNT unexpectedly included a nonce %q", cntV1.Payload)
	}
	versionOne.sendWithHeaders("ATH", []string{"2", `CON\USER`}, map[string]string{
		"X-MSN-Auth": "Use-Cookie",
		"Cookie":     cookie,
	})
	if auth := versionOne.expect("ATH"); len(auth.Args) != 2 {
		t.Fatalf("MSNP24 version 1 payloadless ATH failed %#v", auth.Args)
	}
}

func bindMSNP24GatewayTestClient(t *testing.T, cfg Config, email, password, endpoint string) (*gatewayTestClient, []msnp24Header) {
	t.Helper()
	token := passportLoginToken(t, cfg, email, password)
	client := openGatewayTestClient(t, cfg, "NS")
	connectBody := `<connect><ver>2</ver><agent><os>winnt</os><osVer>10.0</osVer><proc>x86</proc><lcid>en-us</lcid></agent></connect>`
	client.sendPayload("CNT", []string{"1", "CON"}, msnp24Payload(nil, connectBody))
	client.expect("CNT")
	cookie := "MSPAuth=" + url.QueryEscape("t="+token+"&p=")
	client.sendPayloadWithHeaders("ATH", []string{"2", `CON\USER`}, msnp24Payload(nil, `<user><web-compact-ticket /></user>`), map[string]string{
		"X-MSN-Auth": "Use-Cookie",
		"Cookie":     cookie,
	})
	client.expect("ATH")
	bindBody := `<msgr><ver>2</ver><client><name>msgrliboutlook</name><ver>6.4.0.0</ver></client><epid>` + endpoint + `</epid></msgr>`
	client.sendPayload("BND", []string{"3", `CON\MSGR`}, msnp24Payload(nil, bindBody))
	bnd := client.expect("BND")
	bndHeaders, bndBody := msnp24SplitPayload(bnd.Payload)
	bindResponse, err := parseXMLTree(bndBody)
	if err != nil {
		t.Fatal(err)
	}
	nonce := xmlText(xmlChild(bindResponse, "nonce"))
	challengeResponse := solveMSNP11Challenge("PROD0090YUAUV{2B", msnp6ChallengeKeys["PROD0090YUAUV{2B"], nonce)
	registrationHeaders := []msnp24Header{{name: "Registration", value: bndHeaders["set-registration"]}}
	challengeBody := `<challenge><appId>PROD0090YUAUV{2B</appId><response>` + challengeResponse + `</response></challenge>`
	client.sendPayload("PUT", []string{"4", `MSGR\CHALLENGE`}, msnp24Payload(registrationHeaders, challengeBody))
	bound := client.expect("ATH")
	if len(bound.Args) != 2 || bound.Args[0] != "0" {
		t.Fatalf("MSNP24 test bind failed %#v", bound.Args)
	}
	return client, registrationHeaders
}

func TestHTTPGatewayMSNP24PresenceAndMessaging(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	for _, mutation := range []struct{ owner, list, target, name string }{
		{"alice@example.com", "FL", "bob@example.com", "Bob"},
		{"alice@example.com", "AL", "bob@example.com", "Bob"},
		{"bob@example.com", "FL", "alice@example.com", "Alice"},
		{"bob@example.com", "AL", "alice@example.com", "Alice"},
	} {
		if _, err := store.AddContact(mutation.owner, mutation.list, mutation.target, mutation.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SaveOfflineMessage("bob@example.com", "Bob", "alice@example.com", "legacy offline message", "", 1); err != nil {
		t.Fatal(err)
	}

	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	alice, aliceRegistration := bindMSNP24GatewayTestClient(t, cfg, "alice@example.com", "secret", aliceEndpoint)
	bob, bobRegistration := bindMSNP24GatewayTestClient(t, cfg, "bob@example.com", "secret", bobEndpoint)

	bob.sendPayload("PUT", []string{"5", `MSGR\CONTACTS`}, msnp24Payload(bobRegistration, `<ml l="1"><skp><c n="live:alice" t="8"><s l="3" n="IM"/><s l="3" n="SKP"/></c></skp></ml>`))
	contactsAck := bob.expect("PUT")
	if len(contactsAck.Args) != 2 || contactsAck.Args[1] != `MSGR\CONTACTS` {
		t.Fatalf("unexpected MSNP24 contacts response %#v", contactsAck.Args)
	}
	bob.sendPayload("PUT", []string{"6", `MSGR\SUBSCRIPTIONS`}, msnp24Payload(bobRegistration, `<subscribe><messaging><im /><conversations /></messaging></subscribe>`))
	subscribed := bob.expect("PUT")
	if len(subscribed.Args) != 2 || subscribed.Args[1] != `MSGR\SUBSCRIPTIONS` {
		t.Fatalf("unexpected MSNP24 subscription response %#v", subscribed.Args)
	}

	presenceBody := `<user><s n="IM"><Status>NLN</Status></s><sep n="IM" epid="` + aliceEndpoint + `"><Capabilities>0:4194560</Capabilities></sep></user>`
	publication := []byte("Routing: 1.0\r\nTo: 8:live:alice\r\nFrom: 8:live:alice;epid=" + aliceEndpoint + "\r\n\r\nReliability: 1.0\r\n\r\nPublication: 1.0\r\nUri: /user\r\nContent-Type: application/user+xml\r\nContent-Length: " + fmt.Sprint(len(presenceBody)) + "\r\n\r\n" + presenceBody)
	alice.sendPayload("PUT", []string{"5", `MSGR\PRESENCE`}, msnp24Payload(aliceRegistration, string(publication)))
	published := alice.expect("PUT")
	if len(published.Args) != 2 || published.Args[1] != `MSGR\PRESENCE` {
		t.Fatalf("unexpected MSNP24 presence response %#v", published.Args)
	}

	presenceNotification := bob.expect("NFY")
	if len(presenceNotification.Args) != 2 || presenceNotification.Args[0] != "0" || presenceNotification.Args[1] != `MSGR\PUT` {
		t.Fatalf("unexpected MSNP24 presence notification args %#v", presenceNotification.Args)
	}
	notificationHeaders, notificationBody := msnp24SplitPayload(presenceNotification.Payload)
	if notificationHeaders["context"] == "" || !bytes.Contains(notificationBody, []byte("To: 8:live:bob\r\n")) || !bytes.Contains(notificationBody, []byte("From: 8:live:alice\r\n")) || !bytes.Contains(notificationBody, []byte("<Status>NLN</Status>")) {
		t.Fatalf("unexpected MSNP24 presence notification payload %q", presenceNotification.Payload)
	}

	messageBody := `hello from msnp24`
	message := []byte("Routing: 1.0\r\nTo: 8:live:bob\r\nFrom: 8:live:alice;epid=" + aliceEndpoint + "\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nContent-Type: application/user+xml\r\nMessage-Type: Text\r\nContent-Length: " + fmt.Sprint(len(messageBody)) + "\r\n\r\n" + messageBody)
	alice.sendPayload("SDG", []string{"6", "MSGR"}, msnp24Payload(aliceRegistration, string(message)))
	delivered := bob.expect("SDG")
	if len(delivered.Args) != 2 || delivered.Args[0] != "0" || delivered.Args[1] != "MSGR" {
		t.Fatalf("unexpected MSNP24 message args %#v", delivered.Args)
	}
	_, deliveredBody := msnp24SplitPayload(delivered.Payload)
	if !bytes.Contains(deliveredBody, []byte("To: 8:live:bob\r\n")) || !bytes.Contains(deliveredBody, []byte("From: 8:live:alice;epid="+aliceEndpoint+"\r\n")) || !bytes.HasSuffix(deliveredBody, []byte(messageBody)) {
		t.Fatalf("unexpected MSNP24 message payload %q", delivered.Payload)
	}

	uriBody := `<URIObject type="Picture.1" uri="https://api.asm.skype.com/v1/objects/0-neu-d3-c00e2b95a2f4a0e8d99570be75395bfc"><OriginalName v="ducky.jpg"/></URIObject>`
	uriMessage := []byte("Routing: 1.0\r\nTo: 8:live:bob\r\nFrom: 8:live:alice;epid=" + aliceEndpoint + "\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nContent-Type: application/user+xml\r\nMessage-Type: RichText/UriObject\r\nContent-Length: " + fmt.Sprint(len(uriBody)) + "\r\n\r\n" + uriBody)
	alice.sendPayload("SDG", []string{"7", "MSGR"}, msnp24Payload(aliceRegistration, string(uriMessage)))
	uriDelivered := bob.expect("SDG")
	if !bytes.Contains(uriDelivered.Payload, []byte("Message-Type: RichText/UriObject")) {
		t.Fatalf("unexpected MSNP24 uriobject delivery %q", uriDelivered.Payload)
	}

	bob.sendPayload("GET", []string{"6", `MSGR\MESSAGESBYCONVERSATION`}, msnp24Payload(bobRegistration, `<messagesbyconversation><id>8:live:alice</id><start>0</start><pagesize>100</pagesize></messagesbyconversation>`))
	history := bob.expect("GET")
	if !bytes.Contains(history.Payload, []byte("<content>hello from msnp24</content>")) || !bytes.Contains(history.Payload, []byte("<from>8:live:alice;epid={aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}</from>")) || !bytes.Contains(history.Payload, []byte("<hasmore>False</hasmore>")) {
		t.Fatalf("unexpected MSNP24 conversation history %q", history.Payload)
	}
	if !bytes.Contains(history.Payload, []byte("<messagetype>RichText/UriObject</messagetype>")) || !bytes.Contains(history.Payload, []byte("ducky.jpg")) {
		t.Fatalf("MSNP24 conversation history missing cloud media message %q", history.Payload)
	}

	alice.sendPayload("GET", []string{"7", `MSGR\RECENTCONVERSATIONS`}, msnp24Payload(aliceRegistration, `<recentconversations><start>0</start><pagesize>100</pagesize></recentconversations>`))
	recent := alice.expect("GET")
	if !bytes.Contains(recent.Payload, []byte("<id>8:live:bob</id>")) || !bytes.Contains(recent.Payload, []byte("<messagetype>RichText/UriObject</messagetype>")) {
		t.Fatalf("unexpected MSNP24 recent conversations %q", recent.Payload)
	}

	alice.sendPayload("PNG", []string{"8", "CON"}, msnp24Payload(nil, ""))
	pong := alice.expect("PNG")
	if len(pong.Args) != 2 || pong.Args[0] != "8" || pong.Args[1] != "CON" {
		t.Fatalf("unexpected MSNP24 PNG response %#v", pong.Args)
	}

	alice.sendPayload("OUT", []string{"9", "CON"}, msnp24Payload(aliceRegistration, ""))
	offline := bob.expect("NFY")
	if len(offline.Args) != 2 || offline.Args[1] != `MSGR\PUT` || !bytes.Contains(offline.Payload, []byte("<Status></Status>")) || bytes.Contains(offline.Payload, []byte("<Status>FLN</Status>")) {
		t.Fatalf("unexpected MSNP24 offline presence notification args=%#v payload=%q", offline.Args, offline.Payload)
	}
}

func TestSkypeASMMediaObjects(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
		{"carol@example.com", "Carol"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	tokens := make(map[string]string)
	for _, email := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
		token, err := store.CreateAuthTokenWithSecret(email, time.Hour, tokenDomainSkypeWeb, "")
		if err != nil {
			t.Fatal(err)
		}
		tokens[email] = token
	}
	request := func(method, path, token string, body []byte, contentType string) (int, []byte) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, "http://"+cfg.HTTPAuthAddr+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "skype_token "+token)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, data
	}

	status, data := request(http.MethodPost, "/v1/objects", tokens["alice@example.com"], nil, "application/json")
	if status != http.StatusOK {
		t.Fatalf("object creation status %d body %q", status, data)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &created); err != nil || !strings.HasPrefix(created.ID, "0-neu-d3-") {
		t.Fatalf("object creation returned %q err %v", data, err)
	}

	image := []byte("\x89PNG\r\n\x1a\nfake-cloud-photo-bytes")
	status, _ = request(http.MethodPut, "/v1/objects/"+created.ID+"/permissions", tokens["alice@example.com"], []byte(`{"live:bob":["read"]}`), "application/json")
	if status != http.StatusOK {
		t.Fatalf("permission grant status %d", status)
	}
	status, _ = request(http.MethodPut, "/v1/objects/"+created.ID+"/content/imgpsh", tokens["alice@example.com"], image, "application/octet-stream")
	if status != http.StatusOK {
		t.Fatalf("content upload status %d", status)
	}

	status, data = request(http.MethodGet, "/v1/objects/"+created.ID, tokens["bob@example.com"], nil, "")
	if status != http.StatusOK {
		t.Fatalf("object metadata status %d body %q", status, data)
	}
	if !bytes.Contains(data, []byte(`"length":`+strconv.Itoa(len(image)))) {
		t.Fatalf("object metadata missing content length %q", data)
	}
	status, data = request(http.MethodGet, "/v1/objects/"+created.ID+"/content/imgpsh", tokens["bob@example.com"], nil, "")
	if status != http.StatusOK || !bytes.Equal(data, image) {
		t.Fatalf("object download status %d bytes %v", status, data)
	}
	status, _ = request(http.MethodGet, "/v1/objects/"+created.ID+"/views/imgt1", tokens["bob@example.com"], nil, "")
	if status != http.StatusOK {
		t.Fatalf("object thumbnail status %d", status)
	}

	status, _ = request(http.MethodGet, "/v1/objects/"+created.ID, tokens["carol@example.com"], nil, "")
	if status != http.StatusForbidden {
		t.Fatalf("unauthorized object metadata status %d", status)
	}
	status, _ = request(http.MethodPut, "/v1/objects/"+created.ID+"/permissions", tokens["bob@example.com"], []byte(`{"live:carol":["read"]}`), "application/json")
	if status != http.StatusForbidden {
		t.Fatalf("non-owner permission grant status %d", status)
	}
	status, _ = request(http.MethodGet, "/v1/objects/"+created.ID, "", nil, "")
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated object metadata status %d", status)
	}
}

func TestHTTPGatewayMSNP24HotmailNotifications(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SaveOfflineMessage("bob@example.com", "Bob", "alice@example.com", "offline hello", randomUUID(), 1); err != nil {
		t.Fatal(err)
	}
	alice, registration := bindMSNP24GatewayTestClient(t, cfg, "alice@example.com", "secret", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	alice.sendPayload("PUT", []string{"5", `MSGR\SUBSCRIPTIONS`}, msnp24Payload(registration, `<subscribe><notifications><partners><partner>Hotmail</partner></partners></notifications><messaging><im /><conversations /></messaging></subscribe>`))
	ack := alice.expect("PUT")
	if len(ack.Args) != 2 || ack.Args[1] != `MSGR\SUBSCRIPTIONS` {
		t.Fatalf("unexpected MSNP24 subscription response %#v", ack.Args)
	}
	notification := alice.expect("NFY")
	if len(notification.Args) != 2 || notification.Args[1] != `MSGR\HOTMAIL` {
		t.Fatalf("unexpected MSNP24 hotmail notification args=%#v payload=%q", notification.Args, notification.Payload)
	}
	if !bytes.Contains(notification.Payload, []byte("text/x-msmsgsinitialmdatanotification")) {
		t.Fatalf("MSNP24 hotmail notification missing initial metadata content type: %q", notification.Payload)
	}
	if !bytes.Contains(notification.Payload, []byte("Mail-Data:")) {
		t.Fatalf("MSNP24 hotmail notification missing mail data: %q", notification.Payload)
	}
}

func TestHTTPGatewayMSNP24ConversationConsumptionHorizon(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	aliceOne, aliceOneRegistration := bindMSNP24GatewayTestClient(t, cfg, "alice@example.com", "secret", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}")
	aliceTwo, _ := bindMSNP24GatewayTestClient(t, cfg, "alice@example.com", "secret", "{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}")

	consumptionHorizon := "1431964251000;1431964252000;2928664941477818879"
	body := `<conversation><id>8:live:bob</id><properties><consumptionhorizon>` + consumptionHorizon + `</consumptionhorizon></properties></conversation>`
	aliceOne.sendPayload("PUT", []string{"5", `MSGR\CONVERSATION`}, msnp24Payload(aliceOneRegistration, body))
	ack := aliceOne.expect("PUT")
	if len(ack.Args) != 2 || ack.Args[1] != `MSGR\CONVERSATION` {
		t.Fatalf("unexpected MSNP24 conversation response %#v", ack.Args)
	}
	for name, client := range map[string]*gatewayTestClient{"first": aliceOne, "second": aliceTwo} {
		notification := client.expect("NFY")
		if len(notification.Args) != 2 || notification.Args[1] != `MSGR\CONVERSATION` || !bytes.Contains(notification.Payload, []byte(consumptionHorizon)) || !bytes.Contains(notification.Payload, []byte("<id>8:live:bob</id>")) {
			t.Fatalf("unexpected MSNP24 conversation notification on %s endpoint args=%#v payload=%q", name, notification.Args, notification.Payload)
		}
	}

	if _, err := store.SaveCloudMessage("bob@example.com", "alice@example.com", "Text", "unread message", "", ""); err != nil {
		t.Fatal(err)
	}
	aliceOne.sendPayload("GET", []string{"6", `MSGR\RECENTCONVERSATIONS`}, msnp24Payload(aliceOneRegistration, `<recentconversations><start>0</start><pagesize>100</pagesize></recentconversations>`))
	recent := aliceOne.expect("GET")
	if !bytes.Contains(recent.Payload, []byte("<consumptionhorizon>"+consumptionHorizon+"</consumptionhorizon>")) {
		t.Fatalf("MSNP24 recent conversations omitted consumption horizon %q", recent.Payload)
	}
}

func TestPassportOAuthAuthorizeTokenAndMSNP24Ticket(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	scope := tokenDomainChatService
	redirectURI := "https://login.live.com/oauth20_desktop.srf"
	authorizeQuery := url.Values{
		"client_id":     {"00000000480BC46C"},
		"scope":         {scope},
		"response_type": {"token"},
		"redirect_uri":  {redirectURI},
		"state":         {"999"},
	}
	resp, err := client.Get("http://" + cfg.HTTPAuthAddr + "/oauth20_authorize.srf?" + authorizeQuery.Encode())
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`name="redirect_uri"`)) {
		t.Fatalf("unexpected OAuth authorize response status=%d body=%q err=%v", resp.StatusCode, body, err)
	}

	form := url.Values{
		"login":  {"alice@example.com"},
		"passwd": {"secret"},
	}
	resp, err = client.PostForm("http://"+cfg.HTTPAuthAddr+"/ppsecure/post.srf?"+authorizeQuery.Encode(), form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("OAuth post status %d", resp.StatusCode)
	}
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != redirectURI {
		t.Fatalf("unexpected OAuth redirect %q", resp.Header.Get("Location"))
	}
	fragment, err := url.ParseQuery(location.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	accessToken := fragment.Get("access_token")
	refreshToken := fragment.Get("refresh_token")
	if accessToken == "" || refreshToken == "" || fragment.Get("scope") != scope || fragment.Get("state") != "999" {
		t.Fatalf("unexpected OAuth fragment %q", location.Fragment)
	}

	resp, err = client.PostForm("http://"+cfg.HTTPAuthAddr+"/oauth20_token.srf", url.Values{
		"client_id":     {"00000000480BC46C"},
		"scope":         {scope},
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tokenResponse map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&tokenResponse); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || tokenResponse["access_token"] == "" || tokenResponse["scope"] != scope {
		t.Fatalf("unexpected OAuth token response status=%d body=%v", resp.StatusCode, tokenResponse)
	}
	if _, err := store.AuthenticateTokenIdentity(tokenResponse["access_token"], scope); err != nil {
		t.Fatalf("OAuth access token has wrong scope: %v", err)
	}

	gateway := openGatewayTestClient(t, cfg, "NS")
	connectBody := `<connect><ver>2</ver><agent><os>winnt</os><osVer>10.0</osVer><proc>x86</proc><lcid>en-us</lcid></agent></connect>`
	gateway.sendPayload("CNT", []string{"1", "CON"}, msnp24Payload(nil, connectBody))
	gateway.expect("CNT")
	athBody := `<user><ssl-compact-ticket>t=` + tokenResponse["access_token"] + `</ssl-compact-ticket><id>alice@example.com</id><alias>live:alice</alias></user>`
	gateway.sendPayload("ATH", []string{"2", `CON\USER`}, msnp24Payload(nil, athBody))
	ath := gateway.expect("ATH")
	if len(ath.Args) != 2 || !bytes.Contains(ath.Payload, []byte("<new-thread-allowed>true</new-thread-allowed>")) {
		t.Fatalf("MSNP24 ssl-compact-ticket auth failed args=%#v payload=%q", ath.Args, ath.Payload)
	}

	raw := dialTestClient(t, cfg.NotificationAddr)
	raw.sendPayload("CNT", []string{"1", "CON"}, msnp24Payload(nil, connectBody))
	raw.expect("CNT")
	raw.sendPayload("ATH", []string{"2", `CON\USER`}, msnp24Payload(nil, athBody))
	if rawATH := raw.expect("ATH"); len(rawATH.Args) != 2 {
		t.Fatalf("raw MSNP24 ssl-compact-ticket auth failed %#v", rawATH.Args)
	}
}

func TestHTTPGatewayRejectsUnknownSession(t *testing.T) {
	cfg, _ := startTestServer(t)
	req, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/gateway/gateway.dll?SessionID=123456789.12345", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown gateway session status %d", resp.StatusCode)
	}
}

func TestHTTPGatewaySwitchboardJoinAndMessage(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	alice := loginMSNP(t, cfg, store, "MSNP5", "alice@example.com", "secret")
	bob := openGatewayTestClient(t, cfg, "NS")
	bob.send("VER", "1", "MSNP5", "CVR0")
	bob.expect("VER")
	bob.send("INF", "2")
	bob.expect("INF")
	bob.send("USR", "3", "MD5", "I", "bob@example.com")
	challenge := bob.expect("USR")
	if len(challenge.Args) < 4 {
		t.Fatalf("unexpected gateway challenge args %#v", challenge.Args)
	}
	bobUser, err := store.GetUser("bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	bob.send("USR", "4", "MD5", "S", LegacyMD5(bobUser.Salt, "secret"))
	bob.expect("USR")

	alice.send("ADD", "5", "FL", "bob@example.com", "Bob")
	alice.expect("ADD")
	alice.send("ADD", "6", "AL", "bob@example.com", "Bob")
	alice.expect("ADD")
	bob.send("ADD", "5", "FL", "alice@example.com", "Alice")
	bob.expect("ADD")
	bob.send("ADD", "6", "AL", "alice@example.com", "Alice")
	bob.expect("ADD")
	alice.send("CHG", "7", "NLN")
	alice.expect("CHG")
	bob.send("CHG", "7", "NLN")
	bob.expect("CHG")

	alice.send("XFR", "8", "SB")
	xfr := alice.expect("XFR")
	if len(xfr.Args) < 5 {
		t.Fatalf("unexpected switchboard XFR args %#v", xfr.Args)
	}
	aliceSB := dialTestClient(t, cfg.SwitchboardAddr)
	aliceSB.send("USR", "1", "alice@example.com", xfr.Args[4])
	aliceSB.expect("USR")
	aliceSB.send("CAL", "2", "bob@example.com")
	aliceSB.expect("CAL")

	rng := bob.expect("RNG")
	if len(rng.Args) < 6 {
		t.Fatalf("unexpected gateway RNG args %#v", rng.Args)
	}
	bobSB := openGatewayTestClient(t, cfg, "SB")
	bobSB.send("ANS", "1", "bob@example.com", rng.Args[3], rng.Args[0])
	bobSB.expect("ANS")
	aliceSB.expect("JOI")

	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello through gateway")
	bobSB.sendPayload("MSG", []string{"2", "A"}, payload)
	bobSB.expect("ACK")
	msg := aliceSB.expect("MSG")
	if !strings.Contains(string(msg.Payload), "hello through gateway") {
		t.Fatalf("unexpected gateway switchboard payload %q", msg.Payload)
	}
}

func TestHTTPGatewayOpenBatch(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	user, err := store.GetUser("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	var initial bytes.Buffer
	writer := bufio.NewWriter(&initial)
	if err := msnp.WriteMessage(writer, "VER", "1", "MSNP5", "CVR0"); err != nil {
		t.Fatal(err)
	}
	if err := msnp.WriteMessage(writer, "INF", "2"); err != nil {
		t.Fatal(err)
	}
	if err := msnp.WriteMessage(writer, "USR", "3", "MD5", "I", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	alice := openGatewayTestClientWithBody(t, cfg, "NS", initial.Bytes())
	alice.expect("VER")
	alice.expect("INF")
	challenge := alice.expect("USR")
	if len(challenge.Args) < 4 {
		t.Fatalf("unexpected batched challenge args %#v", challenge.Args)
	}
	alice.send("USR", "4", "MD5", "S", LegacyMD5(user.Salt, "secret"))
	response := alice.expect("USR")
	if len(response.Args) < 3 || response.Args[1] != "OK" {
		t.Fatalf("unexpected batched login response %#v", response.Args)
	}
}

func TestHTTPGatewayWEBCookieLogin(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	token := passportLoginToken(t, cfg, "alice@example.com", "secret")
	alice := openGatewayTestClient(t, cfg, "NS")
	alice.send("VER", "1", "MSNP16", "CVR0")
	alice.expect("VER")
	alice.sendWithHeaders("USR", []string{"2", "WEB", "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"}, map[string]string{
		"X-MSN-Auth": "Use-Cookie",
		"Cookie":     "MSPAuth=" + token,
	})
	response := alice.expect("USR")
	if len(response.Args) < 3 || response.Args[1] != "OK" || response.Args[2] != "alice@example.com" {
		t.Fatalf("unexpected WEB cookie login response %#v", response.Args)
	}
}

func assertWellFormedXML(t *testing.T, body []byte) {
	t.Helper()
	decoder := xml.NewDecoder(bytes.NewReader(body))
	for {
		_, err := decoder.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("malformed XML: %v\n%s", err, body)
		}
	}
}

func TestMsgrConfigGetLegacy(t *testing.T) {
	cfg, _ := startTestServer(t)
	response, err := http.Get("http://" + cfg.HTTPAuthAddr + "/Config/MsgrConfig.asmx?op=GetClientConfig&Country=US&CLCID=0809&PLCID=0409&GeoID=242&ver=8.5.1302")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("MsgrConfig status %d: %s", response.StatusCode, body)
	}
	assertWellFormedXML(t, body)
	text := string(body)
	if !strings.Contains(text, "<MsgrConfig>") || strings.Contains(text, "GetClientConfigResponse") {
		t.Fatalf("unexpected legacy MsgrConfig response %q", text)
	}
	if !strings.Contains(text, "<url>http://"+cfg.HTTPAuthAddr+"/abservice/abservice.asmx</url>") {
		t.Fatalf("legacy MsgrConfig missing dynamic address-book URL %q", text)
	}
	for _, required := range []string{"<AdMainCfg>", "<AdPhoneConfig>", "<TextAdRefresh>1</TextAdRefresh>"} {
		if !strings.Contains(text, required) {
			t.Fatalf("legacy MsgrConfig missing %s in %q", required, text)
		}
	}
	if strings.Contains(text, "<TextAdRefresh>0</TextAdRefresh>") || strings.Contains(text, "<TextAdRotation>0</TextAdRotation>") {
		t.Fatalf("legacy MsgrConfig contains a zero text-ad divisor %q", text)
	}
	if strings.Contains(text, "<P2PConfig>") {
		t.Fatalf("legacy MsgrConfig unexpectedly includes modern P2P config %q", text)
	}
}

func TestMsgrConfigGetModern(t *testing.T) {
	cfg, _ := startTestServer(t)
	response, err := http.Get("http://" + cfg.HTTPAuthAddr + "/config/MsgrConfig.asmx?op=GetClientConfig&Country=US&CLCID=0809&PLCID=0409&GeoID=242&ver=15.4.3538.0513")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("modern MsgrConfig status %d: %s", response.StatusCode, body)
	}
	assertWellFormedXML(t, body)
	text := string(body)
	for _, required := range []string{"<P2PConfig>", "<TrustedDomains>", "<AbchCfg>", "<TextAdRefresh>1</TextAdRefresh>"} {
		if !strings.Contains(text, required) {
			t.Fatalf("modern MsgrConfig missing %s in %q", required, text)
		}
	}
	if strings.Contains(text, "<TextAdRefresh>0</TextAdRefresh>") || strings.Contains(text, "<TextAdRotation>0</TextAdRotation>") {
		t.Fatalf("modern MsgrConfig contains a zero text-ad divisor %q", text)
	}
}

func TestLiveConfigServerEndpoints(t *testing.T) {
	cfg, _ := startTestServer(t)

	clientConfig, err := http.Get("http://" + cfg.HTTPAuthAddr + "/~Live.ConfigServer/~/~/~/~/~op-GetClientConfig/~ts-26121205/~Country-00/~CLCID-0409/~PLCID-0409/config.xml")
	if err != nil {
		t.Fatal(err)
	}
	clientText := readResponseText(t, clientConfig)
	if !strings.Contains(clientText, "<MsgrConfig>") || !strings.Contains(clientText, "<P2PConfig>") {
		t.Fatalf("unexpected Live.ConfigServer client config %q", clientText)
	}

	psaConfig, err := http.Get("http://" + cfg.HTTPAuthAddr + "/~Live.ConfigServer.PSA/~/~/~/~/~op-GetConfig/~ts-26121217/~m-en-US/config.xml")
	if err != nil {
		t.Fatal(err)
	}
	psaText := readResponseText(t, psaConfig)
	assertSOAPXMLWellFormed(t, []byte(psaText))
	for _, required := range []string{
		`<key>CDPServiceDomain</key><string>directory.services.live.com</string>`,
		`<key>AbchServiceDomain</key><string>contacts.msn.com</string>`,
		`<key>SupServiceTag</key><string>sup.live.com</string>`,
		`<key>WarmUpBackendServiceTags</key><array>`,
		`<string>CDPServiceDomain,DefaultAuthPolicy</string>`,
	} {
		if !strings.Contains(psaText, required) {
			t.Fatalf("PSA config missing %s in %q", required, psaText)
		}
	}
}

func TestMsgrConfigSOAP(t *testing.T) {
	cfg, _ := startTestServer(t)
	requestBody := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetClientConfig xmlns="http://www.msn.com/webservices/Messenger/Client"><clientinfo><Country>US</Country><CLCID>0809</CLCID><PLCID>0409</PLCID><GeoID>242</GeoID></clientinfo></GetClientConfig></soap:Body></soap:Envelope>`
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/Config/MsgrConfig.asmx", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/xml; charset=utf-8")
	request.Header.Set("SOAPAction", "http://www.msn.com/webservices/Messenger/Client/GetClientConfig")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("SOAP MsgrConfig status %d: %s", response.StatusCode, body)
	}
	assertWellFormedXML(t, body)
	text := string(body)
	for _, required := range []string{"<GetClientConfigResponse", "<![CDATA[", "<MsgrConfig>", "</GetClientConfigResult>"} {
		if !strings.Contains(text, required) {
			t.Fatalf("SOAP MsgrConfig missing %s in %q", required, text)
		}
	}
	if strings.Contains(text, "<![CDATA[<?xml") {
		t.Fatalf("SOAP MsgrConfig embeds an XML declaration in CDATA %q", text)
	}
}

func TestMsgrConfigSOAPUsesWLMCookieVersion(t *testing.T) {
	cfg, _ := startTestServer(t)
	requestBody := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetClientConfig xmlns="http://www.msn.com/webservices/Messenger/Client"><clientinfo><Country>US</Country><CLCID>0809</CLCID><PLCID>0409</PLCID><GeoID>242</GeoID></clientinfo></GetClientConfig></soap:Body></soap:Envelope>`
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/Config/MsgrConfig.asmx", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "WLM", Value: "market=en-us&ver=15.4.3538"})
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("SOAP MsgrConfig cookie status %d: %s", response.StatusCode, body)
	}
	assertWellFormedXML(t, body)
	if !strings.Contains(string(body), "<P2PConfig>") {
		t.Fatalf("modern SOAP MsgrConfig cookie response missing P2P config %q", body)
	}
}

func TestMsgrConfigConfiguredPublicURLOverridesUpstreamHost(t *testing.T) {
	s := &Server{cfg: Config{HTTPAuthPublicURL: "https://messenger.example.com"}}
	request := httptest.NewRequest(http.MethodGet, "http://upstream.internal:1866/Config/MsgrConfig.asmx", nil)
	request.Host = "upstream.internal:1866"
	config := s.renderMsgrConfig(request, true)
	if !strings.Contains(config, "<url>https://messenger.example.com/abservice/abservice.asmx</url>") {
		t.Fatalf("MsgrConfig did not use configured public URL %q", config)
	}
	if !strings.Contains(config, `<domain name="messenger.example.com"/>`) {
		t.Fatalf("MsgrConfig did not use configured public host as trusted domain %q", config)
	}
	if strings.Contains(config, "upstream.internal:1866/abservice") {
		t.Fatalf("MsgrConfig leaked upstream host %q", config)
	}
}

func TestHTTPAuthPublicURLConfigValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("http_auth_public_url: https://messenger.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPAuthPublicURL != "https://messenger.example.com" {
		t.Fatalf("unexpected public URL %q", cfg.HTTPAuthPublicURL)
	}
	if err := os.WriteFile(path, []byte("http_auth_public_url: https://messenger.example.com/private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted a public URL with a path")
	}
	if err := os.WriteFile(path, []byte("http_auth_public_url: https://:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("accepted a public URL without a hostname")
	}
}

func TestLegacyWebCompanionServices(t *testing.T) {
	cfg, _ := startTestServer(t)
	base := "http://" + cfg.HTTPAuthAddr

	response, err := http.Get(base + "/etc/text-ad-service")
	if err != nil {
		t.Fatal(err)
	}
	body := readResponseText(t, response)
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "<TEXTAD>") || !strings.Contains(body, "<hiturl>"+base+"/</hiturl>") {
		t.Fatalf("unexpected text ad response %d %q", response.StatusCode, body)
	}

	response, err = http.Get(base + "/svcs/mms/tabs.asp")
	if err != nil {
		t.Fatal(err)
	}
	body = readResponseText(t, response)
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "<msntabdata>") || !strings.Contains(body, "/svcs/mms/portal.asp") {
		t.Fatalf("unexpected tabs response %d %q", response.StatusCode, body)
	}

	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	response, err = client.Get(base + "/imeen_en-us/60")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "/svcs/mms/tabs.asp" {
		t.Fatalf("unexpected meen redirect %d %q", response.StatusCode, response.Header.Get("Location"))
	}
}

func TestMsgrConfigRejectsInvalidRequests(t *testing.T) {
	cfg, _ := startTestServer(t)
	response, err := http.Get("http://" + cfg.HTTPAuthAddr + "/Config/MsgrConfig.asmx?op=Bad&ver=8.5.1302")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid MsgrConfig op status %d", response.StatusCode)
	}
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/Config/MsgrConfig.asmx", strings.NewReader("not xml"))
	if err != nil {
		t.Fatal(err)
	}
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid SOAP MsgrConfig status %d", response.StatusCode)
	}
}

func schematizedStoreRequest(t *testing.T, cfg Config, action, token, bodyXML, mspAuthCookie string) *http.Response {
	t.Helper()
	ticket := ""
	if token != "" {
		ticket = `<TicketToken>t=` + token + `&amp;p=</TicketToken>`
	}
	body := `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header><StorageApplicationHeader xmlns="http://www.msn.com/webservices/storage/w10"><ApplicationID>Messenger Client 8.5</ApplicationID><Scenario>RoamingIdentityChanged</Scenario></StorageApplicationHeader><StorageUserHeader xmlns="http://www.msn.com/webservices/storage/w10"><Puid>0</Puid>` + ticket + `</StorageUserHeader></soap:Header><soap:Body><` + action + ` xmlns="http://www.msn.com/webservices/storage/w10">` + bodyXML + `</` + action + `></soap:Body></soap:Envelope>`
	request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/storageservice/SchematizedStore.asmx", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/xml")
	request.Header.Set("SOAPAction", "http://www.msn.com/webservices/storage/w10/"+action)
	if mspAuthCookie != "" {
		request.AddCookie(&http.Cookie{Name: "MSPAuth", Value: mspAuthCookie})
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func readResponseText(t *testing.T, response *http.Response) string {
	t.Helper()
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func storageToken(t *testing.T, cfg Config, email, password string) string {
	t.Helper()
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", strings.NewReader(rstRequestBodyForDomains(email, password, "http://Passport.NET/tb", tokenDomainStorage)))
	if err != nil {
		t.Fatal(err)
	}
	text := readResponseText(t, response)
	if !strings.Contains(text, tokenDomainStorage) {
		t.Fatalf("storage token missing from RST response %s", text)
	}
	return extractCompactTokenForDomain(t, text, tokenDomainStorage)
}

const testUserTilePNGBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
const testUserTileDynamicBase64 = "TVNDRgAAAAA="

func TestStorageCreateDocumentAcceptsWLM85StreamlessPhoto(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("carol@example.com", "Carol", "secret"); err != nil {
		t.Fatal(err)
	}
	token := storageToken(t, cfg, "carol@example.com", "secret")
	cid := deterministicCID("carol@example.com")
	storageCID := storageHexCID("carol@example.com")
	body := `<parentHandle><RelationshipName>/UserTiles</RelationshipName><Alias><Name>` + cid + `</Name><NameSpace>MyCidStuff</NameSpace></Alias></parentHandle><document xsi:type="Photo"></DocumentStreams></document><relationshipName>Messenger User Tile</relationshipName>`
	response := schematizedStoreRequest(t, cfg, "CreateDocument", token, body, "")
	created := readResponseText(t, response)
	if !strings.Contains(created, "<CreateDocumentResult>"+storageCID+"!205</CreateDocumentResult>") {
		t.Fatalf("streamless CreateDocument failed %s", created)
	}
	assertWellFormedXML(t, []byte(created))
}

func TestSchematizedStoreProfileAndUserTiles(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	token := storageToken(t, cfg, "alice@example.com", "secret")
	cid := deterministicCID("alice@example.com")
	storageCID := storageHexCID("alice@example.com")

	profileBody := `<profileHandle><Alias><Name>` + cid + `</Name><NameSpace>MyCidStuff</NameSpace></Alias><RelationshipName>MyProfile</RelationshipName></profileHandle><profileAttributes><ResourceID>true</ResourceID><DateModified>true</DateModified><ExpressionProfileAttributes><ResourceID>true</ResourceID><DisplayName>true</DisplayName><PersonalStatus>true</PersonalStatus><StaticUserTilePublicURL>true</StaticUserTilePublicURL><Photo>true</Photo><Flags>true</Flags></ExpressionProfileAttributes></profileAttributes>`
	response := schematizedStoreRequest(t, cfg, "GetProfile", token, profileBody, "")
	profile := readResponseText(t, response)
	if !strings.Contains(profile, "<DisplayName>Alice</DisplayName>") || !strings.Contains(profile, storageCID+"!118") || strings.Contains(profile, "<Photo>") {
		t.Fatalf("unexpected initial storage profile %s", profile)
	}
	assertWellFormedXML(t, []byte(profile))

	updateBody := `<profile><ResourceID>` + storageCID + `!106</ResourceID><ExpressionProfile><FreeText>Update</FreeText><DisplayName>Roaming Alice</DisplayName><PersonalStatus>Roaming status</PersonalStatus></ExpressionProfile></profile>`
	response = schematizedStoreRequest(t, cfg, "UpdateProfile", token, updateBody, "")
	updated := readResponseText(t, response)
	if !strings.Contains(updated, "<UpdateProfileResponse") {
		t.Fatalf("UpdateProfile failed %s", updated)
	}
	user, err := store.GetUser("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if user.DisplayName != "Roaming Alice" {
		t.Fatalf("UpdateProfile did not update user display name %q", user.DisplayName)
	}

	documentBody := `<parentHandle><RelationshipName>/UserTiles</RelationshipName><Alias><Name>` + cid + `</Name><NameSpace>MyCidStuff</NameSpace></Alias></parentHandle><document xsi:type="Photo"><Name>Example Static Image</Name><DocumentStreams><DocumentStream xsi:type="PhotoStream"><DocumentStreamType>UserTileStatic</DocumentStreamType><MimeType>image/png</MimeType><Data>` + testUserTilePNGBase64 + `</Data><DataSize>0</DataSize></DocumentStream><DocumentStream xsi:type="PhotoStream"><DocumentStreamType>UserTileDynamic</DocumentStreamType><MimeType>application/vnd.ms-cab-compressed</MimeType><Data>` + testUserTileDynamicBase64 + `</Data><DataSize>0</DataSize></DocumentStream></DocumentStreams></document><relationshipName>Messenger User Tile</relationshipName>`
	response = schematizedStoreRequest(t, cfg, "CreateDocument", token, documentBody, "")
	created := readResponseText(t, response)
	if !strings.Contains(created, "<CreateDocumentResult>"+storageCID+"!205</CreateDocumentResult>") {
		t.Fatalf("CreateDocument failed %s", created)
	}
	assertWellFormedXML(t, []byte(created))
	bobToken := storageToken(t, cfg, "bob@example.com", "secret")
	bobCID := deterministicCID("bob@example.com")
	bobStorageCID := storageHexCID("bob@example.com")
	modernDocumentBody := `<parentHandle><RelationshipName>/MyProfile/ExpressionProfile</RelationshipName><Alias><Name>` + bobCID + `</Name><NameSpace>MyCidStuff</NameSpace></Alias></parentHandle><document xsi:type="Photo"><Name>Example Static Image</Name><DocumentStreams><DocumentStream xsi:type="PhotoStream"><DocumentStreamType>UserTileStatic</DocumentStreamType><MimeType>image/png</MimeType><Data>` + testUserTilePNGBase64 + `</Data><DataSize>0</DataSize></DocumentStream></DocumentStreams></document><relationshipName>ProfilePhoto</relationshipName>`
	response = schematizedStoreRequest(t, cfg, "CreateDocument", bobToken, modernDocumentBody, "")
	if modernCreated := readResponseText(t, response); !strings.Contains(modernCreated, "<CreateDocumentResult>"+bobStorageCID+"!205</CreateDocumentResult>") {
		t.Fatalf("modern CreateDocument failed %s", modernCreated)
	}

	response = schematizedStoreRequest(t, cfg, "GetProfile", token, profileBody, "")
	profile = readResponseText(t, response)
	for _, expected := range []string{"<DisplayName>Roaming Alice</DisplayName>", "<PersonalStatus>Roaming status</PersonalStatus>", "<Photo>", "UserTileStatic", "UserTileDynamic", "UserTileSmall", "/storage/usertile/" + cid + "/static", "/storage/usertile/" + cid + "/dynamic", "/storage/usertile/" + cid + "/small"} {
		if !strings.Contains(profile, expected) {
			t.Fatalf("storage profile missing %s: %s", expected, profile)
		}
	}
	assertWellFormedXML(t, []byte(profile))

	response = schematizedStoreRequest(t, cfg, "FindDocuments", token, `<objectHandle><RelationshipName>/UserTiles</RelationshipName><Alias><Name>`+cid+`</Name><NameSpace>MyCidStuff</NameSpace></Alias></objectHandle><documentAttributes><ResourceID>true</ResourceID><Name>true</Name></documentAttributes><documentFilter><FilterAttributes>None</FilterAttributes></documentFilter><documentSort><SortBy>DateModified</SortBy></documentSort><findContext><FindMethod>Default</FindMethod><ChunkSize>25</ChunkSize></findContext>`, "")
	documents := readResponseText(t, response)
	if !strings.Contains(documents, `<Document xsi:type="Photo">`) || !strings.Contains(documents, storageCID+"!205") {
		t.Fatalf("FindDocuments did not return the user tile %s", documents)
	}

	staticResponse, err := http.Get("http://" + cfg.HTTPAuthAddr + "/storage/usertile/" + cid + "/static")
	if err != nil {
		t.Fatal(err)
	}
	staticData, err := io.ReadAll(staticResponse.Body)
	staticResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if staticResponse.StatusCode != http.StatusOK || staticResponse.Header.Get("Content-Type") != "image/png" || base64.StdEncoding.EncodeToString(staticData) != testUserTilePNGBase64 {
		t.Fatalf("unexpected static tile response status %d type %q bytes %d", staticResponse.StatusCode, staticResponse.Header.Get("Content-Type"), len(staticData))
	}
	smallResponse, err := http.Get("http://" + cfg.HTTPAuthAddr + "/storage/usertile/" + cid + "/small")
	if err != nil {
		t.Fatal(err)
	}
	smallData, err := io.ReadAll(smallResponse.Body)
	smallResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if smallResponse.StatusCode != http.StatusOK || smallResponse.Header.Get("Content-Type") != "image/png" || len(smallData) == 0 || bytes.Equal(smallData, staticData) {
		t.Fatalf("unexpected small tile response status %d type %q bytes %d", smallResponse.StatusCode, smallResponse.Header.Get("Content-Type"), len(smallData))
	}
	dynamicResponse, err := http.Get("http://" + cfg.HTTPAuthAddr + "/storage/usertile/" + cid + "/dynamic")
	if err != nil {
		t.Fatal(err)
	}
	dynamicData, err := io.ReadAll(dynamicResponse.Body)
	dynamicResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if dynamicResponse.StatusCode != http.StatusOK || dynamicResponse.Header.Get("Content-Type") != "application/vnd.ms-cab-compressed" || base64.StdEncoding.EncodeToString(dynamicData) != testUserTileDynamicBase64 {
		t.Fatalf("unexpected dynamic tile response status %d type %q bytes %d", dynamicResponse.StatusCode, dynamicResponse.Header.Get("Content-Type"), len(dynamicData))
	}

	updateDocument := `<document xsi:type="Photo"><ResourceID>` + storageCID + `!205</ResourceID><Name>Example Static Image</Name><DocumentStreams><DocumentStream xsi:type="PhotoStream"><DocumentStreamType>UserTileStatic</DocumentStreamType><MimeType>image/png</MimeType><Data>` + testUserTilePNGBase64 + `</Data><DataSize>0</DataSize></DocumentStream></DocumentStreams></document>`
	response = schematizedStoreRequest(t, cfg, "UpdateDocument", token, updateDocument, "")
	updatedDocument := readResponseText(t, response)
	if !strings.Contains(updatedDocument, "<UpdateDocumentResponse") {
		t.Fatalf("UpdateDocument failed %s", updatedDocument)
	}

	dynamicResponse, err = http.Get("http://" + cfg.HTTPAuthAddr + "/storage/usertile/" + cid + "/dynamic")
	if err != nil {
		t.Fatal(err)
	}
	dynamicData, err = io.ReadAll(dynamicResponse.Body)
	dynamicResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if dynamicResponse.StatusCode != http.StatusOK || base64.StdEncoding.EncodeToString(dynamicData) != testUserTileDynamicBase64 {
		t.Fatalf("static update lost dynamic tile status %d bytes %d", dynamicResponse.StatusCode, len(dynamicData))
	}

	response = schematizedStoreRequest(t, cfg, "CreateProfile", token, `<profile><ExpressionProfile><PersonalStatus>created status</PersonalStatus><RoleDefinitionName>ExpressionProfileDefault</RoleDefinitionName></ExpressionProfile></profile>`, "")
	createdProfile := readResponseText(t, response)
	if !strings.Contains(createdProfile, "<CreateProfileResult>"+storageCID+"!118</CreateProfileResult>") {
		t.Fatalf("CreateProfile failed %s", createdProfile)
	}
	response = schematizedStoreRequest(t, cfg, "ShareItem", token, `<resourceID>`+storageCID+`!106</resourceID><displayName>Messenger Roaming Identity</displayName>`, "")
	if shared := readResponseText(t, response); !strings.Contains(shared, "<ShareItemResult>shared</ShareItemResult>") {
		t.Fatalf("ShareItem failed %s", shared)
	}
	sharedItem, err := store.StorageSharedItem("alice@example.com", storageCID+"!106")
	if err != nil || sharedItem == nil || sharedItem.DisplayName != "Messenger Roaming Identity" {
		t.Fatalf("ShareItem did not persist shared item: %#v %v", sharedItem, err)
	}
	response = schematizedStoreRequest(t, cfg, "ShareItem", token, `<resourceID>`+storageCID+`!999</resourceID><displayName>Invalid</displayName>`, "")
	if invalidShare := readResponseText(t, response); !strings.Contains(invalidShare, "Storage resource does not exist") {
		t.Fatalf("invalid ShareItem resource was accepted: %s", invalidShare)
	}
	response = schematizedStoreRequest(t, cfg, "CreateRelationships", token, `<relationships><Relationship><SourceID>`+storageCID+`!118</SourceID><SourceType>SubProfile</SourceType><TargetID>`+storageCID+`!205</TargetID><TargetType>Photo</TargetType><RelationshipName>ProfilePhoto</RelationshipName></Relationship></relationships>`, "")
	if relationships := readResponseText(t, response); !strings.Contains(relationships, "<CreateRelationshipsResponse") {
		t.Fatalf("CreateRelationships failed %s", relationships)
	}
	hasRelationship, err := store.HasStorageRelationship("alice@example.com", storageCID+"!118", storageCID+"!205")
	if err != nil || !hasRelationship {
		t.Fatalf("CreateRelationships did not persist relationship: %v", err)
	}
	response = schematizedStoreRequest(t, cfg, "DeleteRelationships", token, `<sourceHandle><ResourceID>`+storageCID+`!118</ResourceID></sourceHandle><targetHandles><ObjectHandle><ResourceID>`+storageCID+`!205</ResourceID></ObjectHandle></targetHandles>`, "")
	if deletedRelationships := readResponseText(t, response); !strings.Contains(deletedRelationships, "<DeleteRelationshipsResponse") {
		t.Fatalf("DeleteRelationships failed %s", deletedRelationships)
	}
	hasRelationship, err = store.HasStorageRelationship("alice@example.com", storageCID+"!118", storageCID+"!205")
	if err != nil || hasRelationship {
		t.Fatalf("DeleteRelationships did not remove relationship: %v", err)
	}

	response = schematizedStoreRequest(t, cfg, "GetProfile", token, profileBody, "")
	profile = readResponseText(t, response)
	if strings.Contains(profile, "<Photo>") {
		t.Fatalf("deleted relationship left photo attached: %s", profile)
	}
	response = schematizedStoreRequest(t, cfg, "GetItemVersion", token, `<spaceVersionRequests><SpaceVersionRequest><SpaceHandle><RelationshipName>MySpace</RelationshipName><Alias><NameSpace>MyStuff</NameSpace><Name>alice@example.com</Name></Alias></SpaceHandle><LastModifiedDate>2004-01-01T00:00:00.0000000-08:00</LastModifiedDate></SpaceVersionRequest></spaceVersionRequests><spaceRequestFilter><SpaceFilterAttributes>Annotation</SpaceFilterAttributes><FilterValue>1</FilterValue></spaceRequestFilter>`, "")
	versions := readResponseText(t, response)
	if !strings.Contains(versions, "<HasNewItem>false</HasNewItem>") || !strings.Contains(versions, storageHexCID("alice@example.com")+"!blog") {
		t.Fatalf("GetItemVersion failed %s", versions)
	}
	assertWellFormedXML(t, []byte(versions))
}

func TestSchematizedStoreCreateProfileSyncsPresence(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	token := storageToken(t, cfg, "alice@example.com", "secret")

	bob := loginMSNPTWN(t, cfg, "MSNP11", "bob@example.com", "secret")
	defer bob.conn.Close()
	bob.send("CHG", "4", "NLN", "0")
	bob.expect("CHG")
	alice := loginMSNPTWN(t, cfg, "MSNP11", "alice@example.com", "secret")
	defer alice.conn.Close()
	alice.send("CHG", "4", "NLN", "0")
	alice.expect("CHG")

	response := schematizedStoreRequest(t, cfg, "CreateProfile", token, `<profile><ExpressionProfile><PersonalStatus>created roaming status</PersonalStatus></ExpressionProfile></profile>`, "")
	created := readResponseText(t, response)
	if !strings.Contains(created, "<CreateProfileResponse") {
		t.Fatalf("CreateProfile failed %s", created)
	}
	ubx := bob.expect("UBX")
	if !strings.Contains(string(ubx.Payload), "<PSM>created roaming status</PSM>") {
		t.Fatalf("CreateProfile did not publish roaming status %q", ubx.Payload)
	}
}

func TestPassportWebLoginAndInlineSignup(t *testing.T) {
	cfg, store := startTestServer(t)
	base := "http://" + cfg.HTTPAuthAddr
	if _, err := store.CreateUser("webuser@example.com", "Web User", "secret1"); err != nil {
		t.Fatal(err)
	}

	wreply := "https://signup.live.com/inlinesignup.aspx?client=true"
	loginURL := base + "/login.srf?wa=wsignin1.0&wreply=" + url.QueryEscape(wreply) + "&wctx=ctx"
	page, err := http.Get(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	pageText := readResponseText(t, page)
	if !strings.Contains(pageText, `name="loginfmt"`) || !strings.Contains(pageText, `name="passwd"`) || !strings.Contains(pageText, `name="wreply"`) {
		t.Fatalf("web login page missing form fields %s", pageText)
	}

	bad := url.Values{"loginfmt": {"webuser@example.com"}, "passwd": {"wrong"}, "wreply": {wreply}}
	response, err := http.PostForm(base+"/ppsecure/post.srf", bad)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad web login status %d", response.StatusCode)
	}

	good := url.Values{"loginfmt": {"webuser@example.com"}, "passwd": {"secret1"}, "wreply": {wreply}, "wctx": {"ctx"}}
	response, err = http.PostForm(base+"/ppsecure/post.srf", good)
	if err != nil {
		t.Fatal(err)
	}
	success := readResponseText(t, response)
	if response.StatusCode != http.StatusOK || !strings.Contains(success, `action="`+wreply+`"`) || !strings.Contains(success, `name="t"`) || !strings.Contains(success, `name="wctx"`) {
		t.Fatalf("web login success response invalid status=%d body=%s", response.StatusCode, success)
	}
	cookies := response.Cookies()
	seen := map[string]bool{}
	for _, cookie := range cookies {
		seen[cookie.Name] = true
	}
	for _, name := range []string{"MSPAuth", "MSPProf", "MSPSec", "WLSSC", "RPSTAuth"} {
		if !seen[name] {
			t.Fatalf("web login missing cookie %s in %#v", name, cookies)
		}
	}

	probe, err := http.Get(base + "/?ver=8.5.1302&did=1")
	if err != nil {
		t.Fatal(err)
	}
	probe.Body.Close()
	if probe.StatusCode != http.StatusOK {
		t.Fatalf("root client probe status %d", probe.StatusCode)
	}

	inline, err := http.Get(base + "/inlinesignup.aspx?client=true&mkt=en&id=273189")
	if err != nil {
		t.Fatal(err)
	}
	inlineText := readResponseText(t, inline)
	if inline.StatusCode != http.StatusOK || !strings.Contains(inlineText, `action="/signup"`) {
		t.Fatalf("inline signup status=%d body=%s", inline.StatusCode, inlineText)
	}
}

func TestPassportAccountSignupAndPasswordChange(t *testing.T) {
	cfg, store := startTestServer(t)
	base := "http://" + cfg.HTTPAuthAddr

	nexus, err := http.Get(base + "/rdr/pprdr.asp")
	if err != nil {
		t.Fatal(err)
	}
	nexus.Body.Close()
	passportURLs := nexus.Header.Get("PassportURLs")
	if !strings.Contains(passportURLs, "DAReg="+base+"/signup") || !strings.Contains(passportURLs, "Properties="+base+"/account/profile") {
		t.Fatalf("Passport nexus missing account URLs %q", passportURLs)
	}

	if strings.Contains(passportNexusURLs(base, base, false), "DAReg=") {
		t.Fatal("Passport nexus advertises disabled signup")
	}

	form := url.Values{
		"email":        {"newuser@example.com"},
		"display_name": {"New User"},
		"password":     {"secret1"},
		"confirm":      {"secret1"},
	}
	response, err := http.PostForm(base+"/signup", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("signup status %d", response.StatusCode)
	}
	if _, err := store.AuthenticatePassword("newuser@example.com", "secret1"); err != nil {
		t.Fatalf("signup did not create a working account: %v", err)
	}
	response, err = http.PostForm(base+"/signup", form)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate signup status %d", response.StatusCode)
	}
	oldToken, err := store.CreateAuthTokenWithSecret("newuser@example.com", time.Hour, tokenDomainMessenger, "")
	if err != nil {
		t.Fatal(err)
	}

	change := url.Values{
		"email":            {"newuser@example.com"},
		"current_password": {"wrong"},
		"new_password":     {"secret2"},
		"confirm":          {"secret2"},
	}
	response, err = http.PostForm(base+"/account/profile", change)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong-password change status %d", response.StatusCode)
	}
	change.Set("current_password", "secret1")
	response, err = http.PostForm(base+"/account/profile", change)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("password change status %d", response.StatusCode)
	}
	if _, err := store.AuthenticatePassword("newuser@example.com", "secret1"); err == nil {
		t.Fatal("old password still authenticates")
	}
	if _, err := store.AuthenticatePassword("newuser@example.com", "secret2"); err != nil {
		t.Fatalf("new password does not authenticate: %v", err)
	}
	if _, err := store.AuthenticateTokenIdentity(oldToken, tokenDomainMessenger); err == nil {
		t.Fatal("password change did not revoke old Passport token")
	}

	noRedirect := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	md5Response, err := noRedirect.PostForm(base+"/ppsecure/md5auth.srf", url.Values{
		"login":  {"newuser@example.com"},
		"passwd": {"secret2"},
		"rru":    {"/account/profile"},
	})
	if err != nil {
		t.Fatal(err)
	}
	md5Response.Body.Close()
	if md5Response.StatusCode != http.StatusFound || md5Response.Header.Get("Location") != base+"/account/profile" {
		t.Fatalf("md5auth redirect status %d location %q", md5Response.StatusCode, md5Response.Header.Get("Location"))
	}
	md5Response, err = noRedirect.PostForm(base+"/ppsecure/md5auth.srf", url.Values{
		"login":  {"newuser@example.com"},
		"passwd": {"secret2"},
		"ru":     {"https://evil.example/steal"},
	})
	if err != nil {
		t.Fatal(err)
	}
	md5Response.Body.Close()
	if md5Response.StatusCode != http.StatusFound || md5Response.Header.Get("Location") != base+"/" {
		t.Fatalf("md5auth unsafe redirect status %d location %q", md5Response.StatusCode, md5Response.Header.Get("Location"))
	}
	shaToken, err := store.CreateAuthTokenWithSecret("newuser@example.com", time.Hour, tokenDomainMessenger, "")
	if err != nil {
		t.Fatal(err)
	}
	shaResponse, err := noRedirect.PostForm(base+"/ppsecure/sha1auth.srf", url.Values{
		"token": {"t=" + shaToken + "&ru=" + url.QueryEscape(base+"/mail/inbox")},
	})
	if err != nil {
		t.Fatal(err)
	}
	shaResponse.Body.Close()
	if shaResponse.StatusCode != http.StatusFound || shaResponse.Header.Get("Location") != base+"/mail/inbox" {
		t.Fatalf("sha1auth redirect status %d location %q", shaResponse.StatusCode, shaResponse.Header.Get("Location"))
	}
}

func TestSchematizedStoreAuthenticationBoundaries(t *testing.T) {
	cfg, store := startTestServer(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	tokens, _ := rstTokensAndSecret(t, cfg, "alice@example.com", "secret")
	storage := storageToken(t, cfg, "alice@example.com", "secret")
	body := `<profileHandle><Alias><Name>` + deterministicCID("alice@example.com") + `</Name><NameSpace>MyCidStuff</NameSpace></Alias><RelationshipName>MyProfile</RelationshipName></profileHandle><profileAttributes><ExpressionProfileAttributes><DisplayName>true</DisplayName></ExpressionProfileAttributes></profileAttributes>`

	messengerTicket := schematizedStoreRequest(t, cfg, "GetProfile", tokens[tokenDomainMessenger], body, "")
	messengerTicketText := readResponseText(t, messengerTicket)
	if messengerTicket.StatusCode == http.StatusOK || !strings.Contains(messengerTicketText, "Authentication failed") {
		t.Fatalf("messenger token accepted in storage SOAP ticket auth: %d %s", messengerTicket.StatusCode, messengerTicketText)
	}
	messengerCookie := schematizedStoreRequest(t, cfg, "GetProfile", "", body, tokens[tokenDomainMessenger]+mspAuthTicketSuffix)
	messengerCookieText := readResponseText(t, messengerCookie)
	if messengerCookie.StatusCode != http.StatusOK || !strings.Contains(messengerCookieText, "<GetProfileResponse") {
		t.Fatalf("messenger cookie rejected by storage service: %d %s", messengerCookie.StatusCode, messengerCookieText)
	}
	storageTicket := schematizedStoreRequest(t, cfg, "GetProfile", storage, body, "")
	storageTicketText := readResponseText(t, storageTicket)
	if storageTicket.StatusCode != http.StatusOK || !strings.Contains(storageTicketText, "<GetProfileResponse") {
		t.Fatalf("storage ticket rejected by storage service: %d %s", storageTicket.StatusCode, storageTicketText)
	}
	unauthenticated := schematizedStoreRequest(t, cfg, "GetProfile", "", body, "")
	unauthenticatedText := readResponseText(t, unauthenticated)
	if unauthenticated.StatusCode == http.StatusOK || !strings.Contains(unauthenticatedText, "Authentication failed") {
		t.Fatalf("unauthenticated storage request accepted: %d %s", unauthenticated.StatusCode, unauthenticatedText)
	}
}

func TestModernCompanionServices(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, fixture := range []struct {
		email string
		name  string
	}{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(fixture.email, fixture.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	pngData := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 1, 2, 3, 4}
	if err := store.SaveUserTile("bob@example.com", "image/png", pngData, pngData, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveStorageRelationship("bob@example.com", storageObjectID("bob@example.com", "118"), storageObjectID("bob@example.com", "205"), "ProfilePhoto"); err != nil {
		t.Fatal(err)
	}
	roamingBob := "Roaming Bob"
	if err := store.UpdateStorageProfile("bob@example.com", nil, &roamingBob); err != nil {
		t.Fatal(err)
	}

	domains := []string{tokenDomainContacts, tokenDomainWhatsUp, tokenDomainDirectory, tokenDomainRPST}
	response, err := http.Post("http://"+cfg.HTTPAuthAddr+"/RST.srf", "text/xml", strings.NewReader(rstRequestBodyForDomains("alice@example.com", "secret", domains...)))
	if err != nil {
		t.Fatal(err)
	}
	rstText := readResponseText(t, response)
	tokens := make(map[string]string)
	for _, domain := range domains {
		tokens[domain] = extractCompactTokenForDomain(t, rstText, domain)
	}

	postXML := func(path, body string) *http.Response {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "text/xml")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	directorySOAP := func(action, inner string) string {
		return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soap:Header><SOAPApplicationHeader xmlns="http://profile.live.com/"><ApplicationId>996CDE1E-AA53-4477-B943-2BE802EA6166</ApplicationId><Scenario>Initial</Scenario></SOAPApplicationHeader><SOAPUserHeader xmlns="http://profile.live.com/"><TicketToken>t=` + tokens[tokenDomainDirectory] + `&amp;p=</TicketToken></SOAPUserHeader></soap:Header><soap:Body><` + action + ` xmlns="http://profile.live.com/"><request>` + inner + `</request></` + action + `></soap:Body></soap:Envelope>`
	}
	bobCID := deterministicCID("bob@example.com")
	puidValue, err := strconv.ParseUint(puidFromUUID(userUUID("bob@example.com")), 16, 64)
	if err != nil || bobCID != strconv.FormatInt(int64(puidValue), 10) {
		t.Fatalf("CID does not match signed PUID representation: cid=%s err=%v", bobCID, err)
	}
	getBody := directorySOAP("Get", `<ViewName>WLX.DC.CoreProfile</ViewName><Id><Ns1>Cid</Ns1><V1>`+bobCID+`</V1></Id>`)
	directoryResponse := postXML("/profile/profile.asmx", getBody)
	directoryText := readResponseText(t, directoryResponse)
	assertSOAPXMLWellFormed(t, []byte(directoryText))
	for _, want := range []string{
		`<GetResponse xmlns="http://profile.live.com/">`,
		`<ViewName>WLX.DC.CoreProfile</ViewName>`,
		`<N>PublicProfile.DisplayName</N><V xsi:type="xsd:string">Bob</V>`,
		`<N>ExpressionProfile.PersonalStatus</N><V xsi:type="xsd:string">Roaming Bob</V>`,
		`<N>PictureProfile.UserTileStatic.ResourceId</N>`,
		`/storage/usertile/` + bobCID + `/static`,
	} {
		if !strings.Contains(directoryText, want) {
			t.Fatalf("directory Get missing %q:\n%s", want, directoryText)
		}
	}

	messengerClearToken, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainMessengerClear, "")
	if err != nil {
		t.Fatal(err)
	}
	messengerClearBody := strings.Replace(getBody, tokens[tokenDomainDirectory], messengerClearToken, 1)
	messengerClearText := readResponseText(t, postXML("/profile/profile.asmx", messengerClearBody))
	if !strings.Contains(messengerClearText, `<GetResponse xmlns="http://profile.live.com/">`) {
		t.Fatalf("Directory rejected a real-client messenger ticket:\n%s", messengerClearText)
	}

	if err := store.ShareStorageItem("bob@example.com", storageObjectID("bob@example.com", "118"), "Messenger Roaming Identity"); err != nil {
		t.Fatal(err)
	}
	hiddenDirectoryText := readResponseText(t, postXML("/profile/profile.asmx", getBody))
	if strings.Contains(hiddenDirectoryText, `<N>PublicProfile.DisplayName</N>`) {
		t.Fatalf("unshared profile role remained visible:\n%s", hiddenDirectoryText)
	}
	bobContactsToken, err := store.CreateAuthTokenWithSecret("bob@example.com", time.Hour, tokenDomainContacts, "")
	if err != nil {
		t.Fatal(err)
	}
	profileRoleBody := `<serviceHandle><Id>0</Id><Type>Profile</Type><ForeignId>MyProfile</ForeignId></serviceHandle><memberships><Membership><MemberRole>ProfileExpression</MemberRole><Members><Member xsi:type="RoleMember"><Type>Role</Type><Id>Allow</Id><State>Accepted</State><MaxRoleRecursionDepth>0</MaxRoleRecursionDepth><MaxDegreesSeparation>0</MaxDegreesSeparation><DefiningService><Id>0</Id><Type>Messenger</Type><ForeignId></ForeignId></DefiningService></Member></Members></Membership></memberships>`
	profileAdd := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", bobContactsToken, profileRoleBody))
	if !strings.Contains(profileAdd, `<AddMemberResponse`) {
		t.Fatalf("ProfileExpression AddMember failed: %s", profileAdd)
	}
	hasProfileRole, err := store.HasProfileExpressionRole("bob@example.com", "Allow", "Accepted")
	if err != nil || !hasProfileRole {
		t.Fatalf("ProfileExpression role was not persisted: %v", err)
	}
	visibleDirectoryText := readResponseText(t, postXML("/profile/profile.asmx", getBody))
	if !strings.Contains(visibleDirectoryText, `<N>PublicProfile.DisplayName</N>`) {
		t.Fatalf("ProfileExpression Allow role did not expose profile:\n%s", visibleDirectoryText)
	}
	profileDelete := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "DeleteMember", bobContactsToken, profileRoleBody))
	if !strings.Contains(profileDelete, `<DeleteMemberResponse`) {
		t.Fatalf("ProfileExpression DeleteMember failed: %s", profileDelete)
	}
	hiddenAgainDirectoryText := readResponseText(t, postXML("/profile/profile.asmx", getBody))
	if strings.Contains(hiddenAgainDirectoryText, `<N>PublicProfile.DisplayName</N>`) {
		t.Fatalf("deleted ProfileExpression role remained visible:\n%s", hiddenAgainDirectoryText)
	}
	profileAddAgain := readSOAPText(t, soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddMember", bobContactsToken, profileRoleBody))
	if !strings.Contains(profileAddAgain, `<AddMemberResponse`) {
		t.Fatalf("ProfileExpression re-add failed: %s", profileAddAgain)
	}

	soap12Post := func(path, body string) (string, http.Header) {
		t.Helper()
		body = strings.Replace(body, `xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"`, `xmlns:soap="http://www.w3.org/2003/05/soap-envelope"`, 1)
		request, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/soap+xml")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return readResponseText(t, response), response.Header
	}
	directory12Text, directory12Headers := soap12Post("/profile/profile.asmx", getBody)
	if !strings.HasPrefix(directory12Headers.Get("Content-Type"), "application/soap+xml") || !strings.Contains(directory12Text, `xmlns:soap="http://www.w3.org/2003/05/soap-envelope"`) || !strings.Contains(directory12Text, `<GetResponse xmlns="http://profile.live.com/">`) {
		t.Fatalf("unexpected SOAP 1.2 Directory response headers %v body:\n%s", directory12Headers, directory12Text)
	}

	aliceCID := deterministicCID("alice@example.com")
	getManyBody := directorySOAP("GetMany", `<ViewName>WLX.DC.CoreProfile</ViewName><Ids><ProfileId><Ns1>Cid</Ns1><V1>`+aliceCID+`</V1></ProfileId><ProfileId><Ns1>Cid</Ns1><V1>`+bobCID+`</V1></ProfileId></Ids>`)
	manyResponse := postXML("/profile/profile.asmx", getManyBody)
	manyText := readResponseText(t, manyResponse)
	assertSOAPXMLWellFormed(t, []byte(manyText))
	if !strings.Contains(manyText, `<GetManyResponse xmlns="http://profile.live.com/">`) || strings.Count(manyText, `<ViewName>WLX.DC.CoreProfile</ViewName>`) != 2 {
		t.Fatalf("unexpected directory GetMany response:\n%s", manyText)
	}

	tooManyDirectoryIDs := strings.Repeat(`<ProfileId><Ns1>Cid</Ns1><V1>`+bobCID+`</V1><Ns2>Unspecified</Ns2></ProfileId>`, 257)
	tooManyDirectory := postXML("/profile/profile.asmx", directorySOAP("GetMany", `<ViewName>WLX.DC.CoreProfile</ViewName><Ids>`+tooManyDirectoryIDs+`</Ids>`))
	tooManyDirectoryText := readResponseText(t, tooManyDirectory)
	if !strings.Contains(tooManyDirectoryText, `<faultstring>too many profile identifiers</faultstring>`) {
		t.Fatalf("oversized Directory batch was accepted: %s", tooManyDirectoryText)
	}

	whatsUpBody := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><WNApplicationHeader xmlns="http://www.msn.com/webservices/AddressBook"><ApplicationId>996CDE1E-AA53-4477-B943-2BE802EA6166</ApplicationId></WNApplicationHeader><WNAuthHeader xmlns="http://www.msn.com/webservices/AddressBook"><TicketToken>t=` + tokens[tokenDomainWhatsUp] + `&amp;p=</TicketToken></WNAuthHeader></soap:Header><soap:Body><GetContactsRecentActivity xmlns="http://www.msn.com/webservices/AddressBook"><entityHandle><Cid>` + aliceCID + `</Cid></entityHandle><locales><string>en-US</string></locales><count>50</count></GetContactsRecentActivity></soap:Body></soap:Envelope>`
	whatsUpResponse := postXML("/whatsnew/whatsnewservice.asmx", whatsUpBody)
	whatsUpText := readResponseText(t, whatsUpResponse)
	assertSOAPXMLWellFormed(t, []byte(whatsUpText))
	for _, want := range []string{
		`<GetContactsRecentActivityResponse xmlns="http://www.msn.com/webservices/AddressBook"><GetContactsRecentActivityResult><Activities>`,
		`<ObjectId>ExpressionProfile.PersonalStatus</ObjectId>`,
		`<ObjectId>ExpressionProfile.Photo</ObjectId>`,
		`<ApplicationId>6262816084389410</ApplicationId>`,
		`<Name>publisher</Name><Id>` + bobCID + `</Id><NameHint>Bob</NameHint>`,
		`<Name>status</Name><Value>Roaming Bob</Value>`,
		`/whatsnew/feed.xml`,
	} {
		if !strings.Contains(whatsUpText, want) {
			t.Fatalf("WhatsUp response missing %q:\n%s", want, whatsUpText)
		}
	}
	statusIndex := strings.Index(whatsUpText, `<ObjectId>ExpressionProfile.PersonalStatus</ObjectId>`)
	photoIndex := strings.Index(whatsUpText, `<ObjectId>ExpressionProfile.Photo</ObjectId>`)
	if statusIndex < 0 || photoIndex < statusIndex {
		t.Fatalf("WhatsUp activities were not ordered newest first:\n%s", whatsUpText)
	}
	oneActivityBody := strings.Replace(whatsUpBody, `<count>50</count>`, `<count>1</count>`, 1)
	oneActivityText := readResponseText(t, postXML("/whatsnew/whatsnewservice.asmx", oneActivityBody))
	if strings.Count(oneActivityText, `<ActivityDetails>`) != 1 {
		t.Fatalf("WhatsUp count was not enforced:\n%s", oneActivityText)
	}
	if _, err := store.RemoveContact("bob@example.com", "AL", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "BL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	privateText := readResponseText(t, postXML("/whatsnew/whatsnewservice.asmx", whatsUpBody))
	if strings.Contains(privateText, `<ActivityDetails>`) {
		t.Fatalf("WhatsUp exposed activities blocked by contact privacy:\n%s", privateText)
	}
	if _, err := store.RemoveContact("bob@example.com", "BL", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}

	whatsUp12Text, whatsUp12Headers := soap12Post("/whatsnew/whatsnewservice.asmx", whatsUpBody)
	if !strings.HasPrefix(whatsUp12Headers.Get("Content-Type"), "application/soap+xml") || !strings.Contains(whatsUp12Text, `xmlns:soap="http://www.w3.org/2003/05/soap-envelope"`) || !strings.Contains(whatsUp12Text, `<GetContactsRecentActivityResponse xmlns="http://www.msn.com/webservices/AddressBook">`) {
		t.Fatalf("unexpected SOAP 1.2 WhatsUp response headers %v body:\n%s", whatsUp12Headers, whatsUp12Text)
	}
	feedResponse, err := http.Get("http://" + cfg.HTTPAuthAddr + "/whatsnew/feed.xml")
	if err != nil {
		t.Fatal(err)
	}
	feedText := readResponseText(t, feedResponse)
	if !strings.Contains(feedText, `<rss version="2.0">`) {
		t.Fatalf("unexpected WhatsUp feed %q", feedText)
	}

	wrongDomainBody := strings.ReplaceAll(whatsUpBody, tokens[tokenDomainWhatsUp], tokens[tokenDomainDirectory])
	wrongDomainResponse := postXML("/whatsnew/whatsnewservice.asmx", wrongDomainBody)
	wrongDomainResponse.Body.Close()
	if wrongDomainResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-domain WhatsUp token status %d", wrongDomainResponse.StatusCode)
	}

	addServiceBody := `<serviceInfo><Handle><Type>Messenger</Type><ForeignId></ForeignId></Handle><InverseRequired>true</InverseRequired></serviceInfo>`
	addServiceResponse := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "AddService", tokens[tokenDomainContacts], addServiceBody)
	addServiceText := readResponseText(t, addServiceResponse)
	assertSOAPXMLWellFormed(t, []byte(addServiceText))
	if !strings.Contains(addServiceText, `<AddServiceResponse xmlns="http://www.msn.com/webservices/AddressBook"><AddServiceResult>1</AddServiceResult></AddServiceResponse>`) {
		t.Fatalf("unexpected AddService response:\n%s", addServiceText)
	}

	membershipByRole := soapServiceRequest(t, cfg, "/abservice/SharingService.asmx", "FindMembershipByRole", tokens[tokenDomainContacts], `<includedRoles><RoleId>Allow</RoleId></includedRoles><view>Full</view><expandMembership>true</expandMembership>`)
	membershipByRoleText := readResponseText(t, membershipByRole)
	assertSOAPXMLWellFormed(t, []byte(membershipByRoleText))
	if !strings.Contains(membershipByRoleText, `<FindMembershipByRoleResponse`) || !strings.Contains(membershipByRoleText, `<MemberRole>Allow</MemberRole>`) || !strings.Contains(membershipByRoleText, `<PassportName>bob@example.com</PassportName>`) {
		t.Fatalf("unexpected FindMembershipByRole response:\n%s", membershipByRoleText)
	}
	if strings.Contains(membershipByRoleText, `<MemberRole>Block</MemberRole>`) || strings.Contains(membershipByRoleText, `<MemberRole>Reverse</MemberRole>`) || strings.Contains(membershipByRoleText, `<MemberRole>Pending</MemberRole>`) {
		t.Fatalf("FindMembershipByRole returned unrequested roles:\n%s", membershipByRoleText)
	}

	findByContacts := soapServiceRequest(t, cfg, "/abservice/abservice.asmx", "ABFindByContacts", tokens[tokenDomainContacts], `<abId>`+zeroABID+`</abId><abView>Full</abView><contactIds><guid>`+userUUID("bob@example.com")+`</guid></contactIds>`)
	findByContactsText := readResponseText(t, findByContacts)
	assertSOAPXMLWellFormed(t, []byte(findByContactsText))
	if !strings.Contains(findByContactsText, `<ABFindByContactsResponse`) || !strings.Contains(findByContactsText, `<passportName>bob@example.com</passportName>`) || !strings.Contains(findByContactsText, `<ab><abId>`+zeroABID+`</abId>`) {
		t.Fatalf("unexpected ABFindByContacts response:\n%s", findByContactsText)
	}

	atomBody := `<?xml version="1.0" encoding="utf-8"?><entry xmlns="http://www.w3.org/2005/Atom"><title>Atom roaming status</title></entry>`
	atomRequest, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/Users("+aliceCID+")/Status", strings.NewReader(atomBody))
	if err != nil {
		t.Fatal(err)
	}
	atomRequest.Header.Set("Content-Type", "application/atom+xml")
	atomRequest.Header.Set("Authorization", "WLID1.0 t="+tokens[tokenDomainRPST]+"&p=")
	atomResponse, err := http.DefaultClient.Do(atomRequest)
	if err != nil {
		t.Fatal(err)
	}
	atomText := readResponseText(t, atomResponse)
	assertSOAPXMLWellFormed(t, []byte(atomText))
	if !strings.Contains(atomText, `<live:legacyPsm>Atom roaming status</live:legacyPsm>`) || !strings.Contains(atomText, `<title>Atom roaming status</title>`) {
		t.Fatalf("unexpected Atom status response:\n%s", atomText)
	}
	profile, err := store.EnsureStorageProfile("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if profile.PersonalStatus != "Atom roaming status" {
		t.Fatalf("Atom personal status %q", profile.PersonalStatus)
	}

	missingTitleRequest, err := http.NewRequest(http.MethodPost, "http://"+cfg.HTTPAuthAddr+"/Users("+aliceCID+")/Status", strings.NewReader(`<?xml version="1.0" encoding="utf-8"?><entry xmlns="http://www.w3.org/2005/Atom"></entry>`))
	if err != nil {
		t.Fatal(err)
	}
	missingTitleRequest.Header.Set("Content-Type", "application/atom+xml")
	missingTitleRequest.Header.Set("Authorization", "WLID1.0 t="+tokens[tokenDomainRPST]+"&p=")
	missingTitleResponse, err := http.DefaultClient.Do(missingTitleRequest)
	if err != nil {
		t.Fatal(err)
	}
	missingTitleResponse.Body.Close()
	if missingTitleResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing Atom title status %d", missingTitleResponse.StatusCode)
	}
	profile, err = store.EnsureStorageProfile("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if profile.PersonalStatus != "Atom roaming status" {
		t.Fatalf("missing Atom title changed personal status to %q", profile.PersonalStatus)
	}
}

func TestHTTPGatewayMSNP24Threads(t *testing.T) {
	cfg, store := startTestServer(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}

	aliceEndpoint := "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	bobEndpoint := "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"
	alice, aliceRegistration := bindMSNP24GatewayTestClient(t, cfg, "alice@example.com", "secret", aliceEndpoint)
	bob, bobRegistration := bindMSNP24GatewayTestClient(t, cfg, "bob@example.com", "secret", bobEndpoint)

	createBody := `<thread><id></id><members><member><mri>8:live:alice</mri><role>admin</role></member><member><mri>8:live:bob</mri><role>user</role></member></members></thread>`
	alice.sendPayload("PUT", []string{"5", `MSGR\THREAD`}, msnp24Payload(aliceRegistration, createBody))
	created := alice.expect("PUT")
	if len(created.Args) != 2 || created.Args[0] != "5" || created.Args[1] != "MSGR" {
		t.Fatalf("unexpected MSNP24 thread create response %#v", created.Args)
	}
	_, createdBody := msnp24SplitPayload(created.Payload)
	createdXML, err := parseXMLTree(createdBody)
	if err != nil {
		t.Fatal(err)
	}
	threadID := xmlText(xmlChild(createdXML, "id"))
	if !strings.HasPrefix(threadID, "19:") || !strings.HasSuffix(threadID, "@thread.skype") {
		t.Fatalf("unexpected MSNP24 thread id %q in %q", threadID, created.Payload)
	}

	for client, name := range map[*gatewayTestClient]string{alice: "alice", bob: "bob"} {
		state := client.expect("NFY")
		if len(state.Args) != 2 || state.Args[1] != `MSGR\THREAD` || !bytes.Contains(state.Payload, []byte("<id>"+threadID+"</id>")) || !bytes.Contains(state.Payload, []byte("<mri>8:live:bob</mri>")) {
			t.Fatalf("unexpected MSNP24 thread state for %s args=%#v payload=%q", name, state.Args, state.Payload)
		}
		activity := client.expect("SDG")
		if !bytes.Contains(activity.Payload, []byte("Message-Type: ThreadActivity/AddMember\r\n")) || !bytes.Contains(activity.Payload, []byte("<target>8:live:bob</target>")) {
			t.Fatalf("unexpected MSNP24 add-member activity for %s %q", name, activity.Payload)
		}
	}

	messageBody := `hello thread`
	threadMessage := []byte("Routing: 1.0\r\nTo: " + threadID + "\r\nFrom: 8:live:bob;epid=" + bobEndpoint + "\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-Type: Text\r\nClient-Message-ID: 12345\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Length: " + fmt.Sprint(len(messageBody)) + "\r\n\r\n" + messageBody)
	bob.sendPayload("SDG", []string{"5", "MSGR"}, msnp24Payload(bobRegistration, string(threadMessage)))
	groupMessage := alice.expect("SDG")
	if !bytes.Contains(groupMessage.Payload, []byte("To: "+threadID+"\r\n")) || !bytes.Contains(groupMessage.Payload, []byte("From: 8:live:bob;epid={BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}\r\n")) || !bytes.Contains(groupMessage.Payload, []byte("Message-ID: ")) || !bytes.HasSuffix(groupMessage.Payload, []byte(messageBody)) {
		t.Fatalf("unexpected MSNP24 thread message %q", groupMessage.Payload)
	}

	alice.sendPayload("GET", []string{"6", `MSGR\MESSAGESBYCONVERSATION`}, msnp24Payload(aliceRegistration, `<messagesbyconversation><id>`+threadID+`</id><start>0</start><pagesize>100</pagesize></messagesbyconversation>`))
	history := alice.expect("GET")
	if !bytes.Contains(history.Payload, []byte("<content>hello thread</content>")) || !bytes.Contains(history.Payload, []byte("<clientmessageid>12345</clientmessageid>")) {
		t.Fatalf("unexpected MSNP24 thread history %q", history.Payload)
	}

	bob.sendPayload("GET", []string{"6", `MSGR\RECENTCONVERSATIONS`}, msnp24Payload(bobRegistration, `<recentconversations><start>0</start><pagesize>100</pagesize></recentconversations>`))
	recent := bob.expect("GET")
	if !bytes.Contains(recent.Payload, []byte("<id>"+threadID+"</id>")) || !bytes.Contains(recent.Payload, []byte("<content>hello thread</content>")) {
		t.Fatalf("unexpected MSNP24 thread recent conversations %q", recent.Payload)
	}

	alice.sendPayload("GET", []string{"7", `MSGR\THREADS`}, msnp24Payload(aliceRegistration, `<threads><thread><id>`+threadID+`</id></thread></threads>`))
	threads := alice.expect("GET")
	if !bytes.Contains(threads.Payload, []byte("<threads-response>")) || !bytes.Contains(threads.Payload, []byte("<mri>8:live:alice</mri>")) || !bytes.Contains(threads.Payload, []byte("<role>admin</role>")) {
		t.Fatalf("unexpected MSNP24 threads response %q", threads.Payload)
	}

	topicBody := `<thread><id>` + threadID + `</id><properties><topic>Test topic</topic></properties></thread>`
	alice.sendPayload("PUT", []string{"8", `MSGR\THREAD`}, msnp24Payload(aliceRegistration, topicBody))
	topicAck := alice.expect("PUT")
	if len(topicAck.Args) != 2 || topicAck.Args[0] != "8" {
		t.Fatalf("unexpected MSNP24 topic response %#v", topicAck.Args)
	}
	for client, name := range map[*gatewayTestClient]string{alice: "alice", bob: "bob"} {
		state := client.expect("NFY")
		if !bytes.Contains(state.Payload, []byte("<topic>Test topic</topic>")) {
			t.Fatalf("MSNP24 topic state missing for %s %q", name, state.Payload)
		}
		activity := client.expect("SDG")
		if !bytes.Contains(activity.Payload, []byte("Message-Type: ThreadActivity/TopicUpdate\r\n")) || !bytes.Contains(activity.Payload, []byte("<value>Test topic</value>")) {
			t.Fatalf("MSNP24 topic activity missing for %s %q", name, activity.Payload)
		}
	}

	deleteAliceBody := `<thread><id>` + threadID + `</id><members><member><mri>8:live:alice</mri></member></members></thread>`
	bob.sendPayload("DEL", []string{"7", `MSGR\THREAD`}, msnp24Payload(bobRegistration, deleteAliceBody))
	denied := bob.expect("241")
	if !bytes.Contains(denied.Payload, []byte("<code>209</code>")) {
		t.Fatalf("expected MSNP24 thread permission error %q", denied.Payload)
	}

	deleteSelfBody := `<thread><id>` + threadID + `</id><members><member><mri>8:live:bob</mri></member></members></thread>`
	bob.sendPayload("DEL", []string{"8", `MSGR\THREAD`}, msnp24Payload(bobRegistration, deleteSelfBody))
	leaveAck := bob.expect("DEL")
	if len(leaveAck.Args) != 2 || leaveAck.Args[0] != "8" {
		t.Fatalf("unexpected MSNP24 thread leave response %#v", leaveAck.Args)
	}
	leaveState := alice.expect("NFY")
	if bytes.Contains(leaveState.Payload, []byte("<mri>8:live:bob</mri>")) || !bytes.Contains(leaveState.Payload, []byte("<mri>8:live:alice</mri>")) {
		t.Fatalf("unexpected MSNP24 thread state after leave %q", leaveState.Payload)
	}
	leaveActivity := alice.expect("SDG")
	if !bytes.Contains(leaveActivity.Payload, []byte("Message-Type: ThreadActivity/DeleteMember\r\n")) || !bytes.Contains(leaveActivity.Payload, []byte("<target>8:live:bob</target>")) {
		t.Fatalf("unexpected MSNP24 delete-member activity %q", leaveActivity.Payload)
	}

	bob.sendPayload("GET", []string{"9", `MSGR\THREADS`}, msnp24Payload(bobRegistration, `<threads><thread><id>`+threadID+`</id></thread></threads>`))
	formerMemberThreads := bob.expect("GET")
	if bytes.Contains(formerMemberThreads.Payload, []byte("<mri>8:live:alice</mri>")) || !bytes.Contains(formerMemberThreads.Payload, []byte("<code>404</code>")) {
		t.Fatalf("former MSNP24 thread member retained access %q", formerMemberThreads.Payload)
	}

	bob.sendPayload("GET", []string{"10", `MSGR\MESSAGESBYCONVERSATION`}, msnp24Payload(bobRegistration, `<messagesbyconversation><id>`+threadID+`</id><start>0</start><pagesize>100</pagesize></messagesbyconversation>`))
	formerHistory := bob.expect("GET")
	for _, expected := range [][]byte{
		[]byte("<messagetype>ThreadActivity/DeleteMember</messagetype>"),
		[]byte("<messagetype>ThreadActivity/TopicUpdate</messagetype>"),
		[]byte("<content>hello thread</content>"),
		[]byte("<from>" + threadID + "</from>"),
	} {
		if !bytes.Contains(formerHistory.Payload, expected) {
			t.Fatalf("MSNP24 former-member history missing %q in %q", expected, formerHistory.Payload)
		}
	}

	bob.sendPayload("GET", []string{"11", `MSGR\RECENTCONVERSATIONS`}, msnp24Payload(bobRegistration, `<recentconversations><start>0</start><pagesize>100</pagesize></recentconversations>`))
	formerRecent := bob.expect("GET")
	if !bytes.Contains(formerRecent.Payload, []byte("<messagetype>ThreadActivity/DeleteMember</messagetype>")) || !bytes.Contains(formerRecent.Payload, []byte("<thread><lastjoinat>")) || !bytes.Contains(formerRecent.Payload, []byte("<topic>Test topic</topic>")) {
		t.Fatalf("unexpected MSNP24 former-member recent thread state %q", formerRecent.Payload)
	}
}

func TestMSNP24TLSListener(t *testing.T) {
	base := DefaultConfig()
	certPath, keyPath := writeTestTLSCertificate(t)
	base.MSNP24TLSAddr = "127.0.0.1:0"
	base.MSNP24TLSCert = certPath
	base.MSNP24TLSKey = keyPath
	cfg, _ := startTestServerWithConfig(t, base)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("test certificate did not parse")
	}
	conn, err := tls.Dial("tcp", cfg.MSNP24TLSAddr, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS10})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := &testClient{conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn), t: t}
	connectBody := `<connect><ver>2</ver><agent><os>winnt</os><osVer>10.0</osVer><proc>x86</proc><lcid>en-us</lcid></agent></connect>`
	client.sendPayload("CNT", []string{"1", "CON"}, msnp24Payload(nil, connectBody))
	response := client.expect("CNT")
	if !bytes.Contains(response.Payload, []byte("<connect-response><ver>2</ver>")) {
		t.Fatalf("unexpected MSNP24 TLS connect response %q", response.Payload)
	}
}
