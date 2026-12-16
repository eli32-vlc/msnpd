package server

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type ymsgTestClient struct {
	conn     net.Conn
	buf      []byte
	lastList ymsgFrame
}

func dialYMSG(t *testing.T, addr string) *ymsgTestClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &ymsgTestClient{conn: conn}
}

func (c *ymsgTestClient) send(service uint16, status uint32, sessionID uint32, kv *ymsgKeyValues) {
	var payload []byte
	if kv != nil {
		payload = kv.encode()
	}
	buf := make([]byte, 0, 20+len(payload))
	buf = append(buf, 'Y', 'M', 'S', 'G')
	var version [4]byte
	binary.BigEndian.PutUint16(version[0:2], 10)
	buf = append(buf, version[:]...)
	var header [12]byte
	binary.BigEndian.PutUint16(header[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(header[2:4], service)
	binary.BigEndian.PutUint32(header[4:8], status)
	binary.BigEndian.PutUint32(header[8:12], sessionID)
	buf = append(buf, header[:]...)
	buf = append(buf, payload...)
	if _, err := c.conn.Write(buf); err != nil {
		panic(err)
	}
}

func (c *ymsgTestClient) readFrame(t *testing.T) ymsgFrame {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		frame, consumed, ok := parseYmsgFrame(c.buf)
		if ok {
			c.buf = c.buf[consumed:]
			return frame
		}
		tmp := make([]byte, 4096)
		n, err := c.conn.Read(tmp)
		if err != nil {
			t.Fatalf("reading frame: %v", err)
		}
		c.buf = append(c.buf, tmp[:n]...)
	}
}

func ymsgTestKV(pairs ...string) *ymsgKeyValues {
	kv := newYmsgKeyValues()
	for i := 0; i+1 < len(pairs); i += 2 {
		kv.add(pairs[i], pairs[i+1])
	}
	return kv
}

// clientComputeResponses replicates the client side of the v1 challenge.
func clientComputeResponses(yahooID, password string, challenge []byte) (string, string) {
	passMD5sum := md5.Sum([]byte(password))
	passMD5 := y64Encode(passMD5sum[:])
	crypt := unixMD5Crypt(password, yahooLoginSalt)
	cryptSum := md5.Sum([]byte(crypt))
	passCrypt := y64Encode(cryptSum[:])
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
	p5 := []byte(passMD5)
	p9 := []byte(passCrypt)
	var hashP, hashC []byte
	switch seedVal {
	case 0:
		hashP = concat(checksum, p5, id, challenge)
		hashC = concat(checksum, p9, id, challenge)
	case 1:
		hashP = concat(checksum, id, challenge, p5)
		hashC = concat(checksum, id, challenge, p9)
	case 2:
		hashP = concat(checksum, challenge, p5, id)
		hashC = concat(checksum, challenge, p9, id)
	case 3:
		hashP = concat(checksum, id, p5, challenge)
		hashC = concat(checksum, id, p9, challenge)
	default:
		hashP = concat(checksum, p5, challenge, id)
		hashC = concat(checksum, p9, challenge, id)
	}
	sumP := md5.Sum(hashP)
	sumC := md5.Sum(hashC)
	return y64Encode(sumP[:]), y64Encode(sumC[:])
}

func startYMSGTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	store := openTestStore(t)
	cfg := DefaultConfig()
	cfg.YMSGAddr = "127.0.0.1:0"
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
		if addr := srv.boundAddr("ymsg"); addr != "" {
			return srv, addr
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("YMSG listener did not start")
	return nil, ""
}

func ymsgLogin(t *testing.T, c *ymsgTestClient, yahooID, password string) {
	t.Helper()
	c.send(ymsgServiceHandshake, 0, 0, nil)
	frame := c.readFrame(t)
	if frame.service != ymsgServiceHandshake {
		t.Fatalf("expected handshake reply, got service %x", frame.service)
	}
	c.send(ymsgServiceAuth, 0, 0, ymsgTestKV("1", yahooID))
	frame = c.readFrame(t)
	if frame.service != ymsgServiceAuth {
		t.Fatalf("expected auth challenge, got service %x", frame.service)
	}
	challenge := []byte(frame.kv.get("94"))
	if len(challenge) == 0 {
		t.Fatal("missing challenge")
	}
	resp6, resp96 := clientComputeResponses(yahooID, password, challenge)
	c.send(ymsgServiceAuthResp, 0, 0, ymsgTestKV("0", yahooID, "1", yahooID, "6", resp6, "96", resp96))
	frame = c.readFrame(t)
	if frame.service == ymsgServiceAuthResp {
		t.Fatalf("auth failed with code %s", frame.kv.get("66"))
	}
	if frame.service != ymsgServiceList {
		t.Fatalf("expected buddy list, got service %x", frame.service)
	}
	c.lastList = frame
}

func TestYMSGLoginListAndMessaging(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "hunter2"); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.YMSGAddr = "127.0.0.1:0"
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
		if addr = srv.boundAddr("ymsg"); addr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("YMSG listener did not start")
	}

	// Wrong password must be rejected with an auth error.
	bad := dialYMSG(t, addr)
	bad.send(ymsgServiceHandshake, 0, 0, nil)
	bad.readFrame(t)
	bad.send(ymsgServiceAuth, 0, 0, ymsgTestKV("1", "alice"))
	authFrame := bad.readFrame(t)
	challenge := []byte(authFrame.kv.get("94"))
	resp6, resp96 := clientComputeResponses("alice", "wrongpass", challenge)
	bad.send(ymsgServiceAuthResp, 0, 0, ymsgTestKV("0", "alice", "1", "alice", "6", resp6, "96", resp96))
	errFrame := bad.readFrame(t)
	if errFrame.service != ymsgServiceAuthResp || errFrame.kv.get("66") == "" {
		t.Fatalf("expected auth error, got service %x", errFrame.service)
	}

	alice := dialYMSG(t, addr)
	ymsgLogin(t, alice, "alice", "secret")
	bob := dialYMSG(t, addr)
	ymsgLogin(t, bob, "bob", "hunter2")

	// Bob adds Alice; the add must succeed and presence must be reported.
	bob.send(ymsgServiceFriendAdd, 0, 0, ymsgTestKV("1", "bob", "7", "alice", "65", "Friends", "14", ""))
	var sawAdd, sawPresence bool
	for i := 0; i < 6 && !(sawAdd && sawPresence); i++ {
		frame := bob.readFrame(t)
		if frame.service == ymsgServiceFriendAdd {
			if frame.kv.get("66") != "0" {
				t.Fatalf("friend add failed with code %s", frame.kv.get("66"))
			}
			sawAdd = true
		}
		if frame.service == ymsgServiceContactNew && frame.kv.get("7") == "alice" {
			sawPresence = true
		}
	}
	if !sawAdd {
		t.Fatal("no friend add reply")
	}

	// Alice adds Bob, then Bob's messages reach Alice.
	alice.send(ymsgServiceFriendAdd, 0, 0, ymsgTestKV("1", "alice", "7", "bob", "65", "Friends", "14", ""))
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceFriendAdd && frame.kv.get("66") == "0" {
			break
		}
	}

	bob.send(ymsgServiceMessage, 0, 0, ymsgTestKV("1", "bob", "5", "alice", "14", "hello alice", "97", "1"))
	msgFrame := alice.readFrame(t)
	for i := 0; i < 8 && msgFrame.service != ymsgServiceMessage; i++ {
		msgFrame = alice.readFrame(t)
	}
	if msgFrame.kv.get("14") != "hello alice" || msgFrame.kv.get("4") != "bob" {
		t.Fatalf("unexpected message frame: %v", msgFrame.kv.values)
	}

	// Typing notification relay.
	bob.send(ymsgServiceNotify, 0, 0, ymsgTestKV("1", "bob", "5", "alice", "49", "TYPING", "13", "1"))
	notify := alice.readFrame(t)
	for i := 0; i < 8 && notify.service != ymsgServiceNotify; i++ {
		notify = alice.readFrame(t)
	}
	if notify.kv.get("4") != "bob" {
		t.Fatalf("unexpected notify frame: %v", notify.kv.values)
	}

	// Offline delivery: bob signs off, alice messages him, he logs in again.
	aliceConn := alice
	bob.conn.Close()
	time.Sleep(100 * time.Millisecond)
	aliceConn.send(ymsgServiceMessage, 0, 0, ymsgTestKV("1", "alice", "5", "bob", "14", "are you there", "97", "1"))
	time.Sleep(200 * time.Millisecond)
	bob2 := dialYMSG(t, addr)
	bob2.send(ymsgServiceHandshake, 0, 0, nil)
	bob2.readFrame(t)
	bob2.send(ymsgServiceAuth, 0, 0, ymsgTestKV("1", "bob"))
	auth2 := bob2.readFrame(t)
	r6, r96 := clientComputeResponses("bob", "hunter2", []byte(auth2.kv.get("94")))
	bob2.send(ymsgServiceAuthResp, 0, 0, ymsgTestKV("0", "bob", "1", "bob", "6", r6, "96", r96))
	gotOffline := false
	for i := 0; i < 10; i++ {
		frame := bob2.readFrame(t)
		if frame.service == ymsgServiceMessage && frame.status == ymsgStatusOfflineMsg {
			if strings.Contains(frame.kv.get("14"), "are you there") {
				gotOffline = true
				break
			}
		}
	}
	if !gotOffline {
		t.Fatal("offline message not delivered on login")
	}
}

func TestYMSGChallengeVectors(t *testing.T) {
	// The server and client implementations must agree for every seed value.
	for seedByte := 0; seedByte < 256; seedByte++ {
		challenge := []byte(y64Encode([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(seedByte)}))
		if len(challenge) < 16 {
			continue
		}
		passMD5sum := md5.Sum([]byte("secret"))
		passMD5 := y64Encode(passMD5sum[:])
		cryptSum := md5.Sum([]byte(unixMD5Crypt("secret", yahooLoginSalt)))
		passCrypt := y64Encode(cryptSum[:])
		resp6, resp96 := clientComputeResponses("alice", "secret", challenge)
		if !verifyYmsgChallengeV1("alice", challenge, []byte(passMD5), []byte(passCrypt), []byte(resp6), []byte(resp96)) {
			t.Fatalf("challenge verification mismatch at seed byte %d", seedByte)
		}
	}
	if verifyYmsgChallengeV1("alice", []byte("abcdefghijklmnop"), []byte("x"), []byte("y"), []byte("bad"), []byte("bad")) {
		t.Fatal("invalid responses must not verify")
	}
}

func TestYMSGConferenceAndContactRequest(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "hunter2"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("carol@example.com", "Carol", "pw3"); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.YMSGAddr = "127.0.0.1:0"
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
		if addr = srv.boundAddr("ymsg"); addr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("YMSG listener did not start")
	}

	alice := dialYMSG(t, addr)
	ymsgLogin(t, alice, "alice", "secret")
	bob := dialYMSG(t, addr)
	ymsgLogin(t, bob, "bob", "hunter2")
	carol := dialYMSG(t, addr)
	ymsgLogin(t, carol, "carol", "pw3")

	// alice invites bob to a conference; bob gets ConfInvite with inviter key 50.
	alice.send(ymsgServiceConfInvite, 0, 0, ymsgTestKV("1", "alice", "52", "bob", "57", "conf-1", "58", "join me"))
	found := false
	for i := 0; i < 10; i++ {
		f := bob.readFrame(t)
		if f.service == ymsgServiceConfInvite && f.kv.get("50") == "alice" && f.kv.get("57") == "conf-1" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("bob did not receive conference invite")
	}

	// bob joins; alice gets ConfLogon with key 53=bob.
	bob.send(ymsgServiceConfLogon, 0, 0, ymsgTestKV("1", "bob", "57", "conf-1"))
	found = false
	for i := 0; i < 10; i++ {
		f := alice.readFrame(t)
		if f.service == ymsgServiceConfLogon && f.kv.get("53") == "bob" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("alice did not receive bob join notification")
	}

	// bob messages the conference; alice gets ConfMsg with sender key 3.
	bob.send(ymsgServiceConfMsg, 0, 0, ymsgTestKV("1", "bob", "57", "conf-1", "14", "hi conference", "97", "1"))
	found = false
	for i := 0; i < 10; i++ {
		f := alice.readFrame(t)
		if f.service == ymsgServiceConfMsg && f.kv.get("3") == "bob" && f.kv.get("14") == "hi conference" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("alice did not receive conference message")
	}

	// contact-request notification: carol adds alice, alice gets ContactNew NotAtHome.
	carol.send(ymsgServiceFriendAdd, 0, 0, ymsgTestKV("1", "carol", "7", "alice", "65", "Friends", "14", "please add me"))
	found = false
	for i := 0; i < 10; i++ {
		f := alice.readFrame(t)
		if f.service == ymsgServiceContactNew && f.status == ymsgStatusNotAtHome && f.kv.get("3") == "carol" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("alice did not receive contact-request notification")
	}

	// alice denies: carol gets ContactNew OnVacation and carol's FL entry is removed.
	alice.send(ymsgServiceContactDeny, 0, 0, ymsgTestKV("1", "alice", "7", "carol", "14", "no thanks"))
	found = false
	for i := 0; i < 10; i++ {
		f := carol.readFrame(t)
		if f.service == ymsgServiceContactNew && f.status == ymsgStatusOnVacation && f.kv.get("3") == "alice" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("carol did not receive deny notification")
	}
	remaining, _ := store.Contacts("carol@example.com", "FL")
	for _, c := range remaining {
		if c.Email == "alice@example.com" && !c.Deleted {
			t.Fatal("denied contact still on carol's FL")
		}
	}

	// second session for the same id boots the first
	alice2 := dialYMSG(t, addr)
	alice2.send(ymsgServiceHandshake, 0, 0, nil)
	alice2.readFrame(t)
	alice2.send(ymsgServiceAuth, 0, 0, ymsgTestKV("1", "alice"))
	authF := alice2.readFrame(t)
	r6, r96 := clientComputeResponses("alice", "secret", []byte(authF.kv.get("94")))
	alice2.send(ymsgServiceAuthResp, 0, 0, ymsgTestKV("0", "alice", "1", "alice", "6", r6, "96", r96))
	for i := 0; i < 10; i++ {
		f := alice.readFrame(t)
		if f.service == ymsgServiceLogOff {
			return
		}
	}
	t.Fatal("first session was not booted")
}

func TestYMSGChatRooms(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "hunter2"); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.YMSGAddr = "127.0.0.1:0"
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
		if addr = srv.boundAddr("ymsg"); addr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("YMSG listener did not start")
	}

	alice := dialYMSG(t, addr)
	ymsgLogin(t, alice, "alice", "secret")
	bob := dialYMSG(t, addr)
	ymsgLogin(t, bob, "bob", "hunter2")

	alice.send(ymsgServiceChatLogon, 1, 0, ymsgTestKV("1", "alice", "109", "testroom"))
	// Drain until alice's own chat-logon reply so her membership is synchronized.
	for i := 0; i < 8; i++ {
		if alice.readFrame(t).service == ymsgServiceChatLogon {
			break
		}
	}

	bob.send(ymsgServiceChatLogon, 1, 0, ymsgTestKV("1", "bob", "109", "testroom"))
	var roster ymsgFrame
	for i := 0; i < 8; i++ {
		roster = bob.readFrame(t)
		if roster.service == ymsgServiceChatLogon {
			break
		}
	}
	if roster.service != ymsgServiceChatLogon {
		t.Fatalf("expected chat logon reply, got service %x", roster.service)
	}
	if len(roster.kv.getAll("104")) == 0 {
		t.Fatalf("joining member did not learn existing roster")
	}

	// Alice should learn about the join. Frames may interleave with presence;
	// scan a few frames for the chat one.
	joined := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatMsg && strings.Contains(frame.kv.get("117"), "bob") {
			joined = true
			break
		}
	}
	if !joined {
		t.Fatal("existing member not notified of join")
	}

	bob.send(ymsgServiceChatMsg, 1, 0, ymsgTestKV("1", "bob", "109", "testroom", "117", "hi room"))
	delivered := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatMsg && frame.kv.get("117") == "hi room" {
			delivered = true
			break
		}
	}
	if !delivered {
		t.Fatal("room message not fanned out")
	}

	bob.send(ymsgServiceChatLogoff, 1, 0, ymsgTestKV("1", "bob"))
	left := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatMsg && strings.Contains(frame.kv.get("117"), "left") {
			left = true
			break
		}
	}
	if !left {
		t.Fatal("departure not announced")
	}
}

func TestYMSGVideoChatToken(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.YMSGAddr = "127.0.0.1:0"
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
		if addr = srv.boundAddr("ymsg"); addr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("YMSG listener did not start")
	}
	alice := dialYMSG(t, addr)
	ymsgLogin(t, alice, "alice", "secret")
	alice.send(ymsgServiceVideoChat, 1, 0, ymsgTestKV("1", "alice"))
	var frame ymsgFrame
	for i := 0; i < 8; i++ {
		frame = alice.readFrame(t)
		if frame.service == ymsgServiceVideoChat {
			break
		}
	}
	if frame.service != ymsgServiceVideoChat {
		t.Fatalf("expected videochat reply, got service %x", frame.service)
	}
	if frame.kv.get("61") == "" {
		t.Fatal("videochat reply missing webcam token in key 61")
	}
	if frame.kv.get("1") != "alice" || frame.kv.get("5") != "alice" {
		t.Fatalf("videochat reply keys wrong: 1=%q 5=%q", frame.kv.get("1"), frame.kv.get("5"))
	}
}

func TestYMSGHTTPFileTransfer(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "hunter2"); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.YMSGAddr = "127.0.0.1:0"
	cfg.DispatchAddr = "127.0.0.1:0"
	cfg.NotificationAddr = "127.0.0.1:0"
	cfg.SwitchboardAddr = "127.0.0.1:0"
	cfg.HTTPAuthAddr = "127.0.0.1:0"
	srv := New(cfg, store)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Run(ctx) }()
	var yaddr, haddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		yaddr = srv.boundAddr("ymsg")
		haddr = srv.boundAddr("httpauth")
		if yaddr != "" && haddr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if yaddr == "" || haddr == "" {
		t.Fatal("listeners did not start")
	}

	alice := dialYMSG(t, yaddr)
	ymsgLogin(t, alice, "alice", "secret")
	bob := dialYMSG(t, yaddr)
	ymsgLogin(t, bob, "bob", "hunter2")

	// extract alice's T token from her buddy list cookies
	token := ""
	for i := 0; i < 1; i++ {
		f := alice.lastList
		for _, cookie := range f.kv.getAll("59") {
			if !strings.HasPrefix(cookie, "T\t") {
				continue
			}
			for _, field := range strings.Split(strings.TrimPrefix(cookie, "T\t"), "&") {
				if strings.HasPrefix(field, "z=") {
					token = strings.TrimPrefix(field, "z=")
				}
			}
		}
		if token != "" {
			break
		}
	}
	if token == "" {
		t.Fatal("no T cookie in buddy list")
	}

	// upload a file as alice for bob
	fileContent := bytes.Repeat([]byte("hello file "), 100)
	kv := ymsgTestKV("0", "alice", "5", "bob", "14", "a file for you", "27", "C:\\temp\\notes.txt", "28", fmt.Sprintf("%d", len(fileContent)))
	payload := kv.encode()
	hdr := make([]byte, 20)
	copy(hdr, []byte("YMSG"))
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(payload)+4))
	binary.BigEndian.PutUint16(hdr[10:12], ymsgServiceFileTransfer)
	binary.BigEndian.PutUint32(hdr[16:20], 1)
	// truncated packet: payload, then the incomplete key-29 marker, then the raw stream
	body := append(append(hdr, payload...), []byte{0x32, 0x39, 0xc0, 0x80}...)
	body = append(body, fileContent...)
	req, err := http.NewRequest("POST", "http://"+haddr+"/notifyft", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "Y=x; T=z="+token+"&a=&sk="+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("upload status %d", resp.StatusCode)
	}

	// bob receives a FileTransfer notification with the download URL
	url := ""
	confirmed := false
	for i := 0; i < 12; i++ {
		f := bob.readFrame(t)
		if f.service == ymsgServiceFileTransfer && f.kv.get("20") != "" {
			url = f.kv.get("20")
			if f.kv.get("5") != "alice" || f.kv.get("14") != "a file for you" {
				t.Fatalf("wrong ft keys: %v", f.kv.values)
			}
			break
		}
	}
	if url == "" {
		t.Fatal("bob did not receive file transfer notification")
	}
	// alice receives the upload confirmation
	for i := 0; i < 12; i++ {
		f := alice.readFrame(t)
		if f.service == ymsgServiceFileTransfer && f.kv.get("5") == "bob" {
			confirmed = true
			break
		}
	}
	if !confirmed {
		t.Fatal("alice did not receive upload confirmation")
	}
	// download the file through the URL path
	parts := strings.SplitN(url, "/storage/file/", 2)
	if len(parts) != 2 {
		t.Fatalf("unexpected url %s", url)
	}
	dl, err := http.Get("http://" + haddr + "/storage/file/" + parts[1])
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(dl.Body)
	dl.Body.Close()
	if !bytes.Equal(data, fileContent) {
		t.Fatal("downloaded content mismatch")
	}
	// second download is gone
	dl2, _ := http.Get("http://" + haddr + "/storage/file/" + parts[1])
	if dl2 != nil {
		dl2.Body.Close()
		if dl2.StatusCode != 404 {
			t.Fatalf("expected 404 after download, got %d", dl2.StatusCode)
		}
	}
}
