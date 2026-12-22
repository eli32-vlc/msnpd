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
	"strconv"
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

// readUntilService drains frames until one carries the wanted service,
// tolerating interleaved presence/notify traffic.
func (c *ymsgTestClient) readUntilService(t *testing.T, service uint16, maxFrames int) *ymsgFrame {
	t.Helper()
	for i := 0; i < maxFrames; i++ {
		frame := c.readFrame(t)
		if frame.service == service {
			return &frame
		}
	}
	return nil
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

	// Chat-online handshake first, as the real client does.
	alice.send(ymsgServiceChatOnline, 0, 0, ymsgTestKV("109", "alice", "1", "alice", "6", "abcde"))
	onlineConfirmed := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatOnline {
			onlineConfirmed = true
			break
		}
	}
	if !onlineConfirmed {
		t.Fatal("chat-online handshake not confirmed")
	}

	alice.send(ymsgServiceChatJoin, 0, 0, ymsgTestKV("1", "alice", "104", "testroom", "62", "2", "129", "0"))
	for i := 0; i < 8; i++ {
		if alice.readFrame(t).service == ymsgServiceChatJoin {
			break
		}
	}

	bob.send(ymsgServiceChatOnline, 0, 0, ymsgTestKV("109", "bob", "1", "bob", "6", "abcde"))
	bob.send(ymsgServiceChatJoin, 0, 0, ymsgTestKV("1", "bob", "104", "testroom", "62", "2", "129", "0"))
	var roster ymsgFrame
	for i := 0; i < 8; i++ {
		roster = bob.readFrame(t)
		if roster.service == ymsgServiceChatJoin {
			break
		}
	}
	if roster.service != ymsgServiceChatJoin {
		t.Fatalf("expected chat join reply, got service %x", roster.service)
	}
	if roster.kv.get("104") != "testroom" {
		t.Fatalf("join reply missing room key 104: %v", roster.kv)
	}
	foundAlice := false
	for _, id := range roster.kv.getAll("109") {
		if id == "alice" {
			foundAlice = true
		}
	}
	if !foundAlice {
		t.Fatalf("joining member did not learn existing roster, 109s=%v", roster.kv.getAll("109"))
	}

	joined := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatJoin && frame.kv.get("109") == "bob" {
			joined = true
			break
		}
	}
	if !joined {
		t.Fatal("existing member not notified of join")
	}

	bob.send(ymsgServiceChatMsg, 0, 0, ymsgTestKV("1", "bob", "104", "testroom", "117", "hi room"))
	delivered := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatMsg && frame.kv.get("117") == "hi room" && frame.kv.get("109") == "bob" {
			delivered = true
			break
		}
	}
	if !delivered {
		t.Fatal("room message not fanned out")
	}

	bob.send(ymsgServiceChatLeave, 0, 0, ymsgTestKV("1", "bob", "104", "testroom"))
	left := false
	for i := 0; i < 8; i++ {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceChatExit && frame.kv.get("109") == "bob" {
			left = true
			break
		}
	}
	if !left {
		t.Fatal("departure not announced")
	}
}

func TestYMSGAudibleAndAuthReq15(t *testing.T) {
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

	// Audibles relay peer-to-peer with the sender's keys intact.
	aud := newYmsgKeyValues()
	aud.add("1", "alice")
	aud.add("5", "bob")
	aud.add("230", "cheer.en.us.cheer")
	aud.add("231", "Cheer!")
	aud.add("232", "4e8691499d9c0fb8374478ff9720f4a9ea4a4915")
	alice.send(ymsgServiceAudible, ymsgStatusAvailable, 1, aud)
	relayed := bob.readUntilService(t, ymsgServiceAudible, 8)
	if relayed == nil || relayed.kv.get("230") != "cheer.en.us.cheer" || relayed.kv.get("232") == "" {
		t.Fatalf("audible not relayed: %+v", relayed)
	}

	// v15 file-transfer signaling relays peer-to-peer.
	ft := newYmsgKeyValues()
	ft.add("1", "alice")
	ft.add("5", "bob")
	ft.add("265", "xfer-id-1")
	ft.add("222", "1")
	ft.add("27", "photo.jpg")
	ft.add("28", "12345")
	alice.send(ymsgServiceFileTrans15, ymsgStatusAvailable, 1, ft)
	ftFrame := bob.readUntilService(t, ymsgServiceFileTrans15, 8)
	if ftFrame == nil || ftFrame.kv.get("265") != "xfer-id-1" || ftFrame.kv.get("27") != "photo.jpg" {
		t.Fatalf("filetrans15 not relayed: %+v", ftFrame)
	}

	// Alice adds bob first — the authorization response only takes effect
	// against a real pending request.
	alice.send(ymsgServiceFriendAdd, 0, 0, ymsgTestKV("1", "alice", "7", "bob", "65", "Friends", "14", ""))
	alice.readUntilService(t, ymsgServiceFriendAdd, 8)

	// Bob authorizes alice's add request: alice receives a status-1
	// response keyed 4=bob, 13=1, and both become contacts.
	auth := newYmsgKeyValues()
	auth.add("1", "bob")
	auth.add("5", "alice")
	auth.add("13", "1")
	auth.add("334", "0")
	bob.send(ymsgServiceAuthReq15, ymsgStatusAvailable, 1, auth)
	resp := alice.readUntilService(t, ymsgServiceAuthReq15, 8)
	if resp == nil || resp.status != 1 || resp.kv.get("4") != "bob" || resp.kv.get("13") != "1" {
		t.Fatalf("auth response not relayed correctly: %+v", resp)
	}
	contacts, err := store.Contacts("alice@example.com", "FL")
	if err != nil || len(contacts) == 0 {
		t.Fatalf("alice missing mutual contact after authorization: %v", err)
	}
	rev, err := store.Contacts("bob@example.com", "FL")
	if err != nil || len(rev) == 0 {
		t.Fatalf("bob missing mutual contact after authorization: %v", err)
	}

	// A decline carries the message through.
	deny := newYmsgKeyValues()
	deny.add("1", "bob")
	deny.add("5", "alice")
	deny.add("13", "2")
	deny.add("97", "1")
	deny.add("14", "no thanks")
	bob.send(ymsgServiceAuthReq15, ymsgStatusAvailable, 1, deny)
	resp = alice.readUntilService(t, ymsgServiceAuthReq15, 8)
	if resp == nil || resp.kv.get("13") != "2" || resp.kv.get("14") != "no thanks" {
		t.Fatalf("decline not relayed correctly: %+v", resp)
	}
}

// TestYmsgMSNPFederation exercises the cross-network bridge both ways: a
// Yahoo-only user and an MSNP-only user exchange messages, with the server
// translating between the pager protocol and the switchboard.
func TestYmsgMSNPFederation(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "hunter2"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "AL", "alice@example.com", "Alice"); err != nil {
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
	ymsgAddr := waitForServerListener(t, srv, "ymsg")
	cfg.DispatchAddr = waitForServerListener(t, srv, "dispatch")
	cfg.NotificationAddr = waitForServerListener(t, srv, "notification")
	cfg.SwitchboardAddr = waitForServerListener(t, srv, "switchboard")
	cfg.HTTPAuthAddr = waitForServerListener(t, srv, "httpauth")

	// alice is on the Yahoo frontend only; bob is on MSNP only.
	alice := dialYMSG(t, ymsgAddr)
	ymsgLogin(t, alice, "alice", "secret")
	bob := loginMSNPTWN(t, cfg, "MSNP8", "bob@example.com", "hunter2")
	defer bob.conn.Close()

	// Yahoo -> MSNP: alice's message produces an RNG invite for bob, and
	// the text arrives once he joins the switchboard.
	im := newYmsgKeyValues()
	im.add("1", "alice")
	im.add("5", "bob")
	im.add("14", "hello federation")
	im.add("97", "1")
	alice.send(ymsgServiceMessage, ymsgStatusAvailable, 1, im)
	rng := bob.expect("RNG")
	if len(rng.Args) < 6 || rng.Args[4] != "alice@example.com" {
		t.Fatalf("unexpected federation RNG args %#v", rng.Args)
	}
	bobSB := dialTestClient(t, cfg.SwitchboardAddr)
	defer bobSB.conn.Close()
	bobSB.send("ANS", "1", "bob@example.com", rng.Args[3], rng.Args[0])
	bobSB.expect("ANS")
	msg := bobSB.expect("MSG")
	if !strings.Contains(string(msg.Payload), "hello federation") {
		t.Fatalf("federated message missing in switchboard: %q", msg.Payload)
	}

	// MSNP -> Yahoo: bob's reply arrives on alice's pager connection.
	reply := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nfederated reply")
	bobSB.sendPayload("MSG", []string{"2", "A"}, reply)
	bobSB.expect("ACK")
	frame := alice.readUntilService(t, ymsgServiceMessage, 8)
	if frame == nil || frame.kv.get("4") != "bob" || frame.kv.get("14") != "federated reply" {
		t.Fatalf("federated reply did not reach the pager: %+v", frame)
	}

	// Typing notifications translate too.
	typing := []byte("MIME-Version: 1.0\r\nContent-Type: text/x-msmsgscontrol\r\nTypingUser: bob@example.com\r\n\r\n\r\n")
	bobSB.sendPayload("MSG", []string{"3", "A"}, typing)
	bobSB.expect("ACK")
	notify := alice.readUntilService(t, ymsgServiceNotify, 8)
	if notify == nil || notify.kv.get("49") != "TYPING" || notify.kv.get("4") != "bob" {
		t.Fatalf("typing notification did not bridge: %+v", notify)
	}
}

// TestYmsgMSNPPresenceFederation verifies presence crosses the networks in
// both directions: the Yahoo-only user appears online to the Messenger
// client, and Messenger sign-in/sign-off reaches the pager.
func TestYmsgMSNPPresenceFederation(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "hunter2"); err != nil {
		t.Fatal(err)
	}
	for _, membership := range []struct{ owner, email string }{
		{"alice@example.com", "bob@example.com"},
		{"bob@example.com", "alice@example.com"},
	} {
		if _, err := store.AddContact(membership.owner, "FL", membership.email, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddContact(membership.owner, "AL", membership.email, ""); err != nil {
			t.Fatal(err)
		}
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
	ymsgAddr := waitForServerListener(t, srv, "ymsg")
	cfg.DispatchAddr = waitForServerListener(t, srv, "dispatch")
	cfg.NotificationAddr = waitForServerListener(t, srv, "notification")
	cfg.SwitchboardAddr = waitForServerListener(t, srv, "switchboard")
	cfg.HTTPAuthAddr = waitForServerListener(t, srv, "httpauth")

	// alice signs into the pager first; when bob signs into MSNP his initial
	// presence sync must already show her online even though she has never
	// touched a Messenger service.
	alice := dialYMSG(t, ymsgAddr)
	ymsgLogin(t, alice, "alice", "secret")
	bob := loginMSNPTWN(t, cfg, "MSNP8", "bob@example.com", "hunter2")
	defer bob.conn.Close()
	bob.send("CHG", "5", "NLN", "0")
	bob.expect("CHG")
	seen := false
	for i := 0; i < 10; i++ {
		frame := bob.expectAny()
		if frame.Command == "ILN" && len(frame.Args) >= 2 && frame.Args[1] == "NLN" && strings.Contains(frame.Args[2], "alice@example.com") {
			seen = true
			break
		}
		if frame.Command == "NLN" && len(frame.Args) >= 2 && frame.Args[0] == "NLN" && strings.Contains(frame.Args[1], "alice@example.com") {
			seen = true
			break
		}
	}
	if !seen {
		t.Fatal("bob never saw federated alice online")
	}

	// MSNP -> Yahoo: bob's sign-off reaches alice's pager as a logoff notice.
	bob.conn.Close()
	logged := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !logged {
		frame := alice.readFrame(t)
		if frame.service == ymsgServiceLogOff {
			for _, v := range frame.kv.getAll("7") {
				if v == "bob" {
					logged = true
				}
			}
		}
	}
	if !logged {
		t.Fatal("alice never saw federated bob sign off")
	}
}

func TestYCHTChatRooms(t *testing.T) {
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
	// YCHT rides the same listener as YMSG through protocol sniffing.
	_ = cfg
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

	join := func(t *testing.T, id string) net.Conn {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		token, err := store.CreateAuthTokenWithSecret(id+"@example.com", time.Hour, tokenDomainYmsgCookie, "")
		if err != nil {
			t.Fatal(err)
		}
		loginPayload := id + "\x01Y=fake; T=z=" + token
		if _, err := conn.Write(encodeYchtPacket(ychtServiceLogin, 0, []string{loginPayload})); err != nil {
			t.Fatal(err)
		}
		readYcht(t, conn) // login ack
		if _, err := conn.Write(encodeYchtPacket(ychtServiceChatJoin, 0, []string{"testroom"})); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	aliceConn := join(t, "alice")
	rosterA := readYcht(t, aliceConn)
	if rosterA.service != ychtServiceChatJoin {
		t.Fatalf("expected join ack, got service %x", rosterA.service)
	}
	bobConn := join(t, "bob")
	rosterB := readYcht(t, bobConn)
	if len(rosterB.fields) < 5 || !strings.Contains(rosterB.fields[4], "alice") {
		t.Fatalf("ycht roster missing existing member: %v", rosterB.fields)
	}
	notice := readYcht(t, aliceConn)
	if len(notice.fields) < 5 || !strings.Contains(notice.fields[4], "bob") {
		t.Fatalf("join notice missing new member: %v", notice.fields)
	}

	if _, err := bobConn.Write(encodeYchtPacket(ychtServiceChatMsg, 0, []string{"testroom\x01hello ycht"})); err != nil {
		t.Fatal(err)
	}
	msg := readYcht(t, aliceConn)
	if msg.service != ychtServiceChatMsg || len(msg.fields) < 3 || msg.fields[1] != "bob" || msg.fields[2] != "hello ycht" {
		t.Fatalf("ycht message not fanned out correctly: %v", msg.fields)
	}

	bobConn.Close()
	part := readYcht(t, aliceConn)
	if part.service != ychtServiceChatPart || len(part.fields) < 2 || part.fields[1] != "bob" {
		t.Fatalf("ycht part notice wrong: %v", part.fields)
	}
}

type ychtTestPacket struct {
	service uint32
	fields  []string
}

func readYcht(t *testing.T, conn net.Conn) ychtTestPacket {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	header := make([]byte, ychtHeaderLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatal(err)
	}
	if string(header[:4]) != "YCHT" {
		t.Fatalf("bad ycht magic %q", header[:4])
	}
	service := binary.BigEndian.Uint32(header[8:12])
	payloadLen := int(binary.BigEndian.Uint16(header[14:16]))
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatal(err)
	}
	return ychtTestPacket{service: service, fields: strings.Split(string(payload), string(ychtSeparator))}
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

func TestYMSGPictureUploadFlow(t *testing.T) {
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
	var ymsgAddr, httpAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ymsgAddr = srv.boundAddr("ymsg")
		httpAddr = srv.boundAddr("httpauth")
		if ymsgAddr != "" && httpAddr != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ymsgAddr == "" || httpAddr == "" {
		t.Fatal("listeners did not start")
	}

	alice := dialYMSG(t, ymsgAddr)
	ymsgLogin(t, alice, "alice", "secret")

	// Grab alice's T-cookie token: the server exposes it during login in key
	// 59's cookie block; for the test, mint one through the store instead.
	token, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainYmsgCookie, "")
	if err != nil {
		t.Fatal(err)
	}

	// Build a PICTURE_UPLOAD (0xc2) packet and POST it to /notifyft.
	png := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, bytes.Repeat([]byte{7}, 64)...)
	kv := newYmsgKeyValues()
	kv.add("1", "alice")
	kv.add("38", "604800")
	kv.add("0", "alice")
	kv.add("28", strconv.Itoa(len(png)))
	kv.add("27", "mypic.png")
	kv.add("14", "")
	payload := kv.encode()
	buf := make([]byte, 0, 20+len(payload))
	buf = append(buf, 'Y', 'M', 'S', 'G')
	var version [4]byte
	binary.BigEndian.PutUint16(version[0:2], 10)
	buf = append(buf, version[:]...)
	var header [12]byte
	binary.BigEndian.PutUint16(header[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(header[2:4], ymsgServicePictureUpload)
	buf = append(buf, header[:]...)
	packet := append(buf, payload...)
	// Truncate the length field like the real client does, append the 29
	// marker and then the raw image bytes.
	binary.BigEndian.PutUint16(packet[8:10], 0)
	body := append(packet, []byte("29\xc0\x80")...)
	body = append(body, png...)

	req, err := http.NewRequest("POST", "http://"+httpAddr+"/notifyft", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "T=z="+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("picture upload rejected with %d", resp.StatusCode)
	}

	// The pager session must receive the 0xc2 result carrying key 20.
	var result ymsgFrame
	for i := 0; i < 8; i++ {
		result = alice.readFrame(t)
		if result.service == ymsgServicePictureUpload {
			break
		}
	}
	if result.service != ymsgServicePictureUpload {
		t.Fatalf("no upload result frame, last service %x", result.service)
	}
	url := result.kv.get("20")
	if !strings.Contains(url, "/ymsgpic/") {
		t.Fatalf("upload result missing hosted URL: %q", url)
	}

	// The hosted URL must serve the exact image bytes back.
	picResp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(picResp.Body)
	picResp.Body.Close()
	if err != nil || !bytes.Equal(got, png) {
		t.Fatalf("hosted picture mismatch len=%d err=%v", len(got), err)
	}

	// A checksum broadcast is redistributed and shows up in presence.
	alice.send(ymsgServicePictureChecksum, 0, 0, ymsgTestKV("1", "alice", "212", "1", "192", "12345"))
	time.Sleep(200 * time.Millisecond)
	if got := srv.ymsg.pictureChecksum("alice"); got != "12345" {
		t.Fatalf("checksum not recorded: %q", got)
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
