package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHubExpiresUnusedSwitchboardState(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	h := newHub(store)
	c, token, err := h.createChat("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	created := c.emptySince
	h.expireSwitchboardState(created.Add(switchboardTokenTTL + time.Second))
	if _, err := h.consumeToken(token, "alice@example.com", c.wireID); err == nil {
		t.Fatal("expired creator token should be invalid")
	}
	h.mu.RLock()
	_, chatExists := h.chats[c.id]
	h.mu.RUnlock()
	if chatExists {
		t.Fatal("empty expired chat should be removed")
	}
}

func TestHubExpiresEmptyChatAfterParticipantsLeave(t *testing.T) {
	store := openTestStore(t)
	h := newHub(store)
	c, _, err := h.createChat("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	participant := &switchboardSession{user: &User{Email: "alice@example.com"}}
	c.join(participant)
	c.leave(participant)
	emptySince := c.emptySince
	h.expireSwitchboardState(emptySince.Add(switchboardTokenTTL + time.Second))
	h.mu.RLock()
	_, chatExists := h.chats[c.id]
	h.mu.RUnlock()
	if chatExists {
		t.Fatal("empty chat should be removed after expiry")
	}
}

func TestReplaceNotificationAtomicallyKeepsLatestSession(t *testing.T) {
	store := openTestStore(t)
	h := newHub(store)
	first := &notificationSession{user: &User{Email: "alice@example.com"}}
	second := &notificationSession{user: &User{Email: "alice@example.com"}}

	if old := h.replaceNotification(first); len(old) != 0 {
		t.Fatalf("first registration returned %d old sessions", len(old))
	}
	old := h.replaceNotification(second)
	if len(old) != 1 || old[0] != first {
		t.Fatalf("second registration returned %#v", old)
	}
	sessions := h.notificationSessions("alice@example.com")
	if len(sessions) != 1 || sessions[0] != second {
		t.Fatalf("registered sessions %#v", sessions)
	}
}

type memoryConn struct {
	buf bytes.Buffer
}

func (c *memoryConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *memoryConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *memoryConn) Close() error                     { return nil }
func (c *memoryConn) LocalAddr() net.Addr              { return nil }
func (c *memoryConn) RemoteAddr() net.Addr             { return nil }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

func TestBroadcastPresenceSkipsBlockedViewer(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "BL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}

	h := newHub(store)
	aliceConn := &memoryConn{}
	alice := &notificationSession{conn: newWireConn(aliceConn), user: &User{Email: "alice@example.com", DisplayName: "Alice"}}
	alice.setStatus("NLN")
	h.replaceNotification(alice)
	bobConn := &memoryConn{}
	bob := &notificationSession{conn: newWireConn(bobConn), user: &User{Email: "bob@example.com", DisplayName: "Bob"}}
	h.replaceNotification(bob)

	h.broadcastPresence("alice@example.com")
	if bobConn.buf.Len() != 0 {
		t.Fatalf("blocked viewer received presence %q", bobConn.buf.String())
	}
}

func TestMultipartyInvitationsDoNotConsumeCreationQuota(t *testing.T) {
	h := newHub(nil)
	for i := 0; i < multipartyMaxGroupsPerMember; i++ {
		groupID := fmt.Sprintf("group-%02d", i)
		created, limited := h.createMultiparty(groupID, "alice@example.com")
		if !created || limited {
			t.Fatalf("create multiparty %d: created=%v limited=%v", i, created, limited)
		}
		if _, ok := h.joinMultipartyMember(groupID, "alice@example.com"); !ok {
			t.Fatalf("join multiparty %d", i)
		}
		if !h.inviteMultipartyMembers(groupID, "alice@example.com", []string{"bob@example.com"}) {
			t.Fatalf("invite multiparty %d", i)
		}
	}
	created, limited := h.createMultiparty("bob-group", "bob@example.com")
	if !created || limited {
		t.Fatalf("invitations consumed creation quota: created=%v limited=%v", created, limited)
	}
}

func TestBridgeChatReinvitesFormerParticipant(t *testing.T) {
	h := newHub(nil)
	c := h.createBridgeChat()
	c.joinBridge(nil, &User{Email: "alice@example.com", DisplayName: "Alice"})
	if _, err := h.createInvite(c, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	participant := &switchboardSession{server: &Server{hub: h}, user: &User{Email: "bob@example.com", DisplayName: "Bob"}}
	c.join(participant)
	if h.findBridgeChat("alice@example.com", "bob@example.com") != c {
		t.Fatal("active bridge chat should be found")
	}
	c.leave(participant)
	if found := h.findBridgeChat("alice@example.com", "bob@example.com"); found != c {
		t.Fatal("former bridge chat should be reused")
	}
	if !c.needsBridgeInvite("bob@example.com") {
		t.Fatal("former participant should receive a fresh invitation")
	}
}

func TestBridgeMessagesWaitForJoinCompletion(t *testing.T) {
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	conn := &memoryConn{}
	recipient := &switchboardSession{conn: newWireConn(conn), user: &User{Email: "bob@example.com", DisplayName: "Bob"}, chat: c}
	c.join(recipient)
	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello")
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "bob@example.com", "Alice", payload); status != bridgeSendAccepted {
		t.Fatalf("bridge message status %v", status)
	}
	if conn.buf.Len() != 0 {
		t.Fatalf("message arrived before join completion: %q", conn.buf.String())
	}
	c.completeJoin(recipient)
	if !strings.Contains(conn.buf.String(), "hello") {
		t.Fatalf("queued message missing after join completion: %q", conn.buf.String())
	}
}

func TestBridgeQueueCapacityIsReported(t *testing.T) {
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello")
	for i := 0; i < bridgeQueuedMessageLimit; i++ {
		if status := c.sendOrQueueBridgeMessage("alice@example.com", "bob@example.com", "Alice", payload); status != bridgeSendAccepted {
			t.Fatalf("queued message %d status %v", i, status)
		}
	}
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "bob@example.com", "Alice", payload); status != bridgeSendQueueFull {
		t.Fatalf("queue overflow status %v", status)
	}
}

func TestBridgeSignoutDoesNotRemoveRemainingLegacyParticipant(t *testing.T) {
	h := newHub(nil)
	server := &Server{hub: h}
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	conn := &memoryConn{}
	legacy := &switchboardSession{server: server, conn: newWireConn(conn), user: &User{Email: "bob@example.com", DisplayName: "Bob"}, chat: c}
	c.join(legacy)
	bridge := c.joinBridge(server, &User{Email: "bob@example.com", DisplayName: "Bob"})
	conn.buf.Reset()
	c.leave(bridge)
	if conn.buf.Len() != 0 {
		t.Fatalf("remaining legacy participant received account-wide BYE %q", conn.buf.String())
	}
}

func TestBridgedDirectMessageOnlyReachesNamedRecipient(t *testing.T) {
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	bobConn := &memoryConn{}
	bob := &switchboardSession{conn: newWireConn(bobConn), user: &User{Email: "bob@example.com", DisplayName: "Bob"}, chat: c}
	carolConn := &memoryConn{}
	carol := &switchboardSession{conn: newWireConn(carolConn), user: &User{Email: "carol@example.com", DisplayName: "Carol"}, chat: c}
	c.join(bob)
	c.completeJoin(bob)
	c.join(carol)
	c.completeJoin(carol)
	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nprivate")
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "bob@example.com", "Alice", payload); status != bridgeSendAccepted {
		t.Fatalf("bridge message status %v", status)
	}
	if !strings.Contains(bobConn.buf.String(), "private") {
		t.Fatalf("named recipient missing message %q", bobConn.buf.String())
	}
	if carolConn.buf.Len() != 0 {
		t.Fatalf("group participant received direct message %q", carolConn.buf.String())
	}
}

func TestBridgePendingInviteDoesNotStallActiveRecipient(t *testing.T) {
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	bobConn := &memoryConn{}
	bob := &switchboardSession{conn: newWireConn(bobConn), user: &User{Email: "bob@example.com", DisplayName: "Bob"}, chat: c}
	c.join(bob)
	c.completeJoin(bob)
	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nmessage")
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "carol@example.com", "Alice", payload); status != bridgeSendAccepted {
		t.Fatalf("queued invitee message status %v", status)
	}
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "bob@example.com", "Alice", payload); status != bridgeSendAccepted {
		t.Fatalf("active recipient message status %v", status)
	}
	if !strings.Contains(bobConn.buf.String(), "message") {
		t.Fatalf("active recipient was stalled behind pending invite %q", bobConn.buf.String())
	}
}

func TestBridgeJoinOnlyDrainsJoiningRecipient(t *testing.T) {
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nwaiting")
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "carol@example.com", "Alice", payload); status != bridgeSendAccepted {
		t.Fatalf("queued invitee message status %v", status)
	}
	bob := &switchboardSession{conn: newWireConn(&memoryConn{}), user: &User{Email: "bob@example.com", DisplayName: "Bob"}, chat: c}
	c.join(bob)
	c.completeJoin(bob)
	c.mu.Lock()
	remaining := len(c.bridgeMessages)
	c.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("unrelated join drained %d queued messages", remaining)
	}
	carolConn := &memoryConn{}
	carol := &switchboardSession{conn: newWireConn(carolConn), user: &User{Email: "carol@example.com", DisplayName: "Carol"}, chat: c}
	c.join(carol)
	c.completeJoin(carol)
	if !strings.Contains(carolConn.buf.String(), "waiting") {
		t.Fatalf("joining recipient did not receive queued message %q", carolConn.buf.String())
	}
}

func TestBridgeInvitationRefreshesEmptyChatLifetime(t *testing.T) {
	h := newHub(nil)
	c := h.createBridgeChat()
	c.emptySince = time.Now().Add(-switchboardTokenTTL)
	if _, err := h.createInvite(c, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if time.Since(c.emptySince) >= switchboardTokenTTL {
		t.Fatalf("invitation did not refresh empty chat lifetime: %s", c.emptySince)
	}
}

func TestBridgeQueueCapacityIsPerRecipient(t *testing.T) {
	c := &chat{participants: make(map[*switchboardSession]struct{})}
	payload := []byte("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nhello")
	for i := 0; i < bridgeQueuedMessageLimit; i++ {
		if status := c.sendOrQueueBridgeMessage("alice@example.com", "carol@example.com", "Alice", payload); status != bridgeSendAccepted {
			t.Fatalf("queued carol message %d status %v", i, status)
		}
	}
	if status := c.sendOrQueueBridgeMessage("alice@example.com", "bob@example.com", "Alice", payload); status != bridgeSendAccepted {
		t.Fatalf("bob queue blocked by carol backlog: %v", status)
	}
}
