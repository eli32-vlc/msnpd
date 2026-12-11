package server

import (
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
	if _, err := h.consumeToken(token, "alice@example.com", c.id); err == nil {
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
	participant := &switchboardSession{}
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
