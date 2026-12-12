package server

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUserTileObjectReferenceChecksum(t *testing.T) {
	data := []byte("tile")
	reference := userTileObjectReference("example@hotmail.com", data)
	for _, expected := range []string{
		"%3Cmsnobj%20Creator%3D%22example%40hotmail.com%22",
		"Size%3D%224%22",
		"Type%3D%223%22",
		"Location%3D%22usertile.dat%22",
		"SHA1D%3D%22",
		"SHA1C%3D%22",
	} {
		if !strings.Contains(reference, expected) {
			t.Fatalf("object reference missing %s: %s", expected, reference)
		}
	}
	sha1d := base64.StdEncoding.EncodeToString(sha1sum(data))
	if !strings.Contains(reference, msnObjectURLEncode(sha1d)) {
		t.Fatalf("object reference does not contain encoded SHA1D %s: %s", sha1d, reference)
	}
}

func TestHubUserTileObjectReferenceCache(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "msnpd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveUserTile("alice@example.com", "image/png", []byte("one"), []byte("one"), "", nil); err != nil {
		t.Fatal(err)
	}
	h := newHub(store)
	first := h.userTileObjectReference("alice@example.com")
	if first == "" {
		t.Fatal("missing generated object reference")
	}
	if again := h.userTileObjectReference("alice@example.com"); again != first {
		t.Fatal("cached object reference changed")
	}
	before := time.Now().UnixMilli()
	for time.Now().UnixMilli() == before {
		time.Sleep(time.Millisecond)
	}
	if err := store.SaveUserTile("alice@example.com", "image/png", []byte("two"), []byte("two"), "", nil); err != nil {
		t.Fatal(err)
	}
	if updated := h.userTileObjectReference("alice@example.com"); updated == "" || updated == first {
		t.Fatal("object reference cache did not invalidate after tile update")
	}
}

func TestPresenceObjectReferenceRespectsExplicitClear(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "msnpd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	user, err := store.CreateUser("alice@example.com", "Alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveUserTile("alice@example.com", "image/png", []byte("one"), []byte("one"), "", nil); err != nil {
		t.Fatal(err)
	}
	h := newHub(store)
	session := &notificationSession{user: user}
	session.setPresence("NLN", "0", "")
	if h.presenceObjectReference(session) == "" {
		t.Fatal("stored tile was not used as fallback")
	}
	session.setPresence("NLN", "0", "", true)
	if got := h.presenceObjectReference(session); got != "" {
		t.Fatalf("explicit empty object fell back to stored tile %q", got)
	}
	session.setPresence("NLN", "0", "explicit", true)
	if got := h.presenceObjectReference(session); got != "explicit" {
		t.Fatalf("explicit object %q", got)
	}
}
