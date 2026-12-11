package server

import (
	"path/filepath"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "msnpd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestStoreUsersAndLegacyAuth(t *testing.T) {
	store := openTestStore(t)
	user, err := store.CreateUser("Alice@Example.com", "Alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "alice@example.com" {
		t.Fatalf("email %q", user.Email)
	}
	if _, err := store.Authenticate(user.Email, LegacyMD5(user.Salt, "secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate(user.Email, LegacyMD5(user.Salt, "wrong")); err == nil {
		t.Fatal("expected wrong password to fail")
	}
}

func TestStoreContactLists(t *testing.T) {
	store := openTestStore(t)
	alice, err := store.CreateUser("alice@example.com", "Alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	mutation, err := store.AddContact(alice.Email, "FL", "bob@example.com", "Bobby")
	if err != nil {
		t.Fatal(err)
	}
	if mutation.Revision != 2 {
		t.Fatalf("revision %d, want 2", mutation.Revision)
	}
	if mutation.ReverseRevision != 2 {
		t.Fatalf("reverse revision %d, want 2", mutation.ReverseRevision)
	}
	forward, err := store.Contacts(alice.Email, "FL")
	if err != nil {
		t.Fatal(err)
	}
	if len(forward) != 1 || forward[0].Email != "bob@example.com" || forward[0].DisplayName != "Bobby" {
		t.Fatalf("forward contacts %#v", forward)
	}
	reverse, err := store.Contacts("bob@example.com", "RL")
	if err != nil {
		t.Fatal(err)
	}
	if len(reverse) != 1 || reverse[0].Email != alice.Email {
		t.Fatalf("reverse contacts %#v", reverse)
	}
	if _, err := store.AddContact(alice.Email, "BL", "bob@example.com", "Bobby"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact(alice.Email, "AL", "bob@example.com", "Bobby"); err != ErrConflictingLists {
		t.Fatalf("expected conflict, got %v", err)
	}
	if _, err := store.RemoveContact(alice.Email, "BL", "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact(alice.Email, "AL", "bob@example.com", "Bobby"); err != nil {
		t.Fatal(err)
	}
}
