package server

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestAuthTokenDomains(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	messengerToken, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainMessenger, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticateTokenIdentity(messengerToken, tokenDomainMessenger); err != nil {
		t.Fatalf("messenger token rejected for messenger service: %v", err)
	}
	if _, err := store.AuthenticateTokenIdentity(messengerToken, tokenDomainContacts); err == nil {
		t.Fatal("messenger token accepted for contacts service")
	}
	clearToken, err := store.CreateAuthTokenWithSecret("alice@example.com", time.Hour, tokenDomainMessengerClear, "proof-secret")
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := store.AuthenticateTokenWithSecret("alice@example.com", clearToken, tokenDomainMessengerClear)
	if err != nil || secret != "proof-secret" {
		t.Fatalf("clear token rejected for SSO: secret %q err %v", secret, err)
	}
	if _, _, err := store.AuthenticateTokenWithSecret("alice@example.com", clearToken, tokenDomainMessenger); err == nil {
		t.Fatal("clear token accepted for messenger service")
	}
	if _, err := store.AuthenticateToken("alice@example.com", clearToken); err == nil {
		t.Fatal("proof-bearing clear token accepted for TWN")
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

func TestAllowsContactPrivacyModes(t *testing.T) {
	store := openTestStore(t)
	observed, err := store.CreateUser("observed@example.com", "Observed", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("viewer@example.com", "Viewer", "secret"); err != nil {
		t.Fatal(err)
	}

	allowed, err := store.AllowsContact(observed.Email, "viewer@example.com")
	if err != nil || !allowed {
		t.Fatalf("default AL mode should allow unknown viewers: allowed=%v err=%v", allowed, err)
	}
	if _, err := store.SetPrivacy(observed.Email, "BLP", "BL"); err != nil {
		t.Fatal(err)
	}
	allowed, err = store.AllowsContact(observed.Email, "viewer@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("BL mode should block unknown viewers")
	}
	if _, err := store.AddContact(observed.Email, "AL", "viewer@example.com", "Viewer"); err != nil {
		t.Fatal(err)
	}
	allowed, err = store.AllowsContact(observed.Email, "viewer@example.com")
	if err != nil || !allowed {
		t.Fatalf("explicit AL entry should allow viewer in BL mode: allowed=%v err=%v", allowed, err)
	}
	if _, err := store.RemoveContact(observed.Email, "AL", "viewer@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact(observed.Email, "BL", "viewer@example.com", "Viewer"); err != nil {
		t.Fatal(err)
	}
	allowed, err = store.AllowsContact(observed.Email, "viewer@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("explicit BL entry should block viewer")
	}
}

func TestOfflineMailboxQuota(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	largeBody := strings.Repeat("a", offlineMailboxByteLimit-1024)
	if _, err := store.SaveOfflineMessage("bob@example.com", "Bob", "alice@example.com", largeBody, "", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveOfflineMessage("bob@example.com", "Bob", "alice@example.com", strings.Repeat("a", 2048), "", 1); err != ErrOfflineMailboxFull {
		t.Fatalf("expected mailbox quota failure, got %v", err)
	}
	messages, err := store.OfflineMessages("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 {
		t.Fatalf("over-quota message was stored: %#v", messages)
	}
}

func TestLegacySaltProbeUsesPersistentServerSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.LegacySaltProbe("missing@example.com")
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.LegacySaltProbe("other@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("different accounts should receive different probe salts")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	again, err := reopened.LegacySaltProbe("missing@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatal("probe salt should stay stable across restarts")
	}
}

func TestUserPropertiesPersistAndRevise(t *testing.T) {
	store := openTestStore(t)
	user, err := store.CreateUser("alice@example.com", "Alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	revision, err := store.SetUserProperty(user.Email, "PHH", "1 (222) 3333")
	if err != nil {
		t.Fatal(err)
	}
	if revision != user.Revision+1 {
		t.Fatalf("revision %d, want %d", revision, user.Revision+1)
	}
	properties, err := store.UserProperties(user.Email)
	if err != nil {
		t.Fatal(err)
	}
	if properties["PHH"] != "1 (222) 3333" {
		t.Fatalf("properties %#v", properties)
	}
	if _, err := store.SetUserProperty(user.Email, "PHH", ""); err != nil {
		t.Fatal(err)
	}
	properties, err = store.UserProperties(user.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := properties["PHH"]; ok {
		t.Fatalf("property not removed %#v", properties)
	}
}

func TestRemoveGroupAllowsTelephoneOnlyContact(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "tel:+15551111222", "John"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "tel:+15551111222", "John", group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveGroup("alice@example.com", group.ID); err != nil {
		t.Fatalf("removing group with telephone contact: %v", err)
	}
	flags, err := store.ContactFlags("alice@example.com", "tel:+15551111222")
	if err != nil || !flags.Forward {
		t.Fatalf("group deletion removed forward contact: %#v %v", flags, err)
	}
}

func TestGroupAdditionPreservesContactDisplayName(t *testing.T) {
	store := openTestStore(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bobby"); err != nil {
		t.Fatal(err)
	}
	group, _, err := store.AddGroup("alice@example.com", "Friends")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContactToGroup("alice@example.com", "bob@example.com", "", group.ID); err != nil {
		t.Fatal(err)
	}
	flags, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || flags.DisplayName != "Bobby" {
		t.Fatalf("group addition changed nickname: %#v %v", flags, err)
	}
}

func TestPrivacyListAdditionPreservesContactDisplayName(t *testing.T) {
	store := openTestStore(t)
	for _, user := range []struct{ email, name string }{
		{"alice@example.com", "Alice"},
		{"bob@example.com", "Bob"},
	} {
		if _, err := store.CreateUser(user.email, user.name, "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bobby"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "AL", "bob@example.com", "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	contact, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if contact.DisplayName != "Bobby" {
		t.Fatalf("display name %q, want Bobby", contact.DisplayName)
	}
}

func TestStoreMigratesOfflineMessageSequence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "msnpd.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE offline_messages (
		id TEXT PRIMARY KEY,
		sender_email TEXT NOT NULL COLLATE NOCASE,
		sender_name TEXT NOT NULL,
		recipient_email TEXT NOT NULL COLLATE NOCASE,
		body TEXT NOT NULL,
		run_id TEXT NOT NULL,
		sent_at INTEGER NOT NULL,
		read_state INTEGER NOT NULL DEFAULT 0
	)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO offline_messages (id, sender_email, sender_name, recipient_email, body, run_id, sent_at, read_state) VALUES ('message-id', 'bob@example.com', 'Bob', 'alice@example.com', 'hello', 'run-id', 1, 0)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	messages, err := store.OfflineMessages("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) != 1 || messages[0].Sequence != 1 {
		t.Fatalf("migrated offline messages %#v", messages)
	}
}

func TestStoreMigratesAuthTokenBinarySecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "msnpd.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE auth_tokens (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO auth_tokens (token, user_id, expires_at) VALUES ('legacy-token', 1, 9999999999)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var columnName string
	err = store.db.QueryRow(`SELECT name FROM pragma_table_info('auth_tokens') WHERE name = 'binary_secret'`).Scan(&columnName)
	if err != nil {
		t.Fatalf("binary_secret column missing: %v", err)
	}
	if err := store.db.QueryRow(`SELECT name FROM pragma_table_info('auth_tokens') WHERE name = 'domain'`).Scan(&columnName); err != nil {
		t.Fatalf("domain column missing: %v", err)
	}
	var tokenCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM auth_tokens`).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if tokenCount != 0 {
		t.Fatalf("legacy unscoped tokens survived migration: %d", tokenCount)
	}
}

func TestStoreCircleInvitations(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	circle, err := store.CreateCircle("alice@example.com", "Circle", "Alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !validCircleID(circle.ID) {
		t.Fatalf("invalid generated circle id %q", circle.ID)
	}
	owner, err := store.CircleMembership(circle.ID, "alice@example.com")
	if err != nil || owner.Role != circleRoleAdmin || owner.State != circleStateAccepted {
		t.Fatalf("unexpected owner membership %#v: %v", owner, err)
	}
	if err := store.InviteCircleMember(circle.ID, "alice@example.com", "bob@example.com", "join"); !errors.Is(err, ErrCircleMemberMissing) {
		t.Fatalf("invite without CreateContact membership error %v", err)
	}
	if err := store.AddCircleMember(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddCircleMember(circle.ID, "bob@example.com"); !errors.Is(err, ErrCircleMemberExists) {
		t.Fatalf("duplicate circle member error %v", err)
	}
	if err := store.InviteCircleMember(circle.ID, "bob@example.com", "alice@example.com", "join"); !errors.Is(err, ErrCirclePermissionDenied) {
		t.Fatalf("non-admin invite error %v", err)
	}
	if err := store.InviteCircleMember(circle.ID, "alice@example.com", "bob@example.com", "join"); err != nil {
		t.Fatal(err)
	}
	invited, err := store.CircleMembership(circle.ID, "bob@example.com")
	if err != nil || invited.Role != circleRoleStatePendingOutbound || invited.State != circleStateWaitingResponse || invited.InviterEmail != "alice@example.com" || invited.InviteMessage != "join" {
		t.Fatalf("unexpected invited membership %#v: %v", invited, err)
	}
	if err := store.AcceptCircleInvite(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	accepted, err := store.CircleMembership(circle.ID, "bob@example.com")
	if err != nil || accepted.Role != circleRoleMember || accepted.State != circleStateAccepted {
		t.Fatalf("unexpected accepted membership %#v: %v", accepted, err)
	}
	if err := store.AcceptCircleInvite(circle.ID, "bob@example.com"); !errors.Is(err, ErrCircleInviteInvalid) {
		t.Fatalf("duplicate accept error %v", err)
	}
	circles, err := store.CirclesForUser("bob@example.com")
	if err != nil || len(circles) != 1 || circles[0].Circle.ID != circle.ID {
		t.Fatalf("unexpected user circles %#v: %v", circles, err)
	}
	if err := store.UpdateCirclePresence(circle.ID, "bob@example.com", "member status", "", true, false); err != nil {
		t.Fatal(err)
	}
	if err := store.LeaveCircle(circle.ID, "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCirclePresence(circle.ID, "bob@example.com", "former member", "", true, false); !errors.Is(err, ErrCirclePermissionDenied) {
		t.Fatalf("former member circle update error %v", err)
	}
}

func TestCombinedContactsDistinguishesConnectionRemovalFromResourceDeletion(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RemoveContact("alice@example.com", "FL", "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	contacts, err := store.CombinedContacts("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 1 || contacts[0].Forward || contacts[0].Deleted {
		t.Fatalf("connection removal did not keep an active independent contact: %#v", contacts)
	}
	if _, err := store.DeleteContactResource("alice@example.com", "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	contacts, err = store.CombinedContacts("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 0 {
		t.Fatalf("deleted empty contact resource appeared in combined contacts: %#v", contacts)
	}
	if _, err := store.AddContact("bob@example.com", "FL", "alice@example.com", "Alice"); err != nil {
		t.Fatal(err)
	}
	contacts, err = store.CombinedContacts("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 1 || !contacts[0].Reverse || !contacts[0].Pending || contacts[0].Forward {
		t.Fatalf("pending reverse contact missing or incorrectly revived: %#v", contacts)
	}
}

func TestDeleteContactResourceClearsForwardConnection(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser("bob@example.com", "Bob", "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddContact("alice@example.com", "FL", "bob@example.com", "Bob"); err != nil {
		t.Fatal(err)
	}
	mutation, err := store.DeleteContactResource("alice@example.com", "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !mutation.ForwardRemoved {
		t.Fatal("resource deletion did not report forward connection removal")
	}
	contact, err := store.ContactFlags("alice@example.com", "bob@example.com")
	if err != nil || contact.Forward || !contact.Deleted {
		t.Fatalf("resource deletion left contradictory contact state %#v: %v", contact, err)
	}
}

func TestGroupIDsReuseLegacySlotsWithoutReusingGUIDs(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.CreateUser("alice@example.com", "Alice", "secret"); err != nil {
		t.Fatal(err)
	}
	first, _, err := store.AddGroup("alice@example.com", "First")
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != 1 {
		t.Fatalf("first group ID %d", first.ID)
	}
	if _, err := store.RemoveGroup("alice@example.com", first.ID); err != nil {
		t.Fatal(err)
	}
	second, _, err := store.AddGroup("alice@example.com", "Second")
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Fatalf("replacement group reused numeric ID %d, want %d", second.ID, first.ID)
	}
	if second.GUID == "" || second.GUID == first.GUID {
		t.Fatalf("replacement group did not receive a distinct GUID: first %q second %q", first.GUID, second.GUID)
	}
	changed, err := store.GroupsChangedSince("alice@example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	var tombstone *Group
	for i := range changed {
		if changed[i].GUID == first.GUID {
			tombstone = &changed[i]
		}
	}
	if tombstone == nil || !tombstone.Deleted {
		t.Fatalf("deleted group tombstone missing after numeric ID reuse: %#v", changed)
	}
}
