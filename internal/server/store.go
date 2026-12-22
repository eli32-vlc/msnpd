package server

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrUserExists                = errors.New("user already exists")
	ErrInvalidCredentials        = errors.New("invalid credentials")
	ErrUserNotFound              = errors.New("user not found")
	ErrContactExists             = errors.New("contact already in list")
	ErrContactMissing            = errors.New("contact not in list")
	ErrConflictingLists          = errors.New("contact cannot be in both allow and block lists")
	ErrGroupNotFound             = errors.New("group not found")
	ErrGroupExists               = errors.New("group already exists")
	ErrGroupLimit                = errors.New("group limit reached")
	ErrGroupNameTooLong          = errors.New("group name too long")
	ErrCannotRemoveOtherGroup    = errors.New("cannot remove other contacts group")
	ErrContactNotInGroup         = errors.New("contact not in group")
	ErrNamespaceNotFound         = errors.New("sharing namespace not found")
	ErrNamespacePermissionDenied = errors.New("sharing namespace permission denied")
	ErrNamespaceMemberMissing    = errors.New("sharing namespace member not found")
	ErrNamespaceLastAdmin        = errors.New("sharing namespace requires an administrator")
	ErrMSNP24ThreadNotFound      = errors.New("MSNP24 thread not found")
	ErrMSNP24ThreadPermission    = errors.New("MSNP24 thread permission denied")
	ErrMSNP24ThreadMemberMissing = errors.New("MSNP24 thread member not found")
	ErrMSNP24ThreadLastAdmin     = errors.New("MSNP24 thread requires an administrator")
	ErrMSNP24ThreadInvalid       = errors.New("invalid MSNP24 thread operation")
)

type User struct {
	ID          int64
	Email       string
	DisplayName string
	Salt        string
	MD5Hash     string
	Revision    int
	GTC         string
	BLP         string
}

type Contact struct {
	Email            string
	DisplayName      string
	Forward          bool
	Allow            bool
	Block            bool
	Reverse          bool
	ReverseHidden    bool
	Pending          bool
	Deleted          bool
	Owned            bool
	UpdatedAt        int64
	ForwardChangedAt int64
	AllowChangedAt   int64
	BlockChangedAt   int64
	PendingChangedAt int64
}

type ContactProfileFragment struct {
	Tag       string
	Fragment  string
	UpdatedAt int64
}

type ContactProperty struct {
	Key       string
	Value     string
	UpdatedAt int64
}

type ContactProfileFragmentUpdate struct {
	Tag      string
	Fragment string
	Delete   bool
}

type OfflineMessage struct {
	ID             string
	SenderEmail    string
	SenderName     string
	RecipientEmail string
	Body           string
	RunID          string
	Sequence       int
	SentAt         time.Time
	Read           bool
}

type CloudMessage struct {
	ID              int64
	OwnerEmail      string
	ConversationID  string
	SenderEmail     string
	MessageType     string
	Body            string
	SentAtMS        int64
	ClientMessageID string
	SenderEndpoint  string
}

type MSNP24ThreadMember struct {
	Email        string
	Role         string
	Capabilities int
	CreatedAtMS  int64
	UpdatedAtMS  int64
}

type MSNP24Thread struct {
	ID           string
	CreatorEmail string
	Topic        string
	CreatedAtMS  int64
	VersionMS    int64
	Members      []MSNP24ThreadMember
}

type MSNP24ThreadChange struct {
	Thread       *MSNP24Thread
	Added        []MSNP24ThreadMember
	RoleUpdated  []MSNP24ThreadMember
	Removed      []string
	TopicUpdated bool
	Recipients   []string
	Deleted      bool
}

type DynamicItem struct {
	Type             string
	PassportName     string
	Changes          string
	NotificationsXML string
	UpdatedAt        int64
}

type StorageProfile struct {
	PersonalStatus         string
	DisplayNameModified    time.Time
	PersonalStatusModified time.Time
	Modified               time.Time
}

type StorageSharedItem struct {
	ResourceID  string
	DisplayName string
	CreatedAt   time.Time
}

type SharingNamespace struct {
	ID                string
	DisplayName       string
	OwnerEmail        string
	IsPresenceEnabled bool
	Domain            string
	CreatedAt         time.Time
}

type SharingNamespaceMember struct {
	NamespaceID string
	Email       string
	Role        string
	State       string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type UserTile struct {
	MimeType        string
	StaticData      []byte
	SmallData       []byte
	DynamicMimeType string
	DynamicData     []byte
	UpdatedAt       time.Time
}

type UserTileSummary struct {
	StaticSize int
	UpdatedAt  time.Time
}

const (
	circleRoleEmpty                = 0
	circleRoleAdmin                = 1
	circleRoleAssistantAdmin       = 2
	circleRoleMember               = 3
	circleRoleStatePendingOutbound = 4

	circleStateEmpty           = 0
	circleStateWaitingResponse = 1
	circleStateLeft            = 2
	circleStateAccepted        = 3
	circleStateRejected        = 4
)

type Circle struct {
	ID               string
	Name             string
	OwnerEmail       string
	OwnerFriendly    string
	MembershipAccess int
	PSM              string
	CurrentMedia     string
	CreatedAt        time.Time
}

type CircleMembership struct {
	CircleID          string
	Email             string
	Role              int
	State             int
	Blocking          bool
	BlockingChangedAt int64
	InviterEmail      string
	InviterName       string
	InviteMessage     string
	UpdatedAt         int64
}

type UserCircle struct {
	Circle     Circle
	Membership CircleMembership
}

const (
	tokenDomainMessenger      = "messenger.msn.com"
	tokenDomainMessengerClear = "messengerclear.live.com"
	tokenDomainContacts       = "contacts.msn.com"
	tokenDomainWebProfile     = "webprofile.msnpd.local"
	tokenDomainStorage        = "storage.msn.com"
	tokenDomainWhatsUp        = "sup.live.com"
	tokenDomainDirectory      = "directory.services.live.com"
	tokenDomainRPST           = "rpstauth.live.com"
	tokenDomainPassportTB     = "http://passport.net/tb"
	tokenDomainReplacement    = "replacementclient.msnpd.local"
	tokenDomainYmsgCookie     = "ymsg-cookie.msnpd.local"
	tokenDomainYmsgWebcam     = "ymsg-webcam.msnpd.local"
	tokenDomainOAuthRefresh   = "oauth-refresh.live.com"
	tokenDomainLiveSSL        = "service::ssl.live.com::MBI_SSL"
	tokenDomainChatService    = "service::chatservice.live.com::MBI_SSL"
	tokenDomainSkype          = "service::skype.com::MBI_SSL"
	tokenDomainSkypeWeb       = "api.skype.com"
)

type Store struct {
	db        *sql.DB
	syncClock atomic.Int64
}

func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	maxSync, err := s.globalAddressBookMaxSyncTime()
	if err != nil {
		db.Close()
		return nil, err
	}
	s.syncClock.Store(maxSync)
	return s, nil
}

func (s *Store) globalAddressBookMaxSyncTime() (int64, error) {
	var maxSync int64
	err := s.db.QueryRow(`SELECT COALESCE(MAX(value), 0) FROM (
		SELECT updated_at AS value FROM contacts
		UNION ALL SELECT forward_changed_at FROM contacts
		UNION ALL SELECT allow_changed_at FROM contacts
		UNION ALL SELECT block_changed_at FROM contacts
		UNION ALL SELECT updated_at FROM contact_profile_fragments
		UNION ALL SELECT updated_at FROM pending_memberships
		UNION ALL SELECT updated_at FROM user_groups
		UNION ALL SELECT updated_at FROM user_group_tombstones
		UNION ALL SELECT updated_at FROM circle_memberships
		UNION ALL SELECT blocking_changed_at FROM circle_memberships
	)`).Scan(&maxSync)
	return maxSync, err
}

func (s *Store) addressBookMaxSyncTime(ownerEmail string) (int64, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return 0, err
	}
	var maxSync int64
	err = s.db.QueryRow(`SELECT COALESCE(MAX(value), 0) FROM (
		SELECT updated_at AS value FROM contacts WHERE user_id = ?
		UNION ALL SELECT forward_changed_at FROM contacts WHERE user_id = ?
		UNION ALL SELECT allow_changed_at FROM contacts WHERE user_id = ?
		UNION ALL SELECT block_changed_at FROM contacts WHERE user_id = ?
		UNION ALL SELECT forward_changed_at FROM contacts WHERE contact_email = ?
		UNION ALL SELECT updated_at FROM contact_profile_fragments WHERE user_id = ?
		UNION ALL SELECT updated_at FROM pending_memberships WHERE user_id = ?
		UNION ALL SELECT updated_at FROM user_groups WHERE user_id = ?
		UNION ALL SELECT updated_at FROM user_group_tombstones WHERE user_id = ?
		UNION ALL SELECT m.updated_at FROM circle_memberships m JOIN users member ON member.id = m.user_id WHERE member.email = ?
		UNION ALL SELECT m.blocking_changed_at FROM circle_memberships m JOIN users member ON member.id = m.user_id WHERE member.email = ?
	)`, owner.ID, owner.ID, owner.ID, owner.ID, owner.Email, owner.ID, owner.ID, owner.ID, owner.ID, owner.Email, owner.Email).Scan(&maxSync)
	return maxSync, err
}

func (s *Store) nextSyncTime() int64 {
	for {
		now := time.Now().UnixMilli()
		last := s.syncClock.Load()
		if now <= last {
			if s.syncClock.CompareAndSwap(last, last+1) {
				return last + 1
			}
			continue
		}
		if s.syncClock.CompareAndSwap(last, now) {
			return now
		}
	}
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	statements := []string{
		`PRAGMA journal_mode = WAL`,
		`PRAGMA foreign_keys = ON`,
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY,
			email TEXT NOT NULL UNIQUE COLLATE NOCASE,
			display_name TEXT NOT NULL,
			salt TEXT NOT NULL,
			md5_hash TEXT NOT NULL,
			revision INTEGER NOT NULL DEFAULT 1,
			gtc TEXT NOT NULL DEFAULT 'A',
			blp TEXT NOT NULL DEFAULT 'AL',
			created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS contacts (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			contact_email TEXT NOT NULL COLLATE NOCASE,
			display_name TEXT NOT NULL,
			forward INTEGER NOT NULL DEFAULT 0,
			allow INTEGER NOT NULL DEFAULT 0,
			block INTEGER NOT NULL DEFAULT 0,
			deleted INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0,
			forward_changed_at INTEGER NOT NULL DEFAULT 0,
			allow_changed_at INTEGER NOT NULL DEFAULT 0,
			block_changed_at INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (user_id, contact_email)
		)`,
		`CREATE TABLE IF NOT EXISTS contact_profile_fragments (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			contact_email TEXT NOT NULL COLLATE NOCASE,
			tag TEXT NOT NULL,
			fragment TEXT NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, contact_email, tag)
		)`,
		`CREATE TABLE IF NOT EXISTS server_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS auth_tokens (
			token TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			expires_at INTEGER NOT NULL,
			binary_secret TEXT,
			domain TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_properties (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			key TEXT NOT NULL,
			value TEXT NOT NULL,
			PRIMARY KEY (user_id, key)
		)`,
		`CREATE TABLE IF NOT EXISTS storage_profiles (
			user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			personal_status TEXT NOT NULL DEFAULT '',
			display_name_modified INTEGER NOT NULL,
			personal_status_modified INTEGER NOT NULL,
			profile_modified INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_tiles (
			user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			cid TEXT NOT NULL UNIQUE,
			mime_type TEXT NOT NULL,
			static_data BLOB NOT NULL,
			small_data BLOB NOT NULL,
			dynamic_mime_type TEXT NOT NULL DEFAULT '',
			dynamic_data BLOB,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS storage_relationships (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			source_id TEXT NOT NULL,
			target_id TEXT NOT NULL,
			relationship_name TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, source_id, target_id, relationship_name)
		)`,
		`CREATE TABLE IF NOT EXISTS storage_shared_items (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			resource_id TEXT NOT NULL,
			display_name TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, resource_id)
		)`,
		`CREATE TABLE IF NOT EXISTS profile_expression_roles (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			role TEXT NOT NULL,
			state TEXT NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, role)
		)`,
		`CREATE TABLE IF NOT EXISTS sharing_namespaces (
			id TEXT PRIMARY KEY,
			owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			display_name TEXT NOT NULL,
			is_presence_enabled INTEGER NOT NULL DEFAULT 1,
			domain TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sharing_namespace_roles (
			namespace_id TEXT NOT NULL REFERENCES sharing_namespaces(id) ON DELETE CASCADE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			role TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT 'Accepted',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (namespace_id, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS contact_properties (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			contact_email TEXT NOT NULL COLLATE NOCASE,
			key TEXT NOT NULL,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, contact_email, key)
		)`,
		`CREATE TABLE IF NOT EXISTS dynamic_items (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			item_type TEXT NOT NULL,
			passport_name TEXT NOT NULL COLLATE NOCASE,
			changes TEXT NOT NULL DEFAULT '',
			notifications_xml TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, item_type, passport_name)
		)`,
		`CREATE TABLE IF NOT EXISTS pending_memberships (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			contact_email TEXT NOT NULL COLLATE NOCASE,
			updated_at INTEGER NOT NULL,
			deleted INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (user_id, contact_email)
		)`,
		`CREATE TABLE IF NOT EXISTS user_groups (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			group_id INTEGER NOT NULL,
			guid TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			sort_order INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0,
			deleted INTEGER NOT NULL DEFAULT 0,
			is_favorite INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (user_id, group_id)
		)`,
		`CREATE TABLE IF NOT EXISTS user_group_tombstones (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			guid TEXT NOT NULL,
			name TEXT NOT NULL,
			sort_order INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, guid)
		)`,
		`CREATE TABLE IF NOT EXISTS msnp24_threads (
			id TEXT PRIMARY KEY,
			creator_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			topic TEXT NOT NULL DEFAULT '',
			created_at_ms INTEGER NOT NULL,
			version_ms INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS msnp24_thread_members (
			thread_id TEXT NOT NULL REFERENCES msnp24_threads(id) ON DELETE CASCADE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			role TEXT NOT NULL,
			capabilities INTEGER NOT NULL DEFAULT 1,
			created_at_ms INTEGER NOT NULL,
			updated_at_ms INTEGER NOT NULL,
			PRIMARY KEY (thread_id, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS msnp24_thread_departures (
			thread_id TEXT NOT NULL REFERENCES msnp24_threads(id) ON DELETE CASCADE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			left_at_ms INTEGER NOT NULL,
			PRIMARY KEY (thread_id, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS msnp24_conversation_properties (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			conversation_id TEXT NOT NULL,
			consumption_horizon TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL,
			PRIMARY KEY (user_id, conversation_id)
		)`,
		`CREATE TABLE IF NOT EXISTS skype_media_objects (
			id TEXT PRIMARY KEY,
			owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at_ms INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS skype_media_permissions (
			object_id TEXT NOT NULL REFERENCES skype_media_objects(id) ON DELETE CASCADE,
			live_id TEXT NOT NULL,
			permission TEXT NOT NULL,
			PRIMARY KEY (object_id, live_id, permission)
		)`,
		`CREATE TABLE IF NOT EXISTS skype_media_contents (
			object_id TEXT NOT NULL REFERENCES skype_media_objects(id) ON DELETE CASCADE,
			content_key TEXT NOT NULL,
			data BLOB NOT NULL,
			PRIMARY KEY (object_id, content_key)
		)`,
		`CREATE TABLE IF NOT EXISTS skype_login_verifiers (
			username TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			verifier TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS yahoo_login_verifiers (
			username TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			md5_unsalted TEXT NOT NULL,
			md5crypt TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS offline_messages (
			id TEXT PRIMARY KEY,
			sender_email TEXT NOT NULL COLLATE NOCASE,
			sender_name TEXT NOT NULL,
			recipient_email TEXT NOT NULL COLLATE NOCASE,
			body TEXT NOT NULL,
			run_id TEXT NOT NULL,
			sequence_num INTEGER NOT NULL DEFAULT 1,
			sent_at INTEGER NOT NULL,
			read_state INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS offline_messages_recipient ON offline_messages(recipient_email, sent_at)`,
		`CREATE TABLE IF NOT EXISTS cloud_messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_email TEXT NOT NULL COLLATE NOCASE,
			conversation_id TEXT NOT NULL,
			sender_email TEXT NOT NULL COLLATE NOCASE,
			message_type TEXT NOT NULL,
			body TEXT NOT NULL,
			sent_at_ms INTEGER NOT NULL,
			client_message_id TEXT NOT NULL DEFAULT '',
			sender_endpoint TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS cloud_messages_owner_time ON cloud_messages(owner_email, sent_at_ms)`,
		`CREATE INDEX IF NOT EXISTS cloud_messages_owner_conversation ON cloud_messages(owner_email, conversation_id, sent_at_ms)`,
		`CREATE TABLE IF NOT EXISTS circles (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			owner_friendly TEXT NOT NULL,
			membership_access INTEGER NOT NULL,
			psm TEXT NOT NULL DEFAULT '',
			current_media TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS circle_memberships (
			circle_id TEXT NOT NULL REFERENCES circles(id) ON DELETE CASCADE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			role INTEGER NOT NULL,
			state INTEGER NOT NULL,
			blocking INTEGER NOT NULL DEFAULT 0,
			blocking_changed_at INTEGER NOT NULL DEFAULT 0,
			inviter_email TEXT NOT NULL DEFAULT '',
			inviter_name TEXT NOT NULL DEFAULT '',
			invite_message TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (circle_id, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS contact_group_memberships (
			user_id INTEGER NOT NULL,
			contact_email TEXT NOT NULL COLLATE NOCASE,
			group_id INTEGER NOT NULL,
			PRIMARY KEY (user_id, contact_email, group_id),
			FOREIGN KEY (user_id, contact_email) REFERENCES contacts(user_id, contact_email) ON DELETE CASCADE
		)`,
		`INSERT OR IGNORE INTO user_groups (user_id, group_id, name, sort_order)
		 SELECT id, 0, 'Other Contacts', 0 FROM users`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return err
		}
	}
	if err := s.ensureAuthTokenBinarySecret(); err != nil {
		return err
	}
	if err := s.ensureAuthTokenDomain(); err != nil {
		return err
	}
	if err := s.ensureOfflineMessageSequence(); err != nil {
		return err
	}
	if err := s.ensureUserTileDynamicSchema(); err != nil {
		return err
	}
	if err := s.ensureContactDeletedSchema(); err != nil {
		return err
	}
	if err := s.ensureUserGroupFavoriteSchema(); err != nil {
		return err
	}
	if err := s.ensureLegacyUserTileRelationships(); err != nil {
		return err
	}
	return s.ensureAddressBookDeltaSchema()
}

func (s *Store) ensureAuthTokenBinarySecret() error {
	rows, err := s.db.Query(`PRAGMA table_info(auth_tokens)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasColumn := false
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == "binary_secret" {
			hasColumn = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if hasColumn {
		return nil
	}
	_, err = s.db.Exec(`ALTER TABLE auth_tokens ADD COLUMN binary_secret TEXT`)
	return err
}

func (s *Store) ensureAuthTokenDomain() error {
	rows, err := s.db.Query(`PRAGMA table_info(auth_tokens)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasColumn := false
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == "domain" {
			hasColumn = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !hasColumn {
		if _, err := s.db.Exec(`ALTER TABLE auth_tokens ADD COLUMN domain TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	_, err = s.db.Exec(`DELETE FROM auth_tokens WHERE domain = ''`)
	return err
}

func (s *Store) ensureOfflineMessageSequence() error {
	rows, err := s.db.Query(`PRAGMA table_info(offline_messages)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasColumn := false
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == "sequence_num" {
			hasColumn = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if hasColumn {
		return nil
	}
	_, err = s.db.Exec(`ALTER TABLE offline_messages ADD COLUMN sequence_num INTEGER NOT NULL DEFAULT 1`)
	return err
}

func (s *Store) ensureUserTileDynamicSchema() error {
	columns := []struct {
		name       string
		definition string
	}{
		{"dynamic_mime_type", "TEXT NOT NULL DEFAULT ''"},
		{"dynamic_data", "BLOB"},
	}
	for _, column := range columns {
		exists, err := s.tableHasColumn("user_tiles", column.name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := s.db.Exec(`ALTER TABLE user_tiles ADD COLUMN ` + column.name + ` ` + column.definition); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureLegacyUserTileRelationships() error {
	var migrated string
	err := s.db.QueryRow(`SELECT value FROM server_settings WHERE key = 'legacy_tile_relationships_migrated'`).Scan(&migrated)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := s.db.Query(`SELECT u.email, t.updated_at FROM user_tiles t JOIN users u ON u.id = t.user_id`)
	if err != nil {
		return err
	}
	type tileRelationship struct {
		email     string
		updatedAt int64
	}
	var tiles []tileRelationship
	for rows.Next() {
		var tile tileRelationship
		if err := rows.Scan(&tile.email, &tile.updatedAt); err != nil {
			rows.Close()
			return err
		}
		tiles = append(tiles, tile)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, tile := range tiles {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO storage_relationships (user_id, source_id, target_id, relationship_name, created_at) SELECT id, ?, ?, '/UserTiles', ? FROM users WHERE email = ?`, storageObjectID(tile.email, "118"), storageObjectID(tile.email, "205"), tile.updatedAt, NormalizeEmail(tile.email)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO server_settings (key, value) VALUES ('legacy_tile_relationships_migrated', '1')`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ensureAddressBookDeltaSchema() error {
	columns := []struct {
		table      string
		name       string
		definition string
	}{
		{"contacts", "updated_at", "INTEGER NOT NULL DEFAULT 0"},
		{"contacts", "forward_changed_at", "INTEGER NOT NULL DEFAULT 0"},
		{"contacts", "allow_changed_at", "INTEGER NOT NULL DEFAULT 0"},
		{"contacts", "block_changed_at", "INTEGER NOT NULL DEFAULT 0"},
		{"user_groups", "guid", "TEXT NOT NULL DEFAULT ''"},
		{"user_groups", "updated_at", "INTEGER NOT NULL DEFAULT 0"},
		{"user_groups", "deleted", "INTEGER NOT NULL DEFAULT 0"},
		{"circle_memberships", "blocking_changed_at", "INTEGER NOT NULL DEFAULT 0"},
		{"sharing_namespace_roles", "state", "TEXT NOT NULL DEFAULT 'Accepted'"},
		{"sharing_namespace_roles", "updated_at", "INTEGER NOT NULL DEFAULT 0"},
	}
	for _, column := range columns {
		exists, err := s.tableHasColumn(column.table, column.name)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := s.db.Exec(`ALTER TABLE ` + column.table + ` ADD COLUMN ` + column.name + ` ` + column.definition); err != nil {
				return err
			}
		}
	}
	now := time.Now().UnixMilli()
	backfills := []string{
		`UPDATE contacts SET updated_at = ? WHERE updated_at = 0`,
		`UPDATE contacts SET forward_changed_at = ? WHERE forward_changed_at = 0`,
		`UPDATE contacts SET allow_changed_at = ? WHERE allow_changed_at = 0`,
		`UPDATE contacts SET block_changed_at = ? WHERE block_changed_at = 0`,
		`UPDATE user_groups SET updated_at = ? WHERE updated_at = 0`,
	}
	for _, statement := range backfills {
		if _, err := s.db.Exec(statement, now); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec(`UPDATE circle_memberships SET updated_at = updated_at * 1000 WHERE updated_at > 0 AND updated_at < 100000000000`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE circle_memberships SET blocking_changed_at = updated_at WHERE blocking != 0 AND blocking_changed_at = 0`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE sharing_namespace_roles SET updated_at = created_at WHERE updated_at = 0`); err != nil {
		return err
	}
	type groupGUIDBackfill struct {
		ownerEmail string
		groupID    int
	}
	guidRows, err := s.db.Query(`SELECT u.email, g.group_id FROM user_groups g JOIN users u ON u.id = g.user_id WHERE g.guid = ''`)
	if err != nil {
		return err
	}
	var guidBackfills []groupGUIDBackfill
	for guidRows.Next() {
		var backfill groupGUIDBackfill
		if err := guidRows.Scan(&backfill.ownerEmail, &backfill.groupID); err != nil {
			guidRows.Close()
			return err
		}
		guidBackfills = append(guidBackfills, backfill)
	}
	if err := guidRows.Err(); err != nil {
		guidRows.Close()
		return err
	}
	guidRows.Close()
	for _, backfill := range guidBackfills {
		if _, err := s.db.Exec(`UPDATE user_groups SET guid = ? WHERE user_id IN (SELECT id FROM users WHERE email = ?) AND group_id = ?`, deterministicUUID("msnpd-group", NormalizeEmail(backfill.ownerEmail), strconv.Itoa(backfill.groupID)), NormalizeEmail(backfill.ownerEmail), backfill.groupID); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS user_groups_guid ON user_groups(guid)`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO user_group_tombstones (user_id, guid, name, sort_order, updated_at) SELECT user_id, guid, name, sort_order, updated_at FROM user_groups WHERE deleted = 1`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM user_groups WHERE deleted = 1`); err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR IGNORE INTO server_settings (key, value) VALUES ('ab_delta_epoch', ?)`, strconv.FormatInt(now-1, 10))
	return err
}

func (s *Store) tableHasColumn(table, column string) (bool, error) {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, err
		}
		if name == column {
			return true, rows.Err()
		}
	}
	return false, rows.Err()
}

func (s *Store) addressBookDeltaEpoch() (int64, error) {
	var value string
	if err := s.db.QueryRow(`SELECT value FROM server_settings WHERE key = 'ab_delta_epoch'`).Scan(&value); err != nil {
		return 0, err
	}
	return strconv.ParseInt(value, 10, 64)
}

func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func ValidEmail(email string) bool {
	at := strings.IndexByte(email, '@')
	return at > 0 && at < len(email)-1 && !strings.ContainsAny(email, " \t\r\n")
}

func ValidTelephoneAddress(address string) bool {
	rest, ok := strings.CutPrefix(address, "tel:+1")
	if !ok || rest == "" {
		return false
	}
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func LegacyMD5(salt, password string) string {
	sum := md5.Sum([]byte(salt + password))
	return hex.EncodeToString(sum[:])
}

func randomSalt() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf)[:15], nil
}

func skypeLoginVerifier(username, password string) string {
	sum := md5.Sum([]byte(username + "\nskyper\n" + password))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func skypeLoginUsernames(email string) []string {
	localPart, _, _ := strings.Cut(NormalizeEmail(email), "@")
	if localPart == "" {
		return nil
	}
	return []string{localPart, "live:" + localPart}
}

func writeSkypeLoginVerifiers(tx *sql.Tx, userID int64, email, password string) error {
	if _, err := tx.Exec(`DELETE FROM skype_login_verifiers WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, username := range skypeLoginUsernames(email) {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO skype_login_verifiers (username, user_id, verifier) VALUES (?, ?, ?)`, username, userID, skypeLoginVerifier(username, password)); err != nil {
			return err
		}
	}
	return nil
}

// yahooLoginSalt is the fixed MD5-crypt salt baked into the official Yahoo
// Messenger client for the YMSG v1 challenge-response algorithm.
const yahooLoginSalt = "_2S43d5f"

func yahooUsernameForEmail(email string) string {
	localPart, _, _ := strings.Cut(NormalizeEmail(email), "@")
	return localPart
}

func writeYahooLoginVerifier(tx *sql.Tx, userID int64, email, password string) error {
	username := yahooUsernameForEmail(email)
	if username == "" {
		return nil
	}
	if _, err := tx.Exec(`DELETE FROM yahoo_login_verifiers WHERE user_id = ?`, userID); err != nil {
		return err
	}
	sum := md5.Sum([]byte(password))
	_, err := tx.Exec(
		`INSERT OR REPLACE INTO yahoo_login_verifiers (username, user_id, md5_unsalted, md5crypt) VALUES (?, ?, ?, ?)`,
		username, userID, hex.EncodeToString(sum[:]), unixMD5Crypt(password, yahooLoginSalt),
	)
	return err
}

func (s *Store) backfillYahooLoginVerifier(userID int64, email, password string) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM yahoo_login_verifiers WHERE user_id = ?`, userID).Scan(&count); err != nil || count > 0 {
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	if err := writeYahooLoginVerifier(tx, userID, email, password); err != nil {
		return
	}
	_ = tx.Commit()
}

// yahooLoginMaterial returns the user and the secret material needed to
// verify a YMSG v1 challenge response for the given Yahoo ID.
func (s *Store) yahooLoginMaterial(username string) (*User, []byte, string, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" || len(username) > 256 {
		return nil, nil, "", errors.New("unknown Yahoo ID")
	}
	var userID int64
	var md5Hex, md5crypt string
	if err := s.db.QueryRow(`SELECT user_id, md5_unsalted, md5crypt FROM yahoo_login_verifiers WHERE username = ?`, username).Scan(&userID, &md5Hex, &md5crypt); err != nil {
		return nil, nil, "", errors.New("unknown Yahoo ID")
	}
	decoded, err := hex.DecodeString(md5Hex)
	if err != nil || len(decoded) != md5.Size {
		return nil, nil, "", errors.New("unknown Yahoo ID")
	}
	u, err := scanUser(s.db.QueryRow(`SELECT id, email, display_name, salt, md5_hash, revision, gtc, blp FROM users WHERE id = ?`, userID))
	if err != nil {
		return nil, nil, "", err
	}
	return u, decoded, md5crypt, nil
}

func (s *Store) authenticateSkypeLogin(username, passwordHash string) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" || len(username) > 256 || len(passwordHash) == 0 || len(passwordHash) > 64 {
		return nil, errors.New("invalid Skype credentials")
	}
	var userID int64
	var verifier string
	err := s.db.QueryRow(`SELECT user_id, verifier FROM skype_login_verifiers WHERE username = ?`, username).Scan(&userID, &verifier)
	if err != nil {
		return nil, errors.New("invalid Skype credentials")
	}
	if subtle.ConstantTimeCompare([]byte(verifier), []byte(passwordHash)) != 1 {
		return nil, errors.New("invalid Skype credentials")
	}
	return scanUser(s.db.QueryRow(`SELECT id, email, display_name, salt, md5_hash, revision, gtc, blp FROM users WHERE id = ?`, userID))
}

func (s *Store) CreateUser(email, displayName, password string) (*User, error) {
	email = NormalizeEmail(email)
	if !ValidEmail(email) {
		return nil, errors.New("invalid email address")
	}
	if displayName == "" {
		displayName = email
	}
	salt, err := randomSalt()
	if err != nil {
		return nil, err
	}
	hash := LegacyMD5(salt, password)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(
		`INSERT INTO users (email, display_name, salt, md5_hash) VALUES (?, ?, ?, ?)`,
		email, displayName, salt, hash,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrUserExists
		}
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO user_groups (user_id, group_id, guid, name, sort_order, updated_at) VALUES (?, 0, ?, 'Other Contacts', 0, ?)`, id, randomUUID(), s.nextSyncTime()); err != nil {
		return nil, err
	}
	if err := writeSkypeLoginVerifiers(tx, id, email, password); err != nil {
		return nil, err
	}
	if err := writeYahooLoginVerifier(tx, id, email, password); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &User{ID: id, Email: email, DisplayName: displayName, Salt: salt, MD5Hash: hash, Revision: 1, GTC: "A", BLP: "AL"}, nil
}

func (s *Store) UpdatePassword(email, password string) error {
	email = NormalizeEmail(email)
	user, err := s.GetUser(email)
	if err != nil {
		return err
	}
	salt, err := randomSalt()
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET salt = ?, md5_hash = ? WHERE id = ?`, salt, LegacyMD5(salt, password), user.ID); err != nil {
		return err
	}
	if err := writeSkypeLoginVerifiers(tx, user.ID, user.Email, password); err != nil {
		return err
	}
	if err := writeYahooLoginVerifier(tx, user.ID, user.Email, password); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM auth_tokens WHERE user_id = ?`, user.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpdatePasswordWithCurrent(email, currentPassword, newPassword string) error {
	email = NormalizeEmail(email)
	newSalt, err := randomSalt()
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID int64
	var salt, storedHash string
	err = tx.QueryRow(`SELECT id, salt, md5_hash FROM users WHERE email = ?`, email).Scan(&userID, &salt, &storedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	provided := strings.ToLower(LegacyMD5(salt, currentPassword))
	if len(provided) != len(storedHash) || subtle.ConstantTimeCompare([]byte(provided), []byte(strings.ToLower(storedHash))) != 1 {
		return ErrInvalidCredentials
	}
	if _, err := tx.Exec(`UPDATE users SET salt = ?, md5_hash = ? WHERE id = ?`, newSalt, LegacyMD5(newSalt, newPassword), userID); err != nil {
		return err
	}
	if err := writeSkypeLoginVerifiers(tx, userID, email, newPassword); err != nil {
		return err
	}
	if err := writeYahooLoginVerifier(tx, userID, email, newPassword); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM auth_tokens WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Salt, &u.MD5Hash, &u.Revision, &u.GTC, &u.BLP); err != nil {
		return nil, err
	}
	u.Email = NormalizeEmail(u.Email)
	return &u, nil
}

func (s *Store) GetUser(email string) (*User, error) {
	u, err := scanUser(s.db.QueryRow(
		`SELECT id, email, display_name, salt, md5_hash, revision, gtc, blp FROM users WHERE email = ?`,
		NormalizeEmail(email),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

func (s *Store) EmailsByLocalPart(localPart string, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(
		`SELECT email FROM users WHERE lower(substr(email, 1, instr(email, '@') - 1)) = lower(?) ORDER BY email LIMIT ?`,
		localPart,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var emails []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, err
		}
		emails = append(emails, email)
	}
	return emails, rows.Err()
}

func (s *Store) Authenticate(email, md5Hash string) (*User, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return nil, err
	}
	provided := strings.ToLower(md5Hash)
	if len(provided) != len(u.MD5Hash) || subtle.ConstantTimeCompare([]byte(provided), []byte(strings.ToLower(u.MD5Hash))) != 1 {
		return nil, ErrInvalidCredentials
	}
	return u, nil
}

func (s *Store) AuthenticatePassword(email, password string) (*User, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return nil, err
	}
	authenticated, err := s.Authenticate(email, LegacyMD5(u.Salt, password))
	if err != nil {
		return nil, err
	}
	s.backfillYahooLoginVerifier(u.ID, u.Email, password)
	return authenticated, nil
}

func (s *Store) CreateAuthTokenWithSecret(email string, lifetime time.Duration, domain, binarySecret string) (string, error) {
	return s.createAuthTokenWithSecretLength(email, lifetime, domain, binarySecret, authTokenLength)
}

func (s *Store) CreateCompactAuthTokenWithSecret(email string, lifetime time.Duration, domain, binarySecret string) (string, error) {
	return s.createAuthTokenWithSecretLength(email, lifetime, domain, binarySecret, compactAuthTokenLength)
}

func (s *Store) createAuthTokenWithSecretLength(email string, lifetime time.Duration, domain, binarySecret string, tokenLength int) (string, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return "", err
	}
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	if tokenLength < len(token) {
		token = token[:tokenLength]
	}
	_, err = s.db.Exec(
		`INSERT INTO auth_tokens (token, user_id, expires_at, binary_secret, domain) VALUES (?, ?, ?, NULLIF(?, ''), ?)`,
		token, u.ID, time.Now().Add(lifetime).Unix(), binarySecret, domain,
	)
	return token, err
}

func authTokenDomainAllowed(actual string, accepted ...string) bool {
	if strings.EqualFold(actual, tokenDomainReplacement) {
		return true
	}
	for _, domain := range accepted {
		if strings.EqualFold(actual, domain) {
			return true
		}
	}
	return false
}

func (s *Store) AuthenticateTokenIdentity(token string, domains ...string) (*User, error) {
	if token == "" {
		return nil, errors.New("invalid credentials")
	}
	now := time.Now().Unix()
	_, _ = s.db.Exec(`DELETE FROM auth_tokens WHERE expires_at <= ?`, now)
	row := s.db.QueryRow(
		`SELECT u.id, u.email, u.display_name, u.salt, u.md5_hash, u.revision, u.gtc, u.blp, t.domain
		 FROM users u JOIN auth_tokens t ON t.user_id = u.id
		 WHERE t.token = ? AND t.expires_at > ?`,
		token, now,
	)
	u := &User{}
	var tokenDomain string
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Salt, &u.MD5Hash, &u.Revision, &u.GTC, &u.BLP, &tokenDomain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("invalid credentials")
	}
	if err != nil {
		return nil, err
	}
	if !authTokenDomainAllowed(tokenDomain, domains...) {
		return nil, errors.New("invalid credentials")
	}
	return u, nil
}

func (s *Store) AuthenticateToken(email, token string) (*User, error) {
	user, binarySecret, err := s.AuthenticateTokenWithSecret(email, token, tokenDomainMessenger)
	if err == nil && binarySecret != "" {
		return nil, errors.New("invalid credentials")
	}
	return user, err
}

func (s *Store) AuthenticateTokenWithSecret(email, token, domain string) (*User, string, error) {
	if token == "" {
		return nil, "", errors.New("invalid credentials")
	}
	email = NormalizeEmail(email)
	now := time.Now().Unix()
	_, _ = s.db.Exec(`DELETE FROM auth_tokens WHERE expires_at <= ?`, now)
	row := s.db.QueryRow(
		`SELECT u.id, u.email, u.display_name, u.salt, u.md5_hash, u.revision, u.gtc, u.blp, COALESCE(t.binary_secret, ''), t.domain
		 FROM users u JOIN auth_tokens t ON t.user_id = u.id
		 WHERE u.email = ? AND t.token = ? AND t.expires_at > ?`,
		email, token, now,
	)
	u := &User{}
	var binarySecret, tokenDomain string
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Salt, &u.MD5Hash, &u.Revision, &u.GTC, &u.BLP, &binarySecret, &tokenDomain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", errors.New("invalid credentials")
	}
	if err != nil {
		return nil, "", err
	}
	if !authTokenDomainAllowed(tokenDomain, domain) {
		return nil, "", errors.New("invalid credentials")
	}
	return u, binarySecret, nil
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT id, email, display_name, salt, md5_hash, revision, gtc, blp FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, *u)
	}
	return users, rows.Err()
}

func scanStorageProfile(row *sql.Row) (*StorageProfile, error) {
	profile := &StorageProfile{}
	var displayNameModified, personalStatusModified, profileModified int64
	err := row.Scan(&profile.PersonalStatus, &displayNameModified, &personalStatusModified, &profileModified)
	if err != nil {
		return nil, err
	}
	profile.DisplayNameModified = time.UnixMilli(displayNameModified).UTC()
	profile.PersonalStatusModified = time.UnixMilli(personalStatusModified).UTC()
	profile.Modified = time.UnixMilli(profileModified).UTC()
	return profile, nil
}

func (s *Store) EnsureStorageProfile(email string) (*StorageProfile, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO storage_profiles (user_id, display_name_modified, personal_status_modified, profile_modified, created_at) VALUES (?, ?, ?, ?, ?)`, u.ID, now, now, now, now); err != nil {
		return nil, err
	}
	return scanStorageProfile(s.db.QueryRow(`SELECT personal_status, display_name_modified, personal_status_modified, profile_modified FROM storage_profiles WHERE user_id = ?`, u.ID))
}

func (s *Store) UpdateStorageProfile(email string, displayName, personalStatus *string) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO storage_profiles (user_id, display_name_modified, personal_status_modified, profile_modified, created_at) VALUES (?, ?, ?, ?, ?)`, u.ID, now, now, now, now); err != nil {
		return err
	}
	if displayName != nil {
		if _, err := tx.Exec(`UPDATE users SET display_name = ? WHERE id = ?`, *displayName, u.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE storage_profiles SET display_name_modified = ?, profile_modified = ? WHERE user_id = ?`, now, now, u.ID); err != nil {
			return err
		}
		if _, err := s.bumpRevision(tx, u.ID); err != nil {
			return err
		}
	}
	if personalStatus != nil {
		if _, err := tx.Exec(`UPDATE storage_profiles SET personal_status = ?, personal_status_modified = ?, profile_modified = ? WHERE user_id = ?`, *personalStatus, now, now, u.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SetContactProperty(ownerEmail, contactEmail, key, value string) error {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return err
	}
	contactEmail = NormalizeEmail(contactEmail)
	key = strings.ToUpper(key)
	if value == "" {
		_, err = s.db.Exec(`DELETE FROM contact_properties WHERE user_id = ? AND contact_email = ? AND key = ?`, owner.ID, contactEmail, key)
		return err
	}
	_, err = s.db.Exec(`INSERT INTO contact_properties (user_id, contact_email, key, value, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, contact_email, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, owner.ID, contactEmail, key, value, time.Now().UnixMilli())
	return err
}

func (s *Store) ContactProperties(ownerEmail, contactEmail string) (map[string]string, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT key, value FROM contact_properties WHERE user_id = ? AND contact_email = ? ORDER BY key`, owner.ID, NormalizeEmail(contactEmail))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	properties := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		properties[key] = value
	}
	return properties, rows.Err()
}

func (s *Store) EnsurePassportDynamicItem(email string) error {
	email = NormalizeEmail(email)
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR IGNORE INTO dynamic_items (user_id, item_type, passport_name, changes, notifications_xml, updated_at) VALUES (?, 'Passport', ?, 'Notifications', '', ?)`, u.ID, email, s.nextSyncTime())
	return err
}

func (s *Store) SaveDynamicItem(email, itemType, passportName, changes, notificationsXML string) error {
	email = NormalizeEmail(email)
	passportName = NormalizeEmail(passportName)
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO dynamic_items (user_id, item_type, passport_name, changes, notifications_xml, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, item_type, passport_name) DO UPDATE SET changes = excluded.changes, notifications_xml = excluded.notifications_xml, updated_at = excluded.updated_at`, u.ID, itemType, passportName, changes, notificationsXML, s.nextSyncTime())
	return err
}

func (s *Store) DynamicItemExists(email, itemType, passportName string) (bool, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return false, err
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM dynamic_items WHERE user_id = ? AND item_type = ? AND passport_name = ?`, u.ID, itemType, NormalizeEmail(passportName)).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func (s *Store) DynamicItems(email string, since int64, delta bool) ([]DynamicItem, int64, error) {
	if err := s.EnsurePassportDynamicItem(email); err != nil {
		return nil, 0, err
	}
	u, err := s.GetUser(email)
	if err != nil {
		return nil, 0, err
	}
	query := `SELECT item_type, passport_name, changes, notifications_xml, updated_at FROM dynamic_items WHERE user_id = ?`
	args := []any{u.ID}
	if delta {
		query += ` AND updated_at > ?`
		args = append(args, since)
	}
	query += ` ORDER BY item_type, passport_name`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var items []DynamicItem
	var latest int64
	for rows.Next() {
		var item DynamicItem
		if err := rows.Scan(&item.Type, &item.PassportName, &item.Changes, &item.NotificationsXML, &item.UpdatedAt); err != nil {
			return nil, 0, err
		}
		if item.UpdatedAt > latest {
			latest = item.UpdatedAt
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(updated_at), 0) FROM dynamic_items WHERE user_id = ?`, u.ID).Scan(&latest); err != nil {
		return nil, 0, err
	}
	return items, latest, nil
}

func (s *Store) SaveUserTile(email, mimeType string, staticData, smallData []byte, dynamicMimeType string, dynamicData []byte) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO storage_profiles (user_id, display_name_modified, personal_status_modified, profile_modified, created_at) VALUES (?, ?, ?, ?, ?)`, u.ID, now, now, now, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO user_tiles (user_id, cid, mime_type, static_data, small_data, dynamic_mime_type, dynamic_data, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET mime_type = excluded.mime_type, static_data = excluded.static_data, small_data = excluded.small_data, dynamic_mime_type = CASE WHEN length(excluded.dynamic_data) > 0 THEN excluded.dynamic_mime_type ELSE user_tiles.dynamic_mime_type END, dynamic_data = CASE WHEN length(excluded.dynamic_data) > 0 THEN excluded.dynamic_data ELSE user_tiles.dynamic_data END, updated_at = excluded.updated_at`, u.ID, deterministicCID(email), mimeType, staticData, smallData, dynamicMimeType, dynamicData, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE storage_profiles SET profile_modified = ? WHERE user_id = ?`, now, u.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveStorageRelationship(email, sourceID, targetID, relationshipName string) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR IGNORE INTO storage_relationships (user_id, source_id, target_id, relationship_name, created_at) VALUES (?, ?, ?, ?, ?)`, u.ID, sourceID, targetID, relationshipName, time.Now().UnixMilli())
	return err
}

func (s *Store) DeleteStorageRelationship(email, sourceID, targetID string) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM storage_relationships WHERE user_id = ? AND source_id = ? AND target_id = ?`, u.ID, sourceID, targetID)
	return err
}

func (s *Store) HasStorageRelationship(email, sourceID, targetID string) (bool, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return false, err
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM storage_relationships WHERE user_id = ? AND source_id = ? AND target_id = ?`, u.ID, sourceID, targetID).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func (s *Store) ShareStorageItem(email, resourceID, displayName string) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO storage_shared_items (user_id, resource_id, display_name, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, resource_id) DO UPDATE SET display_name = excluded.display_name`, u.ID, resourceID, displayName, time.Now().UnixMilli())
	return err
}

func (s *Store) StorageSharedItem(email, resourceID string) (*StorageSharedItem, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return nil, err
	}
	item := &StorageSharedItem{}
	var createdAt int64
	err = s.db.QueryRow(`SELECT resource_id, display_name, created_at FROM storage_shared_items WHERE user_id = ? AND resource_id = ?`, u.ID, resourceID).Scan(&item.ResourceID, &item.DisplayName, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	item.CreatedAt = time.UnixMilli(createdAt).UTC()
	return item, nil
}

func (s *Store) SetProfileExpressionRole(email, role, state string) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO profile_expression_roles (user_id, role, state, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, role) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`, u.ID, role, state, time.Now().UnixMilli())
	return err
}

func (s *Store) DeleteProfileExpressionRole(email, role string) error {
	u, err := s.GetUser(email)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM profile_expression_roles WHERE user_id = ? AND role = ?`, u.ID, role)
	return err
}

func (s *Store) HasProfileExpressionRole(email, role, state string) (bool, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return false, err
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM profile_expression_roles WHERE user_id = ? AND role = ? AND state = ?`, u.ID, role, state).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func (s *Store) CreateSharingNamespace(id, ownerEmail, displayName string, presenceEnabled bool, domain string) (*SharingNamespace, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO sharing_namespaces (id, owner_user_id, display_name, is_presence_enabled, domain, created_at) VALUES (?, ?, ?, ?, ?, ?)`, id, owner.ID, displayName, boolInt(presenceEnabled), domain, now.UnixMilli()); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO sharing_namespace_roles (namespace_id, user_id, role, state, created_at, updated_at) VALUES (?, ?, 'Admin', 'Accepted', ?, ?)`, id, owner.ID, now.UnixMilli(), now.UnixMilli()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &SharingNamespace{ID: id, DisplayName: displayName, OwnerEmail: owner.Email, IsPresenceEnabled: presenceEnabled, Domain: domain, CreatedAt: now}, nil
}

func (s *Store) SharingNamespace(id string) (*SharingNamespace, error) {
	row := s.db.QueryRow(`SELECT n.id, n.display_name, u.email, n.is_presence_enabled, n.domain, n.created_at FROM sharing_namespaces n JOIN users u ON u.id = n.owner_user_id WHERE n.id = ?`, strings.ToLower(id))
	namespace := &SharingNamespace{}
	var enabled int
	var createdAt int64
	err := row.Scan(&namespace.ID, &namespace.DisplayName, &namespace.OwnerEmail, &enabled, &namespace.Domain, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNamespaceNotFound
	}
	if err != nil {
		return nil, err
	}
	namespace.IsPresenceEnabled = enabled != 0
	namespace.CreatedAt = time.UnixMilli(createdAt).UTC()
	return namespace, nil
}

func (s *Store) DeleteSharingNamespace(id, actorEmail string) error {
	actor, err := s.GetUser(actorEmail)
	if err != nil {
		return err
	}
	id = strings.ToLower(id)
	if _, err := s.SharingNamespace(id); err != nil {
		return err
	}
	var adminCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sharing_namespace_roles WHERE namespace_id = ? AND user_id = ? AND role = 'Admin' AND state = 'Accepted'`, id, actor.ID).Scan(&adminCount); err != nil {
		return err
	}
	if adminCount == 0 {
		return ErrNamespacePermissionDenied
	}
	_, err = s.db.Exec(`DELETE FROM sharing_namespaces WHERE id = ?`, id)
	return err
}

func (s *Store) SharingNamespaceRole(namespaceID, email string) (string, string, error) {
	var role, state string
	err := s.db.QueryRow(`SELECT r.role, r.state FROM sharing_namespace_roles r JOIN users u ON u.id = r.user_id WHERE r.namespace_id = ? AND u.email = ?`, strings.ToLower(namespaceID), NormalizeEmail(email)).Scan(&role, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNamespaceMemberMissing
	}
	if err == nil && state == "Deleted" {
		return "", "", ErrNamespaceMemberMissing
	}
	return role, state, err
}

func (s *Store) requireSharingNamespaceAdmin(tx *sql.Tx, namespaceID, actorEmail string) error {
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sharing_namespace_roles r JOIN users u ON u.id = r.user_id WHERE r.namespace_id = ? AND u.email = ? AND r.role = 'Admin' AND r.state = 'Accepted'`, namespaceID, NormalizeEmail(actorEmail)).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return ErrNamespacePermissionDenied
	}
	return nil
}

func (s *Store) SetSharingNamespaceRole(namespaceID, actorEmail, targetEmail, role, state string) error {
	namespaceID = strings.ToLower(namespaceID)
	target, err := s.GetUser(targetEmail)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.requireSharingNamespaceAdmin(tx, namespaceID, actorEmail); err != nil {
		return err
	}
	var currentRole, currentState string
	currentErr := tx.QueryRow(`SELECT role, state FROM sharing_namespace_roles WHERE namespace_id = ? AND user_id = ?`, namespaceID, target.ID).Scan(&currentRole, &currentState)
	if currentErr != nil && !errors.Is(currentErr, sql.ErrNoRows) {
		return currentErr
	}
	if currentErr == nil && currentRole == "Admin" && currentState == "Accepted" && (role != "Admin" || state != "Accepted") {
		var admins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sharing_namespace_roles WHERE namespace_id = ? AND role = 'Admin' AND state = 'Accepted' AND user_id != ?`, namespaceID, target.ID).Scan(&admins); err != nil {
			return err
		}
		if admins == 0 {
			return ErrNamespaceLastAdmin
		}
	}
	if _, err := tx.Exec(`INSERT INTO sharing_namespace_roles (namespace_id, user_id, role, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(namespace_id, user_id) DO UPDATE SET role = excluded.role, state = excluded.state, updated_at = excluded.updated_at`, namespaceID, target.ID, role, state, time.Now().UnixMilli(), time.Now().UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteSharingNamespaceRole(namespaceID, actorEmail, targetEmail string) error {
	namespaceID = strings.ToLower(namespaceID)
	target, err := s.GetUser(targetEmail)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.requireSharingNamespaceAdmin(tx, namespaceID, actorEmail); err != nil {
		return err
	}
	var role, state string
	if err := tx.QueryRow(`SELECT role, state FROM sharing_namespace_roles WHERE namespace_id = ? AND user_id = ?`, namespaceID, target.ID).Scan(&role, &state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNamespaceMemberMissing
		}
		return err
	}
	if state == "Deleted" {
		return ErrNamespaceMemberMissing
	}
	if role == "Admin" && state == "Accepted" {
		var admins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sharing_namespace_roles WHERE namespace_id = ? AND role = 'Admin' AND state = 'Accepted' AND user_id != ?`, namespaceID, target.ID).Scan(&admins); err != nil {
			return err
		}
		if admins == 0 {
			return ErrNamespaceLastAdmin
		}
	}
	if _, err := tx.Exec(`UPDATE sharing_namespace_roles SET state = 'Deleted', updated_at = ? WHERE namespace_id = ? AND user_id = ?`, time.Now().UnixMilli(), namespaceID, target.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SharingNamespaceMembers(namespaceID string) ([]SharingNamespaceMember, int64, error) {
	rows, err := s.db.Query(`SELECT u.email, r.role, r.state, r.created_at, r.updated_at FROM sharing_namespace_roles r JOIN users u ON u.id = r.user_id WHERE r.namespace_id = ? ORDER BY u.email`, strings.ToLower(namespaceID))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	members := make([]SharingNamespaceMember, 0)
	var latest int64
	for rows.Next() {
		var member SharingNamespaceMember
		var createdAt, updatedAt int64
		if err := rows.Scan(&member.Email, &member.Role, &member.State, &createdAt, &updatedAt); err != nil {
			return nil, 0, err
		}
		member.NamespaceID = strings.ToLower(namespaceID)
		member.CreatedAt = time.UnixMilli(createdAt).UTC()
		member.UpdatedAt = time.UnixMilli(updatedAt).UTC()
		if updatedAt > latest {
			latest = updatedAt
		}
		members = append(members, member)
	}
	return members, latest, rows.Err()
}

func (s *Store) CircleMaxMembershipSyncTime(circleID string) (int64, error) {
	var maxSync int64
	err := s.db.QueryRow(`SELECT COALESCE(MAX(updated_at), 0) FROM circle_memberships WHERE circle_id = ?`, normalizeCircleID(circleID)).Scan(&maxSync)
	return maxSync, err
}

func (s *Store) UserTileSummary(email string) (*UserTileSummary, error) {
	row := s.db.QueryRow(
		`SELECT length(t.static_data), t.updated_at FROM user_tiles t JOIN users u ON u.id = t.user_id WHERE u.email = ?`,
		NormalizeEmail(email),
	)
	var summary UserTileSummary
	var updatedAt int64
	err := row.Scan(&summary.StaticSize, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	summary.UpdatedAt = time.UnixMilli(updatedAt).UTC()
	return &summary, nil
}

func (s *Store) UserTile(email string) (*UserTile, error) {
	row := s.db.QueryRow(
		`SELECT t.mime_type, t.static_data, t.small_data, t.dynamic_mime_type, t.dynamic_data, t.updated_at FROM user_tiles t JOIN users u ON u.id = t.user_id WHERE u.email = ?`,
		NormalizeEmail(email),
	)
	tile := &UserTile{}
	var updatedAt int64
	err := row.Scan(&tile.MimeType, &tile.StaticData, &tile.SmallData, &tile.DynamicMimeType, &tile.DynamicData, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tile.UpdatedAt = time.UnixMilli(updatedAt).UTC()
	return tile, nil
}

func (s *Store) UserTileByCID(cid string) (*UserTile, error) {
	row := s.db.QueryRow(`SELECT mime_type, static_data, small_data, dynamic_mime_type, dynamic_data, updated_at FROM user_tiles WHERE cid = ?`, cid)
	tile := &UserTile{}
	var updatedAt int64
	err := row.Scan(&tile.MimeType, &tile.StaticData, &tile.SmallData, &tile.DynamicMimeType, &tile.DynamicData, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tile.UpdatedAt = time.UnixMilli(updatedAt).UTC()
	return tile, nil
}

func (s *Store) bumpRevision(tx *sql.Tx, userID int64) (int, error) {
	var revision int
	err := tx.QueryRow(
		`UPDATE users SET revision = revision + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? RETURNING revision`,
		userID,
	).Scan(&revision)
	return revision, err
}

type ContactMutation struct {
	Revision        int
	ReverseRevision int
	ForwardAdded    bool
	ForwardRemoved  bool
	PendingReverse  bool
}

func (s *Store) AddContact(ownerEmail, list, targetEmail, displayName string) (*ContactMutation, error) {
	return s.addContact(ownerEmail, list, targetEmail, displayName, nil)
}

func (s *Store) AddContactToGroup(ownerEmail, targetEmail, displayName string, groupID int) (*ContactMutation, error) {
	return s.addContact(ownerEmail, "FL", targetEmail, displayName, &groupID)
}

func (s *Store) CreateContactResource(ownerEmail, targetEmail, displayName string) (*ContactMutation, error) {
	return s.addContact(ownerEmail, "RESOURCE", targetEmail, displayName, nil)
}

func (s *Store) AddContactResourceToGroup(ownerEmail, targetEmail, displayName string, groupID int) (*ContactMutation, error) {
	return s.addContact(ownerEmail, "RESOURCE_GROUP", targetEmail, displayName, &groupID)
}

func (s *Store) addContact(ownerEmail, list, targetEmail, displayName string, groupID *int) (*ContactMutation, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	targetEmail = NormalizeEmail(targetEmail)
	requestedDisplayName := displayName
	upperList := strings.ToUpper(list)
	telephone := ValidTelephoneAddress(targetEmail)
	if !ValidEmail(targetEmail) && !telephone {
		return nil, errors.New("invalid target email")
	}
	var target *User
	if telephone {
		if displayName == "" {
			displayName = targetEmail
		}
	} else {
		target, err = s.GetUser(targetEmail)
		if err != nil {
			return nil, ErrUserNotFound
		}
		if displayName == "" {
			displayName = target.DisplayName
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if groupID != nil && *groupID != 0 {
		var exists int
		err = tx.QueryRow(`SELECT 1 FROM user_groups WHERE user_id = ? AND group_id = ? AND deleted = 0`, owner.ID, *groupID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrGroupNotFound
		}
		if err != nil {
			return nil, err
		}
	}

	var forwardInt, allowInt, blockInt, deletedInt int
	var existingDisplayName string
	var updatedAt, forwardChangedAt, allowChangedAt, blockChangedAt int64
	err = tx.QueryRow(
		`SELECT forward, allow, block, deleted, display_name, updated_at, forward_changed_at, allow_changed_at, block_changed_at FROM contacts WHERE user_id = ? AND contact_email = ?`,
		owner.ID, targetEmail,
	).Scan(&forwardInt, &allowInt, &blockInt, &deletedInt, &existingDisplayName, &updatedAt, &forwardChangedAt, &allowChangedAt, &blockChangedAt)
	existing := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if existing && requestedDisplayName == "" && existingDisplayName != "" {
		displayName = existingDisplayName
	}
	forward, allow, block := forwardInt != 0, allowInt != 0, blockInt != 0

	switch upperList {
	case "FL":
		if forward && (groupID == nil || *groupID == 0) {
			return nil, ErrContactExists
		}
		forward = true
	case "RESOURCE":
		if existing && deletedInt == 0 {
			return nil, ErrContactExists
		}
	case "RESOURCE_GROUP":
	case "AL":
		if allow {
			return nil, ErrContactExists
		}
		if block {
			return nil, ErrConflictingLists
		}
		allow = true
	case "BL":
		if block {
			return nil, ErrContactExists
		}
		if allow {
			return nil, ErrConflictingLists
		}
		block = true
	default:
		return nil, errors.New("unsupported list")
	}

	if existing && upperList != "FL" && upperList != "RESOURCE" {
		displayName = existingDisplayName
	}
	now := s.nextSyncTime()
	if upperList == "FL" || upperList == "RESOURCE" || (groupID != nil && *groupID != 0) {
		updatedAt = now
	}
	deleted := deletedInt != 0
	if !existing {
		deleted = upperList == "AL" || upperList == "BL"
	}
	if upperList == "FL" || upperList == "RESOURCE" || upperList == "RESOURCE_GROUP" {
		deleted = false
	}
	switch upperList {
	case "FL":
		forwardChangedAt = now
	case "AL":
		allowChangedAt = now
	case "BL":
		blockChangedAt = now
	}
	if !existing {
		_, err = tx.Exec(
			`INSERT INTO contacts (user_id, contact_email, display_name, forward, allow, block, deleted, updated_at, forward_changed_at, allow_changed_at, block_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			owner.ID, targetEmail, displayName, boolInt(forward), boolInt(allow), boolInt(block), boolInt(deleted), updatedAt, forwardChangedAt, allowChangedAt, blockChangedAt,
		)
	} else {
		_, err = tx.Exec(
			`UPDATE contacts SET display_name = ?, forward = ?, allow = ?, block = ?, deleted = ?, updated_at = ?, forward_changed_at = ?, allow_changed_at = ?, block_changed_at = ? WHERE user_id = ? AND contact_email = ?`,
			displayName, boolInt(forward), boolInt(allow), boolInt(block), boolInt(deleted), updatedAt, forwardChangedAt, allowChangedAt, blockChangedAt, owner.ID, targetEmail,
		)
	}
	if err != nil {
		return nil, err
	}
	forwardAdded := upperList == "FL" && !forwardIntToBool(forwardInt)
	if upperList == "FL" || upperList == "BL" {
		if err := clearPendingMembershipTx(tx, owner, targetEmail, now, true); err != nil {
			return nil, err
		}
	}
	pendingReverse := false
	if forwardAdded && target != nil {
		var err error
		pendingReverse, err = upsertPendingMembershipTx(tx, target, owner.Email, now)
		if err != nil {
			return nil, err
		}
	}
	if groupID != nil && *groupID != 0 {
		_, err = tx.Exec(
			`INSERT INTO contact_group_memberships (user_id, contact_email, group_id) VALUES (?, ?, ?)`,
			owner.ID, targetEmail, *groupID,
		)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return nil, ErrContactExists
			}
			return nil, err
		}
	}
	mutation, err := s.bumpContactRevisions(tx, owner, target, upperList, forwardAdded)
	if err != nil {
		return nil, err
	}
	mutation.ForwardAdded = forwardAdded
	mutation.PendingReverse = pendingReverse
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return mutation, nil
}

func (s *Store) RemoveContact(ownerEmail, list, targetEmail string) (*ContactMutation, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	targetEmail = NormalizeEmail(targetEmail)
	telephone := ValidTelephoneAddress(targetEmail)
	var target *User
	if !telephone {
		target, err = s.GetUser(targetEmail)
		if err != nil {
			return nil, ErrUserNotFound
		}
	}
	column := ""
	upperList := strings.ToUpper(list)
	switch upperList {
	case "FL":
		column = "forward"
	case "AL":
		column = "allow"
	case "BL":
		column = "block"
	default:
		return nil, errors.New("unsupported list")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := s.nextSyncTime()
	updateSQL := `UPDATE contacts SET ` + column + ` = 0, ` + column + `_changed_at = ?`
	args := []any{now}
	if upperList == "FL" {
		updateSQL += `, updated_at = ?`
		args = append(args, now)
	}
	updateSQL += ` WHERE user_id = ? AND contact_email = ? AND ` + column + ` = 1`
	args = append(args, owner.ID, targetEmail)
	res, err := tx.Exec(updateSQL, args...)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrContactMissing
	}
	pendingReverse := false
	if upperList == "FL" {
		if target != nil {
			pendingResult, err := tx.Exec(`UPDATE pending_memberships SET deleted = 1, updated_at = ? WHERE user_id = ? AND contact_email = ? AND deleted = 0`, now, target.ID, owner.Email)
			if err != nil {
				return nil, err
			}
			if affected, err := pendingResult.RowsAffected(); err != nil {
				return nil, err
			} else {
				pendingReverse = affected != 0
			}
		}
	}
	mutation, err := s.bumpContactRevisions(tx, owner, target, upperList, upperList == "FL")
	if err != nil {
		return nil, err
	}
	mutation.PendingReverse = pendingReverse
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return mutation, nil
}

func (s *Store) DeleteContactResource(ownerEmail, targetEmail string) (*ContactMutation, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	targetEmail = NormalizeEmail(targetEmail)
	var target *User
	if !ValidTelephoneAddress(targetEmail) {
		if user, err := s.GetUser(targetEmail); err == nil {
			target = user
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var forwardInt, deletedInt int
	err = tx.QueryRow(`SELECT forward, deleted FROM contacts WHERE user_id = ? AND contact_email = ?`, owner.ID, targetEmail).Scan(&forwardInt, &deletedInt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrContactMissing
	}
	if err != nil {
		return nil, err
	}
	if deletedInt != 0 {
		return nil, ErrContactMissing
	}
	now := s.nextSyncTime()
	forwardRemoved := forwardInt != 0
	updateSQL := `UPDATE contacts SET deleted = 1, updated_at = ? WHERE user_id = ? AND contact_email = ? AND deleted = 0`
	args := []any{now, owner.ID, targetEmail}
	if forwardRemoved {
		updateSQL = `UPDATE contacts SET deleted = 1, forward = 0, updated_at = ?, forward_changed_at = ? WHERE user_id = ? AND contact_email = ? AND deleted = 0`
		args = []any{now, now, owner.ID, targetEmail}
	}
	res, err := tx.Exec(updateSQL, args...)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrContactMissing
	}
	if _, err := tx.Exec(`DELETE FROM contact_group_memberships WHERE user_id = ? AND contact_email = ?`, owner.ID, targetEmail); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM contact_profile_fragments WHERE user_id = ? AND contact_email = ?`, owner.ID, targetEmail); err != nil {
		return nil, err
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return nil, err
	}
	mutation := &ContactMutation{Revision: revision, ForwardRemoved: forwardRemoved}
	if forwardRemoved {
		mutation.ReverseRevision = revision
		if target != nil && target.ID != owner.ID {
			mutation.ReverseRevision, err = s.bumpRevision(tx, target.ID)
			if err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return mutation, nil
}

type DeletedAddressBookContact struct {
	Email           string
	ForwardRemoved  bool
	AllowRemoved    bool
	BlockRemoved    bool
	ReverseRevision int
}

type AddressBookDeletion struct {
	Revision int
	Contacts []DeletedAddressBookContact
}

func (s *Store) DeleteAddressBook(ownerEmail string) (*AddressBookDeletion, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT contact_email, forward, allow, block FROM contacts WHERE user_id = ? AND (deleted = 0 OR forward != 0 OR allow != 0 OR block != 0) ORDER BY contact_email`, owner.ID)
	if err != nil {
		return nil, err
	}
	deletion := &AddressBookDeletion{}
	for rows.Next() {
		var email string
		var forward, allow, block int
		if err := rows.Scan(&email, &forward, &allow, &block); err != nil {
			rows.Close()
			return nil, err
		}
		deletion.Contacts = append(deletion.Contacts, DeletedAddressBookContact{
			Email:          NormalizeEmail(email),
			ForwardRemoved: forward != 0,
			AllowRemoved:   allow != 0,
			BlockRemoved:   block != 0,
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	groupRows, err := tx.Query(`SELECT guid, name, sort_order FROM user_groups WHERE user_id = ? AND group_id != 0 AND deleted = 0`, owner.ID)
	if err != nil {
		return nil, err
	}
	type deletedGroup struct {
		guid  string
		name  string
		order int
	}
	var groups []deletedGroup
	for groupRows.Next() {
		var group deletedGroup
		if err := groupRows.Scan(&group.guid, &group.name, &group.order); err != nil {
			groupRows.Close()
			return nil, err
		}
		groups = append(groups, group)
	}
	if err := groupRows.Err(); err != nil {
		groupRows.Close()
		return nil, err
	}
	groupRows.Close()

	now := s.nextSyncTime()
	if _, err := tx.Exec(
		`UPDATE contacts SET deleted = 1, forward = 0, allow = 0, block = 0, updated_at = ?,
		 forward_changed_at = CASE WHEN forward != 0 THEN ? ELSE forward_changed_at END,
		 allow_changed_at = CASE WHEN allow != 0 THEN ? ELSE allow_changed_at END,
		 block_changed_at = CASE WHEN block != 0 THEN ? ELSE block_changed_at END
		 WHERE user_id = ? AND (deleted = 0 OR forward != 0 OR allow != 0 OR block != 0)`,
		now, now, now, now, owner.ID,
	); err != nil {
		return nil, err
	}
	for _, table := range []string{"contact_group_memberships", "contact_profile_fragments", "contact_properties", "dynamic_items"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, owner.ID); err != nil {
			return nil, err
		}
	}
	for _, contact := range deletion.Contacts {
		if !contact.ForwardRemoved {
			continue
		}
		var targetID int64
		err := tx.QueryRow(`SELECT id FROM users WHERE email = ?`, contact.Email).Scan(&targetID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE pending_memberships SET deleted = 1, updated_at = ? WHERE user_id = ? AND contact_email = ? AND deleted = 0`, now, targetID, owner.Email); err != nil {
			return nil, err
		}
	}
	for _, group := range groups {
		if _, err := tx.Exec(`INSERT INTO user_group_tombstones (user_id, guid, name, sort_order, updated_at) VALUES (?, ?, ?, ?, ?)`, owner.ID, group.guid, group.name, group.order, now); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`DELETE FROM user_groups WHERE user_id = ? AND group_id != 0`, owner.ID); err != nil {
		return nil, err
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return nil, err
	}
	deletion.Revision = revision
	for i, contact := range deletion.Contacts {
		if !contact.ForwardRemoved {
			continue
		}
		var targetID int64
		err := tx.QueryRow(`SELECT id FROM users WHERE email = ?`, contact.Email).Scan(&targetID)
		if errors.Is(err, sql.ErrNoRows) {
			deletion.Contacts[i].ReverseRevision = revision
			continue
		}
		if err != nil {
			return nil, err
		}
		if targetID == owner.ID {
			deletion.Contacts[i].ReverseRevision = revision
			continue
		}
		deletion.Contacts[i].ReverseRevision, err = s.bumpRevision(tx, targetID)
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return deletion, nil
}

func (s *Store) bumpContactRevisions(tx *sql.Tx, owner, target *User, list string, reverseChanged bool) (*ContactMutation, error) {
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return nil, err
	}
	mutation := &ContactMutation{Revision: revision, ForwardAdded: reverseChanged}
	if list == "FL" && reverseChanged {
		if target == nil || target.ID == owner.ID {
			mutation.ReverseRevision = revision
		} else {
			mutation.ReverseRevision, err = s.bumpRevision(tx, target.ID)
			if err != nil {
				return nil, err
			}
		}
	}
	return mutation, nil
}

func forwardIntToBool(v int) bool {
	return v != 0
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

const contactColumns = `contact_email, display_name, forward, allow, block, deleted, updated_at, forward_changed_at, allow_changed_at, block_changed_at`

func scanContact(row interface{ Scan(...any) error }) (Contact, error) {
	var c Contact
	var forward, allow, block, deleted int
	if err := row.Scan(&c.Email, &c.DisplayName, &forward, &allow, &block, &deleted, &c.UpdatedAt, &c.ForwardChangedAt, &c.AllowChangedAt, &c.BlockChangedAt); err != nil {
		return c, err
	}
	c.Email = NormalizeEmail(c.Email)
	c.Forward = forward != 0
	c.Allow = allow != 0
	c.Block = block != 0
	c.Deleted = deleted != 0
	c.Owned = true
	return c, nil
}

func (s *Store) ReplaceContactProfileFragments(ownerEmail, targetEmail string, updates []ContactProfileFragmentUpdate) error {
	if len(updates) == 0 {
		return nil
	}
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return err
	}
	targetEmail = NormalizeEmail(targetEmail)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.nextSyncTime()
	for _, update := range updates {
		if update.Tag == "" || len(update.Tag) > 64 {
			return errors.New("invalid contact profile field")
		}
		if update.Delete {
			if _, err := tx.Exec(`DELETE FROM contact_profile_fragments WHERE user_id = ? AND contact_email = ? AND tag = ?`, owner.ID, targetEmail, update.Tag); err != nil {
				return err
			}
			continue
		}
		if update.Fragment == "" || len(update.Fragment) > 64*1024 {
			return errors.New("invalid contact profile data")
		}
		if _, err := tx.Exec(
			`INSERT INTO contact_profile_fragments (user_id, contact_email, tag, fragment, updated_at) VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, contact_email, tag) DO UPDATE SET fragment = excluded.fragment, updated_at = excluded.updated_at`,
			owner.ID, targetEmail, update.Tag, update.Fragment, now,
		); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE contacts SET updated_at = ? WHERE user_id = ? AND contact_email = ?`, now, owner.ID, targetEmail); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ContactProfileFragments(ownerEmail, targetEmail string) (map[string]ContactProfileFragment, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT tag, fragment, updated_at FROM contact_profile_fragments WHERE user_id = ? AND contact_email = ?`, owner.ID, NormalizeEmail(targetEmail))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fragments := make(map[string]ContactProfileFragment)
	for rows.Next() {
		var fragment ContactProfileFragment
		if err := rows.Scan(&fragment.Tag, &fragment.Fragment, &fragment.UpdatedAt); err != nil {
			return nil, err
		}
		fragments[fragment.Tag] = fragment
	}
	return fragments, rows.Err()
}

func (s *Store) Contacts(ownerEmail, list string) ([]Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	where := ""
	switch strings.ToUpper(list) {
	case "FL":
		where = "c.forward = 1"
	case "AL":
		where = "c.allow = 1"
	case "BL":
		where = "c.block = 1"
	case "RL":
		return s.reverseContacts(owner.Email)
	default:
		return nil, errors.New("unsupported list")
	}
	rows, err := s.db.Query(
		`SELECT `+contactColumns+`
		 FROM contacts c WHERE c.user_id = ? AND `+where+` ORDER BY c.contact_email`,
		owner.ID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var contacts []Contact
	for rows.Next() {
		c, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		contacts = append(contacts, c)
	}
	return contacts, rows.Err()
}

type RemovedReverseContact struct {
	Email           string
	ReverseRevision int
}

type GroupRemoval struct {
	Revision        int
	RemovedContacts []RemovedReverseContact
}

type Group struct {
	ID         int
	GUID       string
	Name       string
	Order      int
	UpdatedAt  int64
	Deleted    bool
	IsFavorite bool
}

func (s *Store) ensureContactDeletedSchema() error {
	rows, err := s.db.Query(`PRAGMA table_info(contacts)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasDeleted := false
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull int
		var defaultValue any
		var primaryKey int
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == "deleted" {
			hasDeleted = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if hasDeleted {
		return nil
	}
	if _, err := s.db.Exec(`ALTER TABLE contacts ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE contacts SET deleted = 1 WHERE forward = 0`)
	return err
}

func (s *Store) ensureUserGroupFavoriteSchema() error {
	rows, err := s.db.Query(`PRAGMA table_info(user_groups)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasFavorite := false
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull int
		var defaultValue any
		var primaryKey int
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == "is_favorite" {
			hasFavorite = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if hasFavorite {
		return nil
	}
	_, err = s.db.Exec(`ALTER TABLE user_groups ADD COLUMN is_favorite INTEGER NOT NULL DEFAULT 0`)
	return err
}

func encodedWireLength(text string) int {
	length := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c <= 0x20 || c == '%' || c >= 0x7f {
			length += 3
		} else {
			length++
		}
	}
	return length
}

func validGroupName(name string, maxEncodedLength int) bool {
	return name != "" && encodedWireLength(name) <= maxEncodedLength
}

func (s *Store) groupExists(userID int64, groupID int) (bool, error) {
	var exists int
	err := s.db.QueryRow(`SELECT 1 FROM user_groups WHERE user_id = ? AND group_id = ? AND deleted = 0`, userID, groupID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) Groups(ownerEmail string) ([]Group, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT group_id, guid, name, sort_order, updated_at, deleted, is_favorite FROM user_groups WHERE user_id = ? AND deleted = 0 ORDER BY group_id`, owner.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []Group
	for rows.Next() {
		var group Group
		if err := rows.Scan(&group.ID, &group.GUID, &group.Name, &group.Order, &group.UpdatedAt, &group.Deleted, &group.IsFavorite); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

func (s *Store) AddGroup(ownerEmail, name string) (*Group, int, error) {
	return s.addGroup(ownerEmail, name, false)
}

func (s *Store) addGroup(ownerEmail, name string, favorite bool) (*Group, int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, 0, err
	}
	if !validGroupName(name, 61) {
		return nil, 0, ErrGroupNameTooLong
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_groups WHERE user_id = ? AND group_id != 0 AND deleted = 0`, owner.ID).Scan(&count); err != nil {
		return nil, 0, err
	}
	if count >= 29 {
		return nil, 0, ErrGroupLimit
	}
	var duplicate int
	err = tx.QueryRow(`SELECT 1 FROM user_groups WHERE user_id = ? AND name = ? AND deleted = 0`, owner.ID, name).Scan(&duplicate)
	if err == nil {
		return nil, 0, ErrGroupExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, 0, err
	}
	used := make(map[int]bool)
	rows, err := tx.Query(`SELECT group_id FROM user_groups WHERE user_id = ?`, owner.ID)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var groupID int
		if err := rows.Scan(&groupID); err != nil {
			rows.Close()
			return nil, 0, err
		}
		used[groupID] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	id := 0
	for candidate := 1; candidate <= 29; candidate++ {
		if !used[candidate] {
			id = candidate
			break
		}
	}
	if id == 0 {
		return nil, 0, ErrGroupLimit
	}
	now := s.nextSyncTime()
	favoriteValue := 0
	if favorite {
		favoriteValue = 1
	}
	guid := randomUUID()
	if _, err := tx.Exec(`INSERT INTO user_groups (user_id, group_id, guid, name, sort_order, updated_at, is_favorite) VALUES (?, ?, ?, ?, 0, ?, ?)`, owner.ID, id, guid, name, now, favoriteValue); err != nil {
		return nil, 0, err
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return &Group{ID: id, GUID: guid, Name: name, UpdatedAt: now, IsFavorite: favorite}, revision, nil
}

func (s *Store) AddGroupWithFavorite(ownerEmail, name string, favorite bool) (*Group, int, error) {
	return s.addGroup(ownerEmail, name, favorite)
}

func (s *Store) SetGroupFavorite(ownerEmail string, groupID int, favorite bool) (int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	value := 0
	if favorite {
		value = 1
	}
	res, err := tx.Exec(`UPDATE user_groups SET is_favorite = ?, updated_at = ? WHERE user_id = ? AND group_id = ? AND deleted = 0`, value, s.nextSyncTime(), owner.ID, groupID)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrGroupNotFound
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *Store) RenameGroup(ownerEmail string, groupID int, name string) (int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return 0, err
	}
	if !validGroupName(name, 127) {
		return 0, ErrGroupNameTooLong
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var duplicate int
	err = tx.QueryRow(`SELECT 1 FROM user_groups WHERE user_id = ? AND group_id != ? AND name = ? AND deleted = 0`, owner.ID, groupID, name).Scan(&duplicate)
	if err == nil {
		return 0, ErrGroupExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE user_groups SET name = ?, updated_at = ? WHERE user_id = ? AND group_id = ? AND deleted = 0`, name, s.nextSyncTime(), owner.ID, groupID)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrGroupNotFound
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *Store) RemoveGroup(ownerEmail string, groupID int) (*GroupRemoval, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	if groupID == 0 {
		return nil, ErrCannotRemoveOtherGroup
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var groupGUID, groupName string
	var groupOrder int
	err = tx.QueryRow(`SELECT guid, name, sort_order FROM user_groups WHERE user_id = ? AND group_id = ? AND deleted = 0`, owner.ID, groupID).Scan(&groupGUID, &groupName, &groupOrder)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(`SELECT contact_email FROM contact_group_memberships WHERE user_id = ? AND group_id = ?`, owner.ID, groupID)
	if err != nil {
		return nil, err
	}
	var emails []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			rows.Close()
			return nil, err
		}
		emails = append(emails, email)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	removal := &GroupRemoval{}
	now := s.nextSyncTime()
	for _, email := range emails {
		if _, err := tx.Exec(`DELETE FROM contact_group_memberships WHERE user_id = ? AND contact_email = ? AND group_id = ?`, owner.ID, email, groupID); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE contacts SET updated_at = ? WHERE user_id = ? AND contact_email = ?`, now, owner.ID, email); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO user_group_tombstones (user_id, guid, name, sort_order, updated_at) VALUES (?, ?, ?, ?, ?)`, owner.ID, groupGUID, groupName, groupOrder, now); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM user_groups WHERE user_id = ? AND group_id = ?`, owner.ID, groupID); err != nil {
		return nil, err
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	removal.Revision = revision
	return removal, nil
}

func (s *Store) RemoveContactFromGroup(ownerEmail, targetEmail string, groupID int) (int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return 0, err
	}
	targetEmail = NormalizeEmail(targetEmail)
	if !ValidTelephoneAddress(targetEmail) {
		if _, err := s.GetUser(targetEmail); err != nil {
			return 0, ErrUserNotFound
		}
	}
	exists, err := s.groupExists(owner.ID, groupID)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, ErrGroupNotFound
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if groupID == 0 {
		var forward int
		err = tx.QueryRow(`SELECT forward FROM contacts WHERE user_id = ? AND contact_email = ?`, owner.ID, targetEmail).Scan(&forward)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if errors.Is(err, sql.ErrNoRows) || forward == 0 {
			return 0, ErrContactNotInGroup
		}
	} else {
		res, err := tx.Exec(`DELETE FROM contact_group_memberships WHERE user_id = ? AND contact_email = ? AND group_id = ?`, owner.ID, targetEmail, groupID)
		if err != nil {
			return 0, err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		if affected == 0 {
			return 0, ErrContactNotInGroup
		}
		if _, err := tx.Exec(`UPDATE contacts SET updated_at = ? WHERE user_id = ? AND contact_email = ?`, s.nextSyncTime(), owner.ID, targetEmail); err != nil {
			return 0, err
		}
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *Store) ContactGroups(ownerEmail, targetEmail string) ([]int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT group_id FROM contact_group_memberships WHERE user_id = ? AND contact_email = ? ORDER BY group_id`, owner.ID, NormalizeEmail(targetEmail))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		groups = append(groups, id)
	}
	return groups, rows.Err()
}

func (s *Store) SetUserProperty(email, key, value string) (int, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return 0, err
	}
	key = strings.ToUpper(key)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if value == "" {
		if _, err := tx.Exec(`DELETE FROM user_properties WHERE user_id = ? AND key = ?`, u.ID, key); err != nil {
			return 0, err
		}
	} else {
		if _, err := tx.Exec(
			`INSERT INTO user_properties (user_id, key, value) VALUES (?, ?, ?)
			 ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value`,
			u.ID, key, value,
		); err != nil {
			return 0, err
		}
	}
	revision, err := s.bumpRevision(tx, u.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *Store) UserProperty(email, key string) (string, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return "", err
	}
	var value string
	err = s.db.QueryRow(`SELECT value FROM user_properties WHERE user_id = ? AND key = ?`, u.ID, strings.ToUpper(key)).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

func (s *Store) UserProperties(email string) (map[string]string, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT key, value FROM user_properties WHERE user_id = ? ORDER BY key`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	properties := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		properties[key] = value
	}
	return properties, rows.Err()
}

func (s *Store) AllowsContact(observedEmail, viewerEmail string) (bool, error) {
	observed, err := s.GetUser(observedEmail)
	if err != nil {
		return false, err
	}
	if strings.EqualFold(observed.Email, NormalizeEmail(viewerEmail)) {
		return true, nil
	}
	flags, err := s.ContactFlags(observed.Email, viewerEmail)
	if err != nil && err != ErrContactMissing {
		return false, err
	}
	if flags.Block {
		return false, nil
	}
	if flags.Allow {
		return true, nil
	}
	return observed.BLP != "BL", nil
}

var (
	ErrOfflineMessageMissing  = errors.New("offline message not found")
	ErrOfflineMailboxFull     = errors.New("offline mailbox full")
	ErrCircleNotFound         = errors.New("circle not found")
	ErrCircleMemberMissing    = errors.New("circle member not found")
	ErrCircleMemberExists     = errors.New("circle member already exists")
	ErrCircleInviteInvalid    = errors.New("circle invite is not valid")
	ErrCirclePermissionDenied = errors.New("circle permission denied")
	ErrCircleCantLeave        = errors.New("circle owner cannot leave")
)

const (
	offlineMailboxMessageLimit = 100
	offlineMailboxByteLimit    = 409600
)

func (s *Store) SaveOfflineMessage(senderEmail, senderName, recipientEmail, body, runID string, sequence int) (*OfflineMessage, error) {
	sender, err := s.GetUser(senderEmail)
	if err != nil {
		return nil, err
	}
	recipient, err := s.GetUser(recipientEmail)
	if err != nil {
		return nil, err
	}
	message := &OfflineMessage{
		ID:             randomUUID(),
		SenderEmail:    sender.Email,
		SenderName:     senderName,
		RecipientEmail: recipient.Email,
		Body:           body,
		RunID:          strings.ToLower(strings.Trim(runID, "{}")),
		Sequence:       sequence,
		SentAt:         time.Now().UTC(),
	}
	if message.RunID == "" {
		message.RunID = randomUUID()
	}
	if message.Sequence < 1 {
		return nil, errors.New("invalid offline-message sequence")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var messageCount, bodyBytes int
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(body AS BLOB))), 0) FROM offline_messages WHERE recipient_email = ?`, recipient.Email).Scan(&messageCount, &bodyBytes); err != nil {
		return nil, err
	}
	if messageCount >= offlineMailboxMessageLimit || bodyBytes+len(body) > offlineMailboxByteLimit {
		return nil, ErrOfflineMailboxFull
	}
	_, err = tx.Exec(
		`INSERT INTO offline_messages (id, sender_email, sender_name, recipient_email, body, run_id, sequence_num, sent_at, read_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		message.ID, message.SenderEmail, message.SenderName, message.RecipientEmail, message.Body, message.RunID, message.Sequence, message.SentAt.UnixNano(),
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return message, nil
}

func scanOfflineMessage(row interface{ Scan(...any) error }) (*OfflineMessage, error) {
	message := &OfflineMessage{}
	var sentAt int64
	var readState int
	err := row.Scan(&message.ID, &message.SenderEmail, &message.SenderName, &message.RecipientEmail, &message.Body, &message.RunID, &message.Sequence, &sentAt, &readState)
	if err != nil {
		return nil, err
	}
	message.SentAt = time.Unix(0, sentAt).UTC()
	message.Read = readState != 0
	return message, nil
}

const offlineMessageColumns = `id, sender_email, sender_name, recipient_email, body, run_id, sequence_num, sent_at, read_state`

func (s *Store) OfflineMessages(recipientEmail string) ([]OfflineMessage, error) {
	rows, err := s.db.Query(`SELECT `+offlineMessageColumns+` FROM offline_messages WHERE recipient_email = ? ORDER BY sent_at, id`, NormalizeEmail(recipientEmail))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var messages []OfflineMessage
	for rows.Next() {
		message, err := scanOfflineMessage(rows)
		if err != nil {
			return nil, err
		}
		messages = append(messages, *message)
	}
	return messages, rows.Err()
}

func (s *Store) OfflineMessage(recipientEmail, id string) (*OfflineMessage, error) {
	message, err := scanOfflineMessage(s.db.QueryRow(`SELECT `+offlineMessageColumns+` FROM offline_messages WHERE recipient_email = ? AND id = ?`, NormalizeEmail(recipientEmail), id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOfflineMessageMissing
	}
	return message, err
}

func (s *Store) MarkOfflineMessageRead(recipientEmail, id string, read bool) error {
	state := 0
	if read {
		state = 1
	}
	result, err := s.db.Exec(`UPDATE offline_messages SET read_state = ? WHERE recipient_email = ? AND id = ?`, state, NormalizeEmail(recipientEmail), id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrOfflineMessageMissing
	}
	return nil
}

func (s *Store) DeleteOfflineMessages(recipientEmail string, ids []string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, id := range ids {
		result, err := tx.Exec(`DELETE FROM offline_messages WHERE recipient_email = ? AND id = ?`, NormalizeEmail(recipientEmail), id)
		if err != nil {
			tx.Rollback()
			return 0, err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			tx.Rollback()
			return 0, err
		}
		if affected == 0 {
			tx.Rollback()
			return 0, ErrOfflineMessageMissing
		}
		deleted += int(affected)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) LegacySaltProbe(email string) (string, error) {
	secret, err := s.serverSetting("legacy_salt_secret", 32)
	if err != nil {
		return "", err
	}
	key, err := hex.DecodeString(secret)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(NormalizeEmail(email)))
	return hex.EncodeToString(mac.Sum(nil))[:15], nil
}

func (s *Store) ServerSettingValue(key string) (string, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM server_settings WHERE key = ?`, key).Scan(&value)
	return value, err
}

func (s *Store) SetServerSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO server_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) serverSetting(key string, randomBytes int) (string, error) {
	buf := make([]byte, randomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	generated := hex.EncodeToString(buf)
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO server_settings (key, value) VALUES (?, ?)`, key, generated); err != nil {
		return "", err
	}
	var value string
	if err := s.db.QueryRow(`SELECT value FROM server_settings WHERE key = ?`, key).Scan(&value); err != nil {
		return "", err
	}
	return value, nil
}

func (s *Store) CombinedContacts(ownerEmail string) ([]Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(
		`SELECT `+contactColumns+` FROM contacts WHERE user_id = ? ORDER BY contact_email`,
		owner.ID,
	)
	if err != nil {
		return nil, err
	}
	combined := make(map[string]Contact)
	for rows.Next() {
		contact, err := scanContact(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		combined[contact.Email] = contact
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	reverse, err := s.reverseContacts(ownerEmail)
	if err != nil {
		return nil, err
	}
	for _, reverseContact := range reverse {
		contact := combined[reverseContact.Email]
		if contact.Email == "" {
			contact = Contact{Email: reverseContact.Email, DisplayName: reverseContact.DisplayName}
		}
		contact.Reverse = true
		contact.ForwardChangedAt = reverseContact.ForwardChangedAt
		combined[reverseContact.Email] = contact
	}
	pending, err := s.PendingMemberships(ownerEmail)
	if err != nil {
		return nil, err
	}
	for _, pendingContact := range pending {
		contact := combined[pendingContact.Email]
		if contact.Email == "" {
			contact = Contact{Email: pendingContact.Email, DisplayName: pendingContact.DisplayName}
		}
		contact.Pending = true
		contact.PendingChangedAt = pendingContact.PendingChangedAt
		combined[pendingContact.Email] = contact
	}
	hiddenReverse, err := s.hiddenReversePendingEmails(ownerEmail)
	if err != nil {
		return nil, err
	}
	for email := range hiddenReverse {
		contact := combined[email]
		if contact.Email == "" || !contact.Reverse {
			continue
		}
		contact.ReverseHidden = true
		combined[email] = contact
	}
	emails := make([]string, 0, len(combined))
	for email := range combined {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	contacts := make([]Contact, 0, len(emails))
	for _, email := range emails {
		contact := combined[email]
		visibleReverse := contact.Reverse && !contact.ReverseHidden
		if (!contact.Owned || contact.Deleted) && !contact.Forward && !contact.Allow && !contact.Block && !visibleReverse && !contact.Pending {
			continue
		}
		contacts = append(contacts, contact)
	}
	return contacts, nil
}

func (s *Store) IsPendingMembership(ownerEmail, targetEmail string) (bool, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return false, err
	}
	var deleted int
	err = s.db.QueryRow(
		`SELECT deleted FROM pending_memberships WHERE user_id = ? AND contact_email = ?`,
		owner.ID, NormalizeEmail(targetEmail),
	).Scan(&deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return deleted == 0, err
}

func (s *Store) PendingMemberships(ownerEmail string) ([]Contact, error) {
	return s.pendingMemberships(ownerEmail, 0, false)
}

func (s *Store) PendingMembershipChanges(ownerEmail string, since int64) ([]Contact, error) {
	return s.pendingMemberships(ownerEmail, since, true)
}

func (s *Store) pendingMemberships(ownerEmail string, since int64, includeDeleted bool) ([]Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	query := `SELECT p.contact_email, u.display_name, p.updated_at, p.deleted
		FROM pending_memberships p JOIN users u ON u.email = p.contact_email
		WHERE p.user_id = ? AND p.updated_at > ?`
	if !includeDeleted {
		query += ` AND p.deleted = 0`
	}
	query += ` ORDER BY p.contact_email`
	rows, err := s.db.Query(query, owner.ID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var contacts []Contact
	for rows.Next() {
		var contact Contact
		var deleted int
		if err := rows.Scan(&contact.Email, &contact.DisplayName, &contact.PendingChangedAt, &deleted); err != nil {
			return nil, err
		}
		contact.Pending = deleted == 0
		contacts = append(contacts, contact)
	}
	return contacts, rows.Err()
}

func (s *Store) hiddenReversePendingEmails(ownerEmail string) (map[string]bool, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT contact_email FROM pending_memberships WHERE user_id = ? AND deleted = 1`, owner.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hidden := make(map[string]bool)
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			return nil, err
		}
		hidden[email] = true
	}
	return hidden, rows.Err()
}

func (s *Store) ClearPendingMembership(ownerEmail, targetEmail string, accepted bool) (int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	resolution := 1
	if accepted {
		resolution = 2
	}
	result, err := tx.Exec(
		`UPDATE pending_memberships SET deleted = ?, updated_at = ? WHERE user_id = ? AND contact_email = ? AND deleted = 0`,
		resolution, s.nextSyncTime(), owner.ID, NormalizeEmail(targetEmail),
	)
	if err != nil {
		return 0, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrContactMissing
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func clearPendingMembershipTx(tx *sql.Tx, owner *User, targetEmail string, now int64, accepted bool) error {
	resolution := 1
	if accepted {
		resolution = 2
	}
	_, err := tx.Exec(
		`UPDATE pending_memberships SET deleted = ?, updated_at = ? WHERE user_id = ? AND contact_email = ? AND deleted = 0`,
		resolution, now, owner.ID, NormalizeEmail(targetEmail),
	)
	return err
}

func upsertPendingMembershipTx(tx *sql.Tx, pendingOwner *User, contactEmail string, now int64) (bool, error) {
	contactEmail = NormalizeEmail(contactEmail)
	if strings.EqualFold(pendingOwner.Email, contactEmail) {
		return false, nil
	}
	var reciprocalForward int
	err := tx.QueryRow(
		`SELECT forward FROM contacts WHERE user_id = ? AND contact_email = ?`,
		pendingOwner.ID, contactEmail,
	).Scan(&reciprocalForward)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if reciprocalForward != 0 {
		return false, nil
	}
	_, err = tx.Exec(
		`INSERT INTO pending_memberships (user_id, contact_email, updated_at, deleted) VALUES (?, ?, ?, 0)
		 ON CONFLICT(user_id, contact_email) DO UPDATE SET updated_at = excluded.updated_at, deleted = 0`,
		pendingOwner.ID, contactEmail, now,
	)
	return err == nil, err
}

func (s *Store) reverseContacts(ownerEmail string) ([]Contact, error) {
	rows, err := s.db.Query(
		`SELECT u.email, u.display_name, c.forward, c.allow, c.block, c.deleted, c.updated_at, c.forward_changed_at, c.allow_changed_at, c.block_changed_at
		 FROM contacts c JOIN users u ON u.id = c.user_id
		 WHERE c.contact_email = ? AND c.forward = 1 ORDER BY u.email`,
		NormalizeEmail(ownerEmail),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var contacts []Contact
	for rows.Next() {
		c, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		c.Reverse = true
		contacts = append(contacts, c)
	}
	return contacts, rows.Err()
}

func (s *Store) AddressBookContacts(ownerEmail string, since int64, delta bool) ([]Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	if !delta {
		rows, err := s.db.Query(`SELECT `+contactColumns+` FROM contacts WHERE user_id = ? AND deleted = 0 ORDER BY contact_email`, owner.ID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var contacts []Contact
		for rows.Next() {
			contact, err := scanContact(rows)
			if err != nil {
				return nil, err
			}
			contacts = append(contacts, contact)
		}
		return contacts, rows.Err()
	}
	rows, err := s.db.Query(`SELECT `+contactColumns+` FROM contacts WHERE user_id = ? AND updated_at > ? ORDER BY contact_email`, owner.ID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var contacts []Contact
	for rows.Next() {
		contact, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		contacts = append(contacts, contact)
	}
	return contacts, rows.Err()
}

func (s *Store) GroupsChangedSince(ownerEmail string, since int64) ([]Group, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT group_id, guid, name, sort_order, updated_at, deleted, is_favorite FROM user_groups WHERE user_id = ? AND updated_at > ?
		UNION ALL
		SELECT 0, guid, name, sort_order, updated_at, 1, 0 FROM user_group_tombstones WHERE user_id = ? AND updated_at > ?
		ORDER BY updated_at, guid`, owner.ID, since, owner.ID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []Group
	for rows.Next() {
		var group Group
		if err := rows.Scan(&group.ID, &group.GUID, &group.Name, &group.Order, &group.UpdatedAt, &group.Deleted, &group.IsFavorite); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

func (s *Store) OwnMembershipChanges(ownerEmail string, since int64) ([]Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT `+contactColumns+` FROM contacts WHERE user_id = ? AND (allow_changed_at > ? OR block_changed_at > ?) ORDER BY contact_email`, owner.ID, since, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var contacts []Contact
	for rows.Next() {
		contact, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		contacts = append(contacts, contact)
	}
	return contacts, rows.Err()
}

func (s *Store) ReverseMembershipChanges(ownerEmail string, since int64) ([]Contact, error) {
	rows, err := s.db.Query(
		`SELECT u.email, u.display_name, c.forward, c.allow, c.block, c.deleted, c.updated_at,
			CASE WHEN p.deleted = 2 AND p.updated_at > c.forward_changed_at THEN p.updated_at ELSE c.forward_changed_at END,
			c.allow_changed_at, c.block_changed_at
		 FROM contacts c
		 JOIN users u ON u.id = c.user_id
		 LEFT JOIN pending_memberships p ON p.contact_email = u.email AND p.user_id = (SELECT id FROM users WHERE email = ?)
		 WHERE c.contact_email = ? AND (c.forward_changed_at > ? OR (p.deleted = 2 AND p.updated_at > ?)) ORDER BY u.email`,
		NormalizeEmail(ownerEmail), NormalizeEmail(ownerEmail), since, since,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var contacts []Contact
	for rows.Next() {
		contact, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		contact.Reverse = contact.Forward
		contacts = append(contacts, contact)
	}
	return contacts, rows.Err()
}

func normalizeCircleID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func circleGUID(id string) string {
	return "00000000-0000-0000-0009-" + normalizeCircleID(id)
}

func validCircleID(id string) bool {
	if len(id) != 12 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (s *Store) CreateCircle(ownerEmail, name, ownerFriendly string, membershipAccess int) (*Circle, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id string
	for range 8 {
		buf := make([]byte, 6)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		candidate := hex.EncodeToString(buf)
		var exists int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM circles WHERE id = ?`, candidate).Scan(&exists); err != nil {
			return nil, err
		}
		if exists == 0 {
			id = candidate
			break
		}
	}
	if id == "" {
		return nil, errors.New("could not allocate circle id")
	}
	if _, err := tx.Exec(
		`INSERT INTO circles (id, name, owner_user_id, owner_friendly, membership_access, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, name, owner.ID, ownerFriendly, membershipAccess, now.Unix(),
	); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`INSERT INTO circle_memberships (circle_id, user_id, role, state, blocking, blocking_changed_at, updated_at) VALUES (?, ?, ?, ?, 0, 0, ?)`,
		id, owner.ID, circleRoleAdmin, circleStateAccepted, s.nextSyncTime(),
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Circle{ID: id, Name: name, OwnerEmail: owner.Email, OwnerFriendly: ownerFriendly, MembershipAccess: membershipAccess, CreatedAt: now}, nil
}

func scanCircle(row *sql.Row) (*Circle, error) {
	circle := &Circle{}
	var createdAt int64
	err := row.Scan(&circle.ID, &circle.Name, &circle.OwnerEmail, &circle.OwnerFriendly, &circle.MembershipAccess, &circle.PSM, &circle.CurrentMedia, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCircleNotFound
	}
	if err != nil {
		return nil, err
	}
	circle.CreatedAt = time.Unix(createdAt, 0)
	return circle, nil
}

const circleSelect = `SELECT c.id, c.name, u.email, c.owner_friendly, c.membership_access, c.psm, c.current_media, c.created_at FROM circles c JOIN users u ON u.id = c.owner_user_id`

func (s *Store) Circle(id string) (*Circle, error) {
	return scanCircle(s.db.QueryRow(circleSelect+` WHERE c.id = ?`, normalizeCircleID(id)))
}

func (s *Store) CircleMembership(circleID, email string) (*CircleMembership, error) {
	row := s.db.QueryRow(
		`SELECT m.circle_id, u.email, m.role, m.state, m.blocking, m.blocking_changed_at, m.inviter_email, m.inviter_name, m.invite_message, m.updated_at
		 FROM circle_memberships m JOIN users u ON u.id = m.user_id
		 WHERE m.circle_id = ? AND u.email = ?`,
		normalizeCircleID(circleID), NormalizeEmail(email),
	)
	membership := &CircleMembership{}
	var blocking int
	err := row.Scan(&membership.CircleID, &membership.Email, &membership.Role, &membership.State, &blocking, &membership.BlockingChangedAt, &membership.InviterEmail, &membership.InviterName, &membership.InviteMessage, &membership.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCircleMemberMissing
	}
	if err != nil {
		return nil, err
	}
	membership.Blocking = blocking != 0
	return membership, nil
}

func (s *Store) CircleMembersWithSyncTime(circleID string) ([]CircleMembership, int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(
		`SELECT m.circle_id, u.email, m.role, m.state, m.blocking, m.blocking_changed_at, m.inviter_email, m.inviter_name, m.invite_message, m.updated_at
		 FROM circle_memberships m JOIN users u ON u.id = m.user_id
		 WHERE m.circle_id = ? ORDER BY u.email`,
		normalizeCircleID(circleID),
	)
	if err != nil {
		return nil, 0, err
	}
	var memberships []CircleMembership
	for rows.Next() {
		var membership CircleMembership
		var blocking int
		if err := rows.Scan(&membership.CircleID, &membership.Email, &membership.Role, &membership.State, &blocking, &membership.BlockingChangedAt, &membership.InviterEmail, &membership.InviterName, &membership.InviteMessage, &membership.UpdatedAt); err != nil {
			rows.Close()
			return nil, 0, err
		}
		membership.Blocking = blocking != 0
		memberships = append(memberships, membership)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	var maxSync int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(updated_at), 0) FROM circle_memberships WHERE circle_id = ?`, normalizeCircleID(circleID)).Scan(&maxSync); err != nil {
		return nil, 0, err
	}
	return memberships, maxSync, nil
}

func (s *Store) CircleMembers(circleID string) ([]CircleMembership, error) {
	rows, err := s.db.Query(
		`SELECT m.circle_id, u.email, m.role, m.state, m.blocking, m.blocking_changed_at, m.inviter_email, m.inviter_name, m.invite_message, m.updated_at
		 FROM circle_memberships m JOIN users u ON u.id = m.user_id
		 WHERE m.circle_id = ? ORDER BY u.email`,
		normalizeCircleID(circleID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var memberships []CircleMembership
	for rows.Next() {
		var membership CircleMembership
		var blocking int
		if err := rows.Scan(&membership.CircleID, &membership.Email, &membership.Role, &membership.State, &blocking, &membership.BlockingChangedAt, &membership.InviterEmail, &membership.InviterName, &membership.InviteMessage, &membership.UpdatedAt); err != nil {
			return nil, err
		}
		membership.Blocking = blocking != 0
		memberships = append(memberships, membership)
	}
	return memberships, rows.Err()
}

func (s *Store) CirclesForUser(email string) ([]UserCircle, error) {
	rows, err := s.db.Query(
		`SELECT c.id, c.name, owner.email, c.owner_friendly, c.membership_access, c.psm, c.current_media, c.created_at,
		        m.role, m.state, m.blocking, m.blocking_changed_at, m.inviter_email, m.inviter_name, m.invite_message, m.updated_at
		 FROM circle_memberships m
		 JOIN circles c ON c.id = m.circle_id
		 JOIN users member ON member.id = m.user_id
		 JOIN users owner ON owner.id = c.owner_user_id
		 WHERE member.email = ? ORDER BY c.created_at, c.id`,
		NormalizeEmail(email),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserCircle
	for rows.Next() {
		var userCircle UserCircle
		var createdAt int64
		var blocking int
		membership := &userCircle.Membership
		if err := rows.Scan(&userCircle.Circle.ID, &userCircle.Circle.Name, &userCircle.Circle.OwnerEmail, &userCircle.Circle.OwnerFriendly, &userCircle.Circle.MembershipAccess, &userCircle.Circle.PSM, &userCircle.Circle.CurrentMedia, &createdAt, &membership.Role, &membership.State, &blocking, &membership.BlockingChangedAt, &membership.InviterEmail, &membership.InviterName, &membership.InviteMessage, &membership.UpdatedAt); err != nil {
			return nil, err
		}
		userCircle.Circle.CreatedAt = time.Unix(createdAt, 0)
		membership.CircleID = userCircle.Circle.ID
		membership.Email = NormalizeEmail(email)
		membership.Blocking = blocking != 0
		out = append(out, userCircle)
	}
	return out, rows.Err()
}

func (s *Store) execSyncWrite(write func(tx *sql.Tx, now int64) (sql.Result, error)) (sql.Result, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result, err := write(tx, s.nextSyncTime())
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) AddCircleMember(circleID, email string) error {
	circleID = normalizeCircleID(circleID)
	if _, err := s.Circle(circleID); err != nil {
		return err
	}
	user, err := s.GetUser(email)
	if err != nil {
		return err
	}
	result, err := s.execSyncWrite(func(tx *sql.Tx, now int64) (sql.Result, error) {
		return tx.Exec(
			`INSERT OR IGNORE INTO circle_memberships (circle_id, user_id, role, state, blocking, blocking_changed_at, updated_at) VALUES (?, ?, ?, ?, 0, 0, ?)`,
			circleID, user.ID, circleRoleEmpty, circleStateEmpty, now,
		)
	})
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrCircleMemberExists
	}
	return nil
}

func (s *Store) ResetCircleMembership(circleID, email string) error {
	result, err := s.execSyncWrite(func(tx *sql.Tx, now int64) (sql.Result, error) {
		return tx.Exec(
			`UPDATE circle_memberships SET role = ?, state = ?, inviter_email = '', inviter_name = '', invite_message = '', updated_at = ? WHERE circle_id = ? AND user_id IN (SELECT id FROM users WHERE email = ?)`,
			circleRoleEmpty, circleStateEmpty, now, normalizeCircleID(circleID), NormalizeEmail(email),
		)
	})
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrCircleMemberMissing
	}
	return nil
}

func (s *Store) UserByCID(cid string) (*User, error) {
	rows, err := s.db.Query(`SELECT email FROM users`)
	if err != nil {
		return nil, err
	}
	var emails []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			rows.Close()
			return nil, err
		}
		emails = append(emails, email)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, email := range emails {
		if deterministicCID(email) == cid {
			return s.GetUser(email)
		}
	}
	return nil, ErrUserNotFound
}

func (s *Store) UserByUUID(uuid string) (*User, error) {
	rows, err := s.db.Query(`SELECT email FROM users`)
	if err != nil {
		return nil, err
	}
	var emails []string
	for rows.Next() {
		var email string
		if err := rows.Scan(&email); err != nil {
			rows.Close()
			return nil, err
		}
		emails = append(emails, email)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, email := range emails {
		if strings.EqualFold(userUUID(email), uuid) {
			return s.GetUser(email)
		}
	}
	return nil, ErrUserNotFound
}

func (s *Store) InviteCircleMember(circleID, inviterEmail, targetEmail, inviteMessage string) error {
	circleID = normalizeCircleID(circleID)
	inviter, err := s.CircleMembership(circleID, inviterEmail)
	if err != nil {
		return err
	}
	if inviter.Role != circleRoleAdmin && inviter.Role != circleRoleAssistantAdmin {
		return ErrCirclePermissionDenied
	}
	membership, err := s.CircleMembership(circleID, targetEmail)
	if err != nil {
		return err
	}
	if membership.State != circleStateEmpty && membership.State != circleStateRejected {
		return ErrCircleInviteInvalid
	}
	inviterUser, err := s.GetUser(inviterEmail)
	if err != nil {
		return err
	}
	result, err := s.execSyncWrite(func(tx *sql.Tx, now int64) (sql.Result, error) {
		return tx.Exec(
			`UPDATE circle_memberships SET role = ?, state = ?, inviter_email = ?, inviter_name = ?, invite_message = ?, updated_at = ? WHERE circle_id = ? AND user_id IN (SELECT id FROM users WHERE email = ?)`,
			circleRoleStatePendingOutbound, circleStateWaitingResponse, inviterUser.Email, inviterUser.DisplayName, inviteMessage, now, circleID, NormalizeEmail(targetEmail),
		)
	})
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrCircleMemberMissing
	}
	return nil
}

func (s *Store) AcceptCircleInvite(circleID, email string) error {
	return s.finishCircleInvite(circleID, email, circleStateAccepted)
}

func (s *Store) DeclineCircleInvite(circleID, email string) error {
	return s.finishCircleInvite(circleID, email, circleStateRejected)
}

func (s *Store) finishCircleInvite(circleID, email string, state int) error {
	membership, err := s.CircleMembership(circleID, email)
	if err != nil {
		return err
	}
	if membership.Role != circleRoleStatePendingOutbound || membership.State != circleStateWaitingResponse {
		return ErrCircleInviteInvalid
	}
	result, err := s.execSyncWrite(func(tx *sql.Tx, now int64) (sql.Result, error) {
		return tx.Exec(
			`UPDATE circle_memberships SET role = ?, state = ?, updated_at = ? WHERE circle_id = ? AND user_id IN (SELECT id FROM users WHERE email = ?)`,
			circleRoleMember, state, now, normalizeCircleID(circleID), NormalizeEmail(email),
		)
	})
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrCircleMemberMissing
	}
	return nil
}

func (s *Store) SetCircleMembershipBlocking(circleID, email string, blocking bool) error {
	result, err := s.execSyncWrite(func(tx *sql.Tx, now int64) (sql.Result, error) {
		return tx.Exec(
			`UPDATE circle_memberships SET blocking = ?, blocking_changed_at = ? WHERE circle_id = ? AND user_id IN (SELECT id FROM users WHERE email = ?)`,
			boolInt(blocking), now, normalizeCircleID(circleID), NormalizeEmail(email),
		)
	})
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrCircleMemberMissing
	}
	return nil
}

func (s *Store) UpdateCirclePresence(circleID, email, psm, currentMedia string, updatePSM, updateCurrentMedia bool) error {
	if !updatePSM && !updateCurrentMedia {
		return nil
	}
	query := `UPDATE circles SET `
	args := make([]any, 0, 3)
	if updatePSM {
		query += `psm = ?`
		args = append(args, psm)
	}
	if updateCurrentMedia {
		if len(args) > 0 {
			query += `, `
		}
		query += `current_media = ?`
		args = append(args, currentMedia)
	}
	query += ` WHERE id = ? AND EXISTS (SELECT 1 FROM circle_memberships m JOIN users u ON u.id = m.user_id WHERE m.circle_id = circles.id AND u.email = ? AND m.state = ?)`
	args = append(args, normalizeCircleID(circleID), NormalizeEmail(email), circleStateAccepted)
	result, err := s.db.Exec(query, args...)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		if _, err := s.Circle(circleID); err != nil {
			return err
		}
		return ErrCirclePermissionDenied
	}
	return nil
}

func (s *Store) LeaveCircle(circleID, email string) error {
	membership, err := s.CircleMembership(circleID, email)
	if err != nil {
		return err
	}
	if membership.State == circleStateEmpty {
		return ErrCircleMemberMissing
	}
	if membership.Role == circleRoleAdmin {
		var admins int
		if err := s.db.QueryRow(
			`SELECT COUNT(*) FROM circle_memberships WHERE circle_id = ? AND role = ? AND state != ?`,
			normalizeCircleID(circleID), circleRoleAdmin, circleStateEmpty,
		).Scan(&admins); err != nil {
			return err
		}
		if admins < 2 {
			return ErrCircleCantLeave
		}
	}
	result, err := s.execSyncWrite(func(tx *sql.Tx, now int64) (sql.Result, error) {
		return tx.Exec(
			`UPDATE circle_memberships SET role = ?, state = ?, blocking = 0, blocking_changed_at = ?, inviter_email = '', inviter_name = '', invite_message = '', updated_at = ? WHERE circle_id = ? AND user_id IN (SELECT id FROM users WHERE email = ?)`,
			circleRoleMember, circleStateEmpty, now, now, normalizeCircleID(circleID), NormalizeEmail(email),
		)
	})
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrCircleMemberMissing
	}
	return nil
}

func (s *Store) ContactFlags(ownerEmail, targetEmail string) (Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return Contact{}, err
	}
	row := s.db.QueryRow(
		`SELECT `+contactColumns+` FROM contacts WHERE user_id = ? AND contact_email = ?`,
		owner.ID, NormalizeEmail(targetEmail),
	)
	c, err := scanContact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Contact{}, ErrContactMissing
	}
	return c, err
}

func (s *Store) RenameUser(email, displayName string) (int, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET display_name = ? WHERE id = ?`, displayName, u.ID); err != nil {
		return 0, err
	}
	now := time.Now().UnixMilli()
	if _, err := tx.Exec(`INSERT OR IGNORE INTO storage_profiles (user_id, display_name_modified, personal_status_modified, profile_modified, created_at) VALUES (?, ?, ?, ?, ?)`, u.ID, now, now, now, now); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE storage_profiles SET display_name_modified = ?, profile_modified = ? WHERE user_id = ?`, now, now, u.ID); err != nil {
		return 0, err
	}
	revision, err := s.bumpRevision(tx, u.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *Store) RenameContact(ownerEmail, targetEmail, displayName string) (int, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE contacts SET display_name = ?, updated_at = ? WHERE user_id = ? AND contact_email = ?`, displayName, s.nextSyncTime(), owner.ID, NormalizeEmail(targetEmail))
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrContactMissing
	}
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func (s *Store) SetPrivacy(email, setting, value string) (int, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return 0, err
	}
	column := ""
	switch strings.ToUpper(setting) {
	case "GTC":
		if value != "A" && value != "N" {
			return 0, errors.New("GTC must be A or N")
		}
		column = "gtc"
	case "BLP":
		if value != "AL" && value != "BL" {
			return 0, errors.New("BLP must be AL or BL")
		}
		column = "blp"
	default:
		return 0, errors.New("unsupported privacy setting")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET `+column+` = ? WHERE id = ?`, value, u.ID); err != nil {
		return 0, err
	}
	revision, err := s.bumpRevision(tx, u.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}

func scanCloudMessage(row interface{ Scan(...any) error }) (*CloudMessage, error) {
	var message CloudMessage
	err := row.Scan(&message.ID, &message.OwnerEmail, &message.ConversationID, &message.SenderEmail, &message.MessageType, &message.Body, &message.SentAtMS, &message.ClientMessageID, &message.SenderEndpoint)
	if err != nil {
		return nil, err
	}
	return &message, nil
}

const maxCloudMessageBodyBytes = 64 * 1024
const maxCloudConversationOwners = 100
const maxCloudMessagesPerConversation = 500
const maxCloudMessagesPerOwner = 10000

func directCloudConversationID(firstEmail, secondEmail string) string {
	firstEmail = NormalizeEmail(firstEmail)
	secondEmail = NormalizeEmail(secondEmail)
	if secondEmail < firstEmail {
		firstEmail, secondEmail = secondEmail, firstEmail
	}
	return "direct:" + firstEmail + "|" + secondEmail
}

func threadCloudConversationID(threadID string) string {
	return "thread:" + strings.ToLower(strings.TrimSpace(threadID))
}

func validCloudMessageType(messageType string) bool {
	if messageType == "Text" || messageType == "RichText" {
		return true
	}
	if strings.HasPrefix(messageType, "ThreadActivity/") {
		return len(messageType) > len("ThreadActivity/") && len(messageType) <= 128
	}
	if strings.HasPrefix(messageType, "Text/") || strings.HasPrefix(messageType, "RichText/") {
		return len(messageType) <= 128
	}
	return false
}

func validCloudMessageInput(senderEmail, messageType, body, clientMessageID string) bool {
	_, senderIsThread := normalizeMSNP24ThreadID(senderEmail)
	return (ValidEmail(NormalizeEmail(senderEmail)) || senderIsThread) && len(body) <= maxCloudMessageBodyBytes && len(clientMessageID) <= 64 && validCloudMessageType(messageType)
}

func (s *Store) saveCloudMessageCopies(senderEmail, conversationID string, ownerEmails []string, messageType, body, clientMessageID, senderEndpoint string, sentAtMS int64) (*CloudMessage, error) {
	if threadSender, ok := normalizeMSNP24ThreadID(senderEmail); ok {
		senderEmail = threadSender
	} else {
		senderEmail = NormalizeEmail(senderEmail)
	}
	conversationID = strings.ToLower(strings.TrimSpace(conversationID))
	if !validCloudMessageInput(senderEmail, messageType, body, clientMessageID) || conversationID == "" || len(conversationID) > 256 || len(ownerEmails) == 0 || len(ownerEmails) > maxCloudConversationOwners {
		return nil, errors.New("invalid cloud message")
	}
	seen := make(map[string]bool)
	owners := make([]string, 0, len(ownerEmails))
	for _, ownerEmail := range ownerEmails {
		ownerEmail = NormalizeEmail(ownerEmail)
		if !ValidEmail(ownerEmail) || seen[ownerEmail] {
			return nil, errors.New("invalid cloud message owner")
		}
		seen[ownerEmail] = true
		owners = append(owners, ownerEmail)
	}
	if sentAtMS <= 0 {
		sentAtMS = time.Now().UnixMilli()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var latestConversationMS int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(sent_at_ms), 0) FROM cloud_messages WHERE conversation_id = ?`, conversationID).Scan(&latestConversationMS); err != nil {
		return nil, err
	}
	if sentAtMS <= latestConversationMS {
		sentAtMS = latestConversationMS + 1
	}
	var result *CloudMessage
	for _, ownerEmail := range owners {
		inserted, err := tx.Exec(
			`INSERT INTO cloud_messages (owner_email, conversation_id, sender_email, message_type, body, sent_at_ms, client_message_id, sender_endpoint) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			ownerEmail, conversationID, senderEmail, messageType, body, sentAtMS, clientMessageID, senderEndpoint,
		)
		if err != nil {
			return nil, err
		}
		id, err := inserted.LastInsertId()
		if err != nil {
			return nil, err
		}
		message := &CloudMessage{ID: id, OwnerEmail: ownerEmail, ConversationID: conversationID, SenderEmail: senderEmail, MessageType: messageType, Body: body, SentAtMS: sentAtMS, ClientMessageID: clientMessageID, SenderEndpoint: senderEndpoint}
		if _, err := tx.Exec(`DELETE FROM cloud_messages WHERE owner_email = ? AND conversation_id = ? AND id NOT IN (SELECT id FROM cloud_messages WHERE owner_email = ? AND conversation_id = ? ORDER BY sent_at_ms DESC, id DESC LIMIT ?)`, ownerEmail, conversationID, ownerEmail, conversationID, maxCloudMessagesPerConversation); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM cloud_messages WHERE owner_email = ? AND id NOT IN (SELECT id FROM cloud_messages WHERE owner_email = ? ORDER BY sent_at_ms DESC, id DESC LIMIT ?)`, ownerEmail, ownerEmail, maxCloudMessagesPerOwner); err != nil {
			return nil, err
		}
		if result == nil || ownerEmail == senderEmail {
			result = message
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) SaveCloudMessage(senderEmail, recipientEmail, messageType, body, clientMessageID, senderEndpoint string) (*CloudMessage, error) {
	senderEmail = NormalizeEmail(senderEmail)
	recipientEmail = NormalizeEmail(recipientEmail)
	if !ValidEmail(recipientEmail) {
		return nil, errors.New("invalid cloud message")
	}
	owners := []string{senderEmail}
	if recipientEmail != senderEmail {
		owners = append(owners, recipientEmail)
	}
	return s.saveCloudMessageCopies(senderEmail, directCloudConversationID(senderEmail, recipientEmail), owners, messageType, body, clientMessageID, senderEndpoint, 0)
}

func (s *Store) SaveCloudThreadMessage(senderEmail, threadID string, ownerEmails []string, messageType, body, clientMessageID, senderEndpoint string) (*CloudMessage, error) {
	return s.saveCloudMessageCopies(senderEmail, threadCloudConversationID(threadID), ownerEmails, messageType, body, clientMessageID, senderEndpoint, 0)
}

func (s *Store) SaveCloudThreadActivity(threadID string, ownerEmails []string, messageType, body string, eventTimeMS int64) (*CloudMessage, error) {
	return s.saveCloudMessageCopies(threadID, threadCloudConversationID(threadID), ownerEmails, messageType, body, "", "", eventTimeMS)
}

func validateCloudMessagePage(pageSize, offset int) bool {
	return pageSize >= 1 && pageSize <= 100 && offset >= 0
}

func (s *Store) cloudMessages(userEmail, conversationID string, startMS int64, offset, pageSize int) ([]CloudMessage, bool, error) {
	userEmail = NormalizeEmail(userEmail)
	conversationID = strings.ToLower(strings.TrimSpace(conversationID))
	if !validateCloudMessagePage(pageSize, offset) || conversationID == "" {
		return nil, false, errors.New("invalid cloud message page")
	}
	rows, err := s.db.Query(
		`SELECT id, owner_email, conversation_id, sender_email, message_type, body, sent_at_ms, client_message_id, sender_endpoint
		 FROM cloud_messages
		 WHERE owner_email = ? AND conversation_id = ? AND sent_at_ms >= ?
		 ORDER BY sent_at_ms DESC, id DESC LIMIT ? OFFSET ?`,
		userEmail, conversationID, startMS, pageSize+1, offset,
	)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var messages []CloudMessage
	for rows.Next() {
		message, err := scanCloudMessage(rows)
		if err != nil {
			return nil, false, err
		}
		messages = append(messages, *message)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(messages) > pageSize
	if hasMore {
		messages = messages[:pageSize]
	}
	return messages, hasMore, nil
}

func (s *Store) CloudMessagesByConversation(userEmail, otherEmail string, startMS int64, offset, pageSize int) ([]CloudMessage, bool, error) {
	otherEmail = NormalizeEmail(otherEmail)
	if !ValidEmail(otherEmail) {
		return nil, false, errors.New("invalid cloud conversation")
	}
	return s.cloudMessages(userEmail, directCloudConversationID(userEmail, otherEmail), startMS, offset, pageSize)
}

func (s *Store) CloudThreadMessages(userEmail, threadID string, startMS int64, offset, pageSize int) ([]CloudMessage, bool, error) {
	return s.cloudMessages(userEmail, threadCloudConversationID(threadID), startMS, offset, pageSize)
}

func (s *Store) RecentCloudConversations(userEmail string, startMS int64, offset, pageSize int) ([]CloudMessage, bool, error) {
	userEmail = NormalizeEmail(userEmail)
	if !validateCloudMessagePage(pageSize, offset) {
		return nil, false, errors.New("invalid cloud conversation page")
	}
	rows, err := s.db.Query(
		`WITH conversations AS (
			SELECT conversation_id, MAX(sent_at_ms) AS latest
			FROM cloud_messages
			WHERE owner_email = ? AND sent_at_ms >= ?
			GROUP BY conversation_id
		)
		SELECT m.id, m.owner_email, m.conversation_id, m.sender_email, m.message_type, m.body, m.sent_at_ms, m.client_message_id, m.sender_endpoint
		FROM cloud_messages m JOIN conversations c ON m.conversation_id = c.conversation_id AND m.sent_at_ms = c.latest
		WHERE m.owner_email = ?
		ORDER BY m.sent_at_ms DESC, m.id DESC LIMIT ? OFFSET ?`,
		userEmail, startMS, userEmail, pageSize+1, offset,
	)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	seen := make(map[string]bool)
	var messages []CloudMessage
	for rows.Next() {
		message, err := scanCloudMessage(rows)
		if err != nil {
			return nil, false, err
		}
		if seen[message.ConversationID] {
			continue
		}
		seen[message.ConversationID] = true
		messages = append(messages, *message)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(messages) > pageSize
	if hasMore {
		messages = messages[:pageSize]
	}
	return messages, hasMore, nil
}
