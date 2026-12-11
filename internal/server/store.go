package server

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	_ "modernc.org/sqlite"
)

var (
	ErrUserExists       = errors.New("user already exists")
	ErrUserNotFound     = errors.New("user not found")
	ErrContactExists    = errors.New("contact already in list")
	ErrContactMissing   = errors.New("contact not in list")
	ErrConflictingLists = errors.New("contact cannot be in both allow and block lists")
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
	Email       string
	DisplayName string
	Forward     bool
	Allow       bool
	Block       bool
}

type Store struct {
	db *sql.DB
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
	return s, nil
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
			PRIMARY KEY (user_id, contact_email)
		)`,
		`CREATE TABLE IF NOT EXISTS server_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return err
		}
	}
	return nil
}

func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func ValidEmail(email string) bool {
	at := strings.IndexByte(email, '@')
	return at > 0 && at < len(email)-1 && !strings.ContainsAny(email, " \t\r\n")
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
	res, err := s.db.Exec(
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
	return &User{ID: id, Email: email, DisplayName: displayName, Salt: salt, MD5Hash: hash, Revision: 1, GTC: "A", BLP: "AL"}, nil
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

func (s *Store) Authenticate(email, md5Hash string) (*User, error) {
	u, err := s.GetUser(email)
	if err != nil {
		return nil, err
	}
	provided := strings.ToLower(md5Hash)
	if len(provided) != len(u.MD5Hash) || subtle.ConstantTimeCompare([]byte(provided), []byte(strings.ToLower(u.MD5Hash))) != 1 {
		return nil, errors.New("invalid credentials")
	}
	return u, nil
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
}

func (s *Store) AddContact(ownerEmail, list, targetEmail, displayName string) (*ContactMutation, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return nil, err
	}
	targetEmail = NormalizeEmail(targetEmail)
	if !ValidEmail(targetEmail) {
		return nil, errors.New("invalid target email")
	}
	target, err := s.GetUser(targetEmail)
	if err != nil {
		return nil, ErrUserNotFound
	}
	if displayName == "" {
		displayName = target.DisplayName
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var forwardInt, allowInt, blockInt int
	err = tx.QueryRow(
		`SELECT forward, allow, block FROM contacts WHERE user_id = ? AND contact_email = ?`,
		owner.ID, targetEmail,
	).Scan(&forwardInt, &allowInt, &blockInt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	forward, allow, block := forwardInt != 0, allowInt != 0, blockInt != 0

	column := ""
	upperList := strings.ToUpper(list)
	switch upperList {
	case "FL":
		column = "forward"
		if forward {
			return nil, ErrContactExists
		}
		forward = true
	case "AL":
		column = "allow"
		if allow {
			return nil, ErrContactExists
		}
		if block {
			return nil, ErrConflictingLists
		}
		allow = true
	case "BL":
		column = "block"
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

	_, err = tx.Exec(
		`INSERT INTO contacts (user_id, contact_email, display_name, forward, allow, block)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id, contact_email) DO UPDATE SET `+column+` = excluded.`+column+`, display_name = excluded.display_name`,
		owner.ID, targetEmail, displayName, boolInt(forward), boolInt(allow), boolInt(block),
	)
	if err != nil {
		return nil, err
	}
	mutation, err := s.bumpContactRevisions(tx, owner, target, upperList)
	if err != nil {
		return nil, err
	}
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
	target, err := s.GetUser(targetEmail)
	if err != nil {
		return nil, ErrUserNotFound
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
	res, err := tx.Exec(
		`UPDATE contacts SET `+column+` = 0 WHERE user_id = ? AND contact_email = ? AND `+column+` = 1`,
		owner.ID, targetEmail,
	)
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
	_, _ = tx.Exec(`DELETE FROM contacts WHERE user_id = ? AND contact_email = ? AND forward = 0 AND allow = 0 AND block = 0`, owner.ID, targetEmail)
	mutation, err := s.bumpContactRevisions(tx, owner, target, upperList)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return mutation, nil
}

func (s *Store) bumpContactRevisions(tx *sql.Tx, owner, target *User, list string) (*ContactMutation, error) {
	revision, err := s.bumpRevision(tx, owner.ID)
	if err != nil {
		return nil, err
	}
	mutation := &ContactMutation{Revision: revision}
	if list == "FL" {
		if target.ID == owner.ID {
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

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func scanContact(row interface{ Scan(...any) error }) (Contact, error) {
	var c Contact
	var forward, allow, block int
	if err := row.Scan(&c.Email, &c.DisplayName, &forward, &allow, &block); err != nil {
		return c, err
	}
	c.Email = NormalizeEmail(c.Email)
	c.Forward = forward != 0
	c.Allow = allow != 0
	c.Block = block != 0
	return c, nil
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
		`SELECT c.contact_email, c.display_name, c.forward, c.allow, c.block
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

func (s *Store) reverseContacts(ownerEmail string) ([]Contact, error) {
	rows, err := s.db.Query(
		`SELECT u.email, u.display_name, c.forward, c.allow, c.block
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
		contacts = append(contacts, c)
	}
	return contacts, rows.Err()
}

func (s *Store) ContactFlags(ownerEmail, targetEmail string) (Contact, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return Contact{}, err
	}
	row := s.db.QueryRow(
		`SELECT contact_email, display_name, forward, allow, block FROM contacts WHERE user_id = ? AND contact_email = ?`,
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
	res, err := tx.Exec(`UPDATE contacts SET display_name = ? WHERE user_id = ? AND contact_email = ?`, displayName, owner.ID, NormalizeEmail(targetEmail))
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
