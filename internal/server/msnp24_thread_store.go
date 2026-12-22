package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const maxMSNP24ThreadMembers = 100
const maxMSNP24ThreadsPerMember = 100

func normalizeMSNP24ThreadID(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if !strings.HasPrefix(value, "19:") || !strings.HasSuffix(value, "@thread.skype") {
		return "", false
	}
	hexPart := strings.TrimSuffix(strings.TrimPrefix(value, "19:"), "@thread.skype")
	if len(hexPart) != 32 {
		return "", false
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return value, true
}

func validMSNP24ThreadRole(role string) bool {
	return role == "admin" || role == "user"
}

func msnp24ThreadCapabilities(role string) int {
	if role == "admin" {
		return 1
	}
	return 2
}

func normalizeMSNP24ThreadMembers(input []MSNP24ThreadMember) ([]MSNP24ThreadMember, error) {
	if len(input) > maxMSNP24ThreadMembers {
		return nil, ErrMSNP24ThreadInvalid
	}
	seen := make(map[string]bool)
	members := make([]MSNP24ThreadMember, 0, len(input))
	for _, member := range input {
		member.Email = NormalizeEmail(member.Email)
		if !ValidEmail(member.Email) || seen[member.Email] {
			return nil, ErrMSNP24ThreadInvalid
		}
		member.Role = strings.ToLower(member.Role)
		if member.Role != "" && !validMSNP24ThreadRole(member.Role) {
			return nil, ErrMSNP24ThreadInvalid
		}
		seen[member.Email] = true
		members = append(members, member)
	}
	return members, nil
}

func randomMSNP24ThreadID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "19:" + hex.EncodeToString(buf) + "@thread.skype", nil
}

func scanMSNP24Thread(row interface{ Scan(...any) error }) (*MSNP24Thread, error) {
	thread := &MSNP24Thread{}
	if err := row.Scan(&thread.ID, &thread.CreatorEmail, &thread.Topic, &thread.CreatedAtMS, &thread.VersionMS); err != nil {
		return nil, err
	}
	return thread, nil
}

func (s *Store) MSNP24Thread(id string) (*MSNP24Thread, error) {
	id, ok := normalizeMSNP24ThreadID(id)
	if !ok {
		return nil, ErrMSNP24ThreadNotFound
	}
	thread, err := scanMSNP24Thread(s.db.QueryRow(
		`SELECT t.id, u.email, t.topic, t.created_at_ms, t.version_ms FROM msnp24_threads t JOIN users u ON u.id = t.creator_user_id WHERE t.id = ?`,
		id,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMSNP24ThreadNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(
		`SELECT u.email, m.role, m.capabilities, m.created_at_ms, m.updated_at_ms FROM msnp24_thread_members m JOIN users u ON u.id = m.user_id WHERE m.thread_id = ? ORDER BY u.email`,
		id,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var member MSNP24ThreadMember
		if err := rows.Scan(&member.Email, &member.Role, &member.Capabilities, &member.CreatedAtMS, &member.UpdatedAtMS); err != nil {
			return nil, err
		}
		thread.Members = append(thread.Members, member)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return thread, nil
}

func msnp24ThreadMemberRole(thread *MSNP24Thread, email string) (string, bool) {
	email = NormalizeEmail(email)
	for _, member := range thread.Members {
		if member.Email == email {
			return member.Role, true
		}
	}
	return "", false
}

func (s *Store) MSNP24ThreadMembership(id, email string) (*MSNP24Thread, string, error) {
	thread, err := s.MSNP24Thread(id)
	if err != nil {
		return nil, "", err
	}
	role, ok := msnp24ThreadMemberRole(thread, email)
	if !ok {
		return nil, "", ErrMSNP24ThreadPermission
	}
	return thread, role, nil
}

func msnp24ThreadUserIDs(s *Store, members []MSNP24ThreadMember) (map[string]int64, error) {
	ids := make(map[string]int64, len(members))
	for _, member := range members {
		user, err := s.GetUser(member.Email)
		if err != nil {
			return nil, err
		}
		ids[member.Email] = user.ID
	}
	return ids, nil
}

func msnp24ThreadCountTx(tx *sql.Tx, userID int64) (int, error) {
	var count int
	err := tx.QueryRow(`SELECT COUNT(*) FROM msnp24_thread_members WHERE user_id = ?`, userID).Scan(&count)
	return count, err
}

func (s *Store) CreateMSNP24Thread(creatorEmail string, input []MSNP24ThreadMember, topic ...string) (*MSNP24Thread, error) {
	creatorEmail = NormalizeEmail(creatorEmail)
	members, err := normalizeMSNP24ThreadMembers(input)
	if err != nil {
		return nil, err
	}
	for i := range members {
		if members[i].Role == "" {
			members[i].Role = "user"
		}
		members[i].Capabilities = msnp24ThreadCapabilities(members[i].Role)
	}
	creatorIndex := -1
	for i, member := range members {
		if member.Email == creatorEmail {
			creatorIndex = i
		}
	}
	if creatorIndex < 0 {
		members = append(members, MSNP24ThreadMember{Email: creatorEmail, Role: "admin", Capabilities: msnp24ThreadCapabilities("admin")})
	} else if members[creatorIndex].Role != "admin" {
		members[creatorIndex].Role = "admin"
		members[creatorIndex].Capabilities = msnp24ThreadCapabilities("admin")
	}
	if len(members) > maxMSNP24ThreadMembers {
		return nil, ErrMSNP24ThreadInvalid
	}
	ids, err := msnp24ThreadUserIDs(s, members)
	if err != nil {
		return nil, err
	}
	threadID, err := randomMSNP24ThreadID()
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	creatorID := ids[creatorEmail]
	threadCount, err := msnp24ThreadCountTx(tx, creatorID)
	if err != nil {
		return nil, err
	}
	if threadCount >= maxMSNP24ThreadsPerMember {
		return nil, ErrMSNP24ThreadInvalid
	}
	initialTopic := ""
	if len(topic) > 0 {
		initialTopic = topic[0]
	}
	if _, err := tx.Exec(`INSERT INTO msnp24_threads (id, creator_user_id, topic, created_at_ms, version_ms) VALUES (?, ?, ?, ?, ?)`, threadID, creatorID, initialTopic, now, now); err != nil {
		return nil, err
	}
	for _, member := range members {
		if _, err := tx.Exec(`INSERT INTO msnp24_thread_members (thread_id, user_id, role, capabilities, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)`, threadID, ids[member.Email], member.Role, member.Capabilities, now, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.MSNP24Thread(threadID)
}

func loadMSNP24ThreadMembersTx(tx *sql.Tx, threadID string) (map[string]MSNP24ThreadMember, map[string]int64, error) {
	rows, err := tx.Query(`SELECT u.email, u.id, m.role, m.capabilities, m.created_at_ms, m.updated_at_ms FROM msnp24_thread_members m JOIN users u ON u.id = m.user_id WHERE m.thread_id = ?`, threadID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	members := make(map[string]MSNP24ThreadMember)
	ids := make(map[string]int64)
	for rows.Next() {
		var member MSNP24ThreadMember
		var userID int64
		if err := rows.Scan(&member.Email, &userID, &member.Role, &member.Capabilities, &member.CreatedAtMS, &member.UpdatedAtMS); err != nil {
			return nil, nil, err
		}
		members[member.Email] = member
		ids[member.Email] = userID
	}
	return members, ids, rows.Err()
}

func msnp24ThreadAdminCount(members map[string]MSNP24ThreadMember) int {
	count := 0
	for _, member := range members {
		if member.Role == "admin" {
			count++
		}
	}
	return count
}

func bumpMSNP24ThreadVersionTx(tx *sql.Tx, threadID string, oldVersion int64) (int64, error) {
	version := time.Now().UnixMilli()
	if version <= oldVersion {
		version = oldVersion + 1
	}
	_, err := tx.Exec(`UPDATE msnp24_threads SET version_ms = ? WHERE id = ?`, version, threadID)
	return version, err
}

func (s *Store) UpdateMSNP24Thread(actorEmail, threadID string, topic *string, input []MSNP24ThreadMember) (*MSNP24ThreadChange, error) {
	actorEmail = NormalizeEmail(actorEmail)
	threadID, ok := normalizeMSNP24ThreadID(threadID)
	if !ok {
		return nil, ErrMSNP24ThreadNotFound
	}
	updates, err := normalizeMSNP24ThreadMembers(input)
	if err != nil {
		return nil, err
	}
	if topic != nil && (len(*topic) > 256 || strings.ContainsAny(*topic, "\r\n\x00")) {
		return nil, ErrMSNP24ThreadInvalid
	}
	targetIDs, err := msnp24ThreadUserIDs(s, updates)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var oldVersion int64
	var currentTopic string
	if err := tx.QueryRow(`SELECT version_ms, topic FROM msnp24_threads WHERE id = ?`, threadID).Scan(&oldVersion, &currentTopic); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrMSNP24ThreadNotFound
		}
		return nil, err
	}
	members, userIDs, err := loadMSNP24ThreadMembersTx(tx, threadID)
	if err != nil {
		return nil, err
	}
	actor, ok := members[actorEmail]
	if !ok || actor.Role != "admin" {
		return nil, ErrMSNP24ThreadPermission
	}
	now := time.Now().UnixMilli()
	change := &MSNP24ThreadChange{}
	changed := false
	for _, update := range updates {
		targetID := targetIDs[update.Email]
		existing, exists := members[update.Email]
		if update.Role == "" {
			if exists {
				update.Role = existing.Role
			} else {
				update.Role = "user"
			}
		}
		update.Capabilities = msnp24ThreadCapabilities(update.Role)
		if !exists {
			if len(members) >= maxMSNP24ThreadMembers {
				return nil, ErrMSNP24ThreadInvalid
			}
			threadCount, err := msnp24ThreadCountTx(tx, targetID)
			if err != nil {
				return nil, err
			}
			if threadCount >= maxMSNP24ThreadsPerMember {
				return nil, ErrMSNP24ThreadInvalid
			}
			if _, err := tx.Exec(`INSERT INTO msnp24_thread_members (thread_id, user_id, role, capabilities, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?)`, threadID, targetID, update.Role, update.Capabilities, now, now); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(`DELETE FROM msnp24_thread_departures WHERE thread_id = ? AND user_id = ?`, threadID, targetID); err != nil {
				return nil, err
			}
			members[update.Email] = update
			userIDs[update.Email] = targetID
			change.Added = append(change.Added, update)
			changed = true
			continue
		}
		if existing.Role != update.Role {
			if existing.Role == "admin" && update.Role != "admin" && msnp24ThreadAdminCount(members) == 1 {
				return nil, ErrMSNP24ThreadLastAdmin
			}
			if _, err := tx.Exec(`UPDATE msnp24_thread_members SET role = ?, capabilities = ?, updated_at_ms = ? WHERE thread_id = ? AND user_id = ?`, update.Role, update.Capabilities, now, threadID, targetID); err != nil {
				return nil, err
			}
			members[update.Email] = update
			change.RoleUpdated = append(change.RoleUpdated, update)
			changed = true
		}
	}
	if topic != nil && *topic != currentTopic {
		if _, err := tx.Exec(`UPDATE msnp24_threads SET topic = ? WHERE id = ?`, *topic, threadID); err != nil {
			return nil, err
		}
		change.TopicUpdated = true
		changed = true
	}
	if changed {
		if _, err := bumpMSNP24ThreadVersionTx(tx, threadID, oldVersion); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	thread, err := s.MSNP24Thread(threadID)
	if err != nil {
		return nil, err
	}
	change.Thread = thread
	for _, member := range thread.Members {
		change.Recipients = append(change.Recipients, member.Email)
	}
	return change, nil
}

func (s *Store) DeleteMSNP24ThreadMembers(actorEmail, threadID string, targets []string) (*MSNP24ThreadChange, error) {
	actorEmail = NormalizeEmail(actorEmail)
	threadID, ok := normalizeMSNP24ThreadID(threadID)
	if !ok {
		return nil, ErrMSNP24ThreadNotFound
	}
	if len(targets) == 0 || len(targets) > maxMSNP24ThreadMembers {
		return nil, ErrMSNP24ThreadInvalid
	}
	seen := make(map[string]bool)
	normalizedTargets := make([]string, 0, len(targets))
	for _, target := range targets {
		target = NormalizeEmail(target)
		if !ValidEmail(target) || seen[target] {
			return nil, ErrMSNP24ThreadInvalid
		}
		seen[target] = true
		normalizedTargets = append(normalizedTargets, target)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var oldVersion int64
	if err := tx.QueryRow(`SELECT version_ms FROM msnp24_threads WHERE id = ?`, threadID).Scan(&oldVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrMSNP24ThreadNotFound
		}
		return nil, err
	}
	members, userIDs, err := loadMSNP24ThreadMembersTx(tx, threadID)
	if err != nil {
		return nil, err
	}
	actor, ok := members[actorEmail]
	if !ok {
		return nil, ErrMSNP24ThreadPermission
	}
	selfOnly := len(normalizedTargets) == 1 && normalizedTargets[0] == actorEmail
	if actor.Role != "admin" && !selfOnly {
		return nil, ErrMSNP24ThreadPermission
	}
	change := &MSNP24ThreadChange{}
	for email := range members {
		change.Recipients = append(change.Recipients, email)
	}
	remainingAdmins := msnp24ThreadAdminCount(members)
	for _, target := range normalizedTargets {
		member, exists := members[target]
		if !exists {
			return nil, ErrMSNP24ThreadMemberMissing
		}
		if member.Role == "admin" {
			remainingAdmins--
		}
	}
	if remainingAdmins == 0 && len(members) > len(normalizedTargets) {
		return nil, ErrMSNP24ThreadLastAdmin
	}
	for _, target := range normalizedTargets {
		if _, err := tx.Exec(`DELETE FROM msnp24_thread_members WHERE thread_id = ? AND user_id = ?`, threadID, userIDs[target]); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO msnp24_thread_departures (thread_id, user_id, left_at_ms) VALUES (?, ?, ?) ON CONFLICT(thread_id, user_id) DO UPDATE SET left_at_ms = excluded.left_at_ms`, threadID, userIDs[target], time.Now().UnixMilli()); err != nil {
			return nil, err
		}
		delete(members, target)
		change.Removed = append(change.Removed, target)
	}
	if len(members) == 0 {
		if _, err := tx.Exec(`DELETE FROM msnp24_threads WHERE id = ?`, threadID); err != nil {
			return nil, err
		}
		change.Deleted = true
	} else if _, err := bumpMSNP24ThreadVersionTx(tx, threadID, oldVersion); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if !change.Deleted {
		thread, err := s.MSNP24Thread(threadID)
		if err != nil {
			return nil, err
		}
		change.Thread = thread
	}
	return change, nil
}

func (s *Store) MSNP24ThreadDeparture(threadID, email string) (int64, error) {
	threadID, ok := normalizeMSNP24ThreadID(threadID)
	if !ok {
		return 0, ErrMSNP24ThreadNotFound
	}
	var leftAt int64
	err := s.db.QueryRow(`SELECT d.left_at_ms FROM msnp24_thread_departures d JOIN users u ON u.id = d.user_id WHERE d.thread_id = ? AND u.email = ?`, threadID, NormalizeEmail(email)).Scan(&leftAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return leftAt, err
}
