package server

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

const maxMSNP24ConsumptionHorizonLength = 128

func normalizeMSNP24ConversationID(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(value, "19:") {
		return normalizeMSNP24ThreadID(value)
	}
	if !strings.HasPrefix(value, "8:") || len(value) <= 2 || len(value) > 256 || strings.ContainsAny(value, " \t\r\n") {
		return "", false
	}
	return value, true
}

func validMSNP24ConsumptionHorizon(value string) bool {
	if value == "" || len(value) > maxMSNP24ConsumptionHorizonLength {
		return false
	}
	parts := strings.Split(value, ";")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts[:2] {
		if part == "" || len(part) > 19 {
			return false
		}
		if _, err := strconv.ParseInt(part, 10, 64); err != nil {
			return false
		}
	}
	if parts[2] == "" || len(parts[2]) > 32 {
		return false
	}
	for _, r := range parts[2] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (s *Store) SetMSNP24ConversationConsumptionHorizon(ownerEmail, conversationID, value string) error {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return err
	}
	conversationID, ok := normalizeMSNP24ConversationID(conversationID)
	if !ok || !validMSNP24ConsumptionHorizon(value) {
		return errors.New("invalid MSNP24 conversation properties")
	}
	_, err = s.db.Exec(
		`INSERT INTO msnp24_conversation_properties (user_id, conversation_id, consumption_horizon, updated_at_ms) VALUES (?, ?, ?, ?)
		 ON CONFLICT(user_id, conversation_id) DO UPDATE SET consumption_horizon = excluded.consumption_horizon, updated_at_ms = excluded.updated_at_ms`,
		owner.ID, conversationID, value, time.Now().UnixMilli(),
	)
	return err
}

func (s *Store) MSNP24ConversationConsumptionHorizon(ownerEmail, conversationID string) (string, error) {
	owner, err := s.GetUser(ownerEmail)
	if err != nil {
		return "", err
	}
	conversationID, ok := normalizeMSNP24ConversationID(conversationID)
	if !ok {
		return "", nil
	}
	var value string
	err = s.db.QueryRow(`SELECT consumption_horizon FROM msnp24_conversation_properties WHERE user_id = ? AND conversation_id = ?`, owner.ID, conversationID).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return value, nil
}
