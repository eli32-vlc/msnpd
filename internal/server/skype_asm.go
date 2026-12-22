package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxSkypeMediaContentBytes = 32 << 20

func (s *Store) createSkypeMediaObject(ownerID int64, id string) error {
	_, err := s.db.Exec(`INSERT INTO skype_media_objects (id, owner_id, created_at_ms) VALUES (?, ?, ?)`, id, ownerID, time.Now().UnixMilli())
	return err
}

func (s *Store) skypeMediaObjectOwner(id string) (int64, error) {
	var ownerID int64
	err := s.db.QueryRow(`SELECT owner_id FROM skype_media_objects WHERE id = ?`, id).Scan(&ownerID)
	return ownerID, err
}

func (s *Store) setSkypeMediaPermissions(id string, permissions map[string][]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for liveID, grants := range permissions {
		liveID = strings.ToLower(strings.TrimSpace(liveID))
		if liveID == "" || len(liveID) > 256 {
			return errors.New("invalid permission subject")
		}
		for _, grant := range grants {
			if grant != "read" {
				return errors.New("unsupported media permission")
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO skype_media_permissions (object_id, live_id, permission) VALUES (?, ?, ?)`, id, liveID, grant); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) skypeMediaCanRead(id, liveID string) bool {
	var exists int
	err := s.db.QueryRow(`SELECT 1 FROM skype_media_permissions WHERE object_id = ? AND live_id = ? AND permission = 'read'`, id, strings.ToLower(liveID)).Scan(&exists)
	return err == nil
}

func (s *Store) setSkypeMediaContent(id, key string, data []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO skype_media_contents (object_id, content_key, data) VALUES (?, ?, ?)
		 ON CONFLICT(object_id, content_key) DO UPDATE SET data = excluded.data`,
		id, key, data,
	)
	return err
}

func (s *Store) skypeMediaContents(id string) (map[string][]byte, error) {
	rows, err := s.db.Query(`SELECT content_key, data FROM skype_media_contents WHERE object_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]byte)
	for rows.Next() {
		var key string
		var data []byte
		if err := rows.Scan(&key, &data); err != nil {
			return nil, err
		}
		out[key] = data
	}
	return out, rows.Err()
}

func (s *Server) skypeASMUser(r *http.Request) (*User, bool) {
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	token, ok := strings.CutPrefix(authorization, "skype_token ")
	if !ok {
		return nil, false
	}
	user, err := s.store.AuthenticateTokenIdentity(strings.TrimSpace(token), tokenDomainSkypeWeb)
	return user, err == nil
}

func normalizeSkypeASMPath(path string) string {
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	return path
}

func (s *Server) handleSkypeASM(w http.ResponseWriter, r *http.Request) {
	user, ok := s.skypeASMUser(r)
	if !ok {
		writeSkypeWebError(w, http.StatusUnauthorized, "A valid Skype token is required")
		return
	}
	path := normalizeSkypeASMPath(r.URL.Path)
	rest := strings.TrimPrefix(path, "/v1/objects")
	if rest == "" {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		id := "0-neu-d3-" + hex.EncodeToString(idBytes)
		if err := s.store.createSkypeMediaObject(user.ID, id); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeSkypeWebJSON(w, http.StatusOK, map[string]any{"id": id})
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(rest, "/"), "/"), "/")
	if len(parts) == 0 || parts[0] == "" || len(parts[0]) > 128 {
		http.NotFound(w, r)
		return
	}
	objectID := parts[0]
	ownerID, err := s.store.skypeMediaObjectOwner(objectID)
	if errors.Is(err, sql.ErrNoRows) {
		writeSkypeWebError(w, http.StatusNotFound, "Object not found")
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	isOwner := ownerID == user.ID
	callerLiveID := msnp24LiveID(user.Email)
	canRead := isOwner || s.store.skypeMediaCanRead(objectID, callerLiveID)

	if len(parts) == 3 && parts[1] == "content" {
		key := parts[2]
		if len(key) == 0 || len(key) > 64 || strings.ContainsAny(key, "/\\") {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodPut:
			if !isOwner {
				writeSkypeWebError(w, http.StatusForbidden, "Only the owner can upload object content")
				return
			}
			data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSkypeMediaContentBytes))
			if err != nil {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			if err := s.store.setSkypeMediaContent(objectID, key, data); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			writeSkypeWebJSON(w, http.StatusOK, map[string]any{})
		case http.MethodGet:
			if !canRead {
				writeSkypeWebError(w, http.StatusForbidden, "The object cannot be read")
				return
			}
			contents, err := s.store.skypeMediaContents(objectID)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			data, ok := contents[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	if len(parts) == 2 && parts[1] == "permissions" {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !isOwner {
			writeSkypeWebError(w, http.StatusForbidden, "Only the owner can grant object permissions")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var permissions map[string][]string
		if err := json.Unmarshal(body, &permissions); err != nil || len(permissions) == 0 || len(permissions) > 256 {
			writeSkypeWebError(w, http.StatusBadRequest, "The permission document is invalid")
			return
		}
		if err := s.store.setSkypeMediaPermissions(objectID, permissions); err != nil {
			writeSkypeWebError(w, http.StatusBadRequest, "The permission document is invalid")
			return
		}
		writeSkypeWebJSON(w, http.StatusOK, map[string]any{})
		return
	}
	if len(parts) == 3 && parts[1] == "views" && r.Method == http.MethodGet {
		if !canRead {
			writeSkypeWebError(w, http.StatusForbidden, "The object cannot be read")
			return
		}
		contents, err := s.store.skypeMediaContents(objectID)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		data, ok := contents["imgpsh"]
		if !ok {
			for _, content := range contents {
				data = content
				ok = true
				break
			}
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodGet {
		if !canRead {
			writeSkypeWebError(w, http.StatusForbidden, "The object cannot be read")
			return
		}
		contents, err := s.store.skypeMediaContents(objectID)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		contentMeta := make(map[string]any, len(contents))
		for key, data := range contents {
			contentMeta[key] = map[string]any{"length": len(data), "full_length": len(data)}
		}
		writeSkypeWebJSON(w, http.StatusOK, map[string]any{
			"id":       objectID,
			"type":     "pish/image",
			"contents": contentMeta,
		})
		return
	}
	http.NotFound(w, r)
}
