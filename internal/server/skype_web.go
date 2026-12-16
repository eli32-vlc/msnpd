package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type skypeWebError struct {
	Status skypeWebStatus `json:"status"`
}

type skypeWebStatus struct {
	Code int    `json:"code"`
	Text string `json:"text"`
}

func writeSkypeWebJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeSkypeWebError(w http.ResponseWriter, status int, text string) {
	writeSkypeWebJSON(w, status, skypeWebError{Status: skypeWebStatus{Code: status, Text: text}})
}

func (s *Server) skypeWebUser(r *http.Request) (*User, bool) {
	user, err := s.store.AuthenticateTokenIdentity(strings.TrimSpace(r.Header.Get("X-Skypetoken")), tokenDomainSkypeWeb)
	return user, err == nil
}

func (s *Server) handleSkypeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeSkypeWebError(w, http.StatusBadRequest, "The token request could not be read")
		return
	}
	user, err := s.store.AuthenticateTokenIdentity(r.PostForm.Get("access_token"), tokenDomainSkype)
	if err != nil {
		writeSkypeWebError(w, http.StatusUnauthorized, "The Microsoft access token is invalid")
		return
	}
	token, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainSkypeWeb, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeSkypeWebJSON(w, http.StatusOK, map[string]any{
		"skypetoken": token,
		"expiresIn":  86400,
	})
}

func skypeWebProfileJSON(email, displayName, mood, avatarURL string) map[string]any {
	if displayName == "" {
		displayName = email
	}
	return map[string]any{
		"username":    msnp24LiveID(email),
		"firstname":   displayName,
		"lastname":    "",
		"mood":        mood,
		"country":     "",
		"city":        "",
		"displayname": displayName,
		"avatarUrl":   avatarURL,
	}
}

func (s *Server) skypeWebProfileDetails(r *http.Request, email string) (string, string) {
	mood := ""
	if profile, err := s.store.EnsureStorageProfile(email); err == nil {
		mood = profile.PersonalStatus
	}
	avatarURL := ""
	if tile, err := s.store.UserTileSummary(email); err == nil && tile != nil {
		avatarURL = s.msgrConfigBaseURL(r) + "/storage/usertile/" + deterministicCID(email) + "/static"
	}
	return mood, avatarURL
}

func (s *Server) resolveSkypeWebUser(entity string) (*User, error) {
	entity = strings.TrimSpace(entity)
	entity = strings.TrimPrefix(entity, "8:")
	if strings.HasPrefix(strings.ToLower(entity), "live:") {
		entity = entity[len("live:"):]
	}
	if strings.Contains(entity, "@") {
		return s.store.GetUser(NormalizeEmail(entity))
	}
	emails, err := s.store.EmailsByLocalPart(entity, 2)
	if err != nil || len(emails) != 1 {
		if err == nil {
			err = errors.New("user not found")
		}
		return nil, err
	}
	return s.store.GetUser(emails[0])
}

func (s *Server) handleSkypeLegacyLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeSkypeWebError(w, http.StatusBadRequest, "The token request could not be read")
		return
	}
	user, err := s.store.authenticateSkypeLogin(r.PostForm.Get("username"), r.PostForm.Get("passwordHash"))
	if err != nil {
		writeSkypeWebError(w, http.StatusUnauthorized, "The Skype credentials are invalid")
		return
	}
	token, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainSkypeWeb, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeSkypeWebJSON(w, http.StatusOK, map[string]any{
		"skypetoken": token,
		"expiresIn":  86400,
	})
}

func (s *Server) handleSkypeWebUsers(w http.ResponseWriter, r *http.Request) {
	user, ok := s.skypeWebUser(r)
	if !ok {
		writeSkypeWebError(w, http.StatusUnauthorized, "A valid Skype token is required")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/users/self/contacts/") {
		s.handleSkypeWebContactMutation(w, r, user)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/users/self/profile" {
		mood, avatarURL := s.skypeWebProfileDetails(r, user.Email)
		writeSkypeWebJSON(w, http.StatusOK, skypeWebProfileJSON(user.Email, user.DisplayName, mood, avatarURL))
		return
	}
	if strings.HasPrefix(r.URL.Path, "/users/") && strings.HasSuffix(r.URL.Path, "/profile/public") {
		entity := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/users/"), "/profile/public")
		target, err := s.resolveSkypeWebUser(entity)
		if err != nil {
			writeSkypeWebError(w, http.StatusNotFound, "User not found")
			return
		}
		mood, avatarURL := s.skypeWebProfileDetails(r, target.Email)
		writeSkypeWebJSON(w, http.StatusOK, skypeWebProfileJSON(target.Email, target.DisplayName, mood, avatarURL))
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleSkypeWebContactMutation(w http.ResponseWriter, r *http.Request, user *User) {
	rest := strings.TrimPrefix(r.URL.Path, "/users/self/contacts/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	authRequest := parts[0] == "auth-request"
	entityIndex := 0
	if authRequest {
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		entityIndex = 1
	}
	if len(parts) <= entityIndex {
		http.NotFound(w, r)
		return
	}
	target, err := s.resolveSkypeWebUser(parts[entityIndex])
	if err != nil {
		writeSkypeWebError(w, http.StatusNotFound, "User not found")
		return
	}
	action := ""
	if len(parts) > entityIndex+1 {
		action = parts[entityIndex+1]
	}
	if authRequest {
		switch {
		case r.Method == http.MethodPut && action == "":
			if _, err := s.store.AddContact(user.Email, "FL", target.Email, target.DisplayName); err != nil && !errors.Is(err, ErrContactExists) {
				writeSkypeWebError(w, http.StatusBadRequest, "The contact request could not be sent")
				return
			}
		case r.Method == http.MethodPut && action == "accept":
			if _, err := s.store.AddContact(user.Email, "FL", target.Email, target.DisplayName); err != nil && !errors.Is(err, ErrContactExists) {
				writeSkypeWebError(w, http.StatusBadRequest, "The contact request could not be accepted")
				return
			}
		case r.Method == http.MethodPut && action == "decline":
			if _, err := s.store.ClearPendingMembership(user.Email, target.Email, false); err != nil {
				writeSkypeWebError(w, http.StatusNotFound, "Contact request not found")
				return
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeSkypeWebJSON(w, http.StatusOK, map[string]any{})
		return
	}
	if len(parts) != entityIndex+1 && action != "block" && action != "unblock" {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.Method == http.MethodDelete && action == "":
		if flags, err := s.store.ContactFlags(user.Email, target.Email); err == nil && flags.Forward {
			if _, err := s.store.RemoveContact(user.Email, "FL", target.Email); err != nil {
				writeSkypeWebError(w, http.StatusBadRequest, "The contact could not be removed")
				return
			}
		}
	case r.Method == http.MethodPut && action == "block":
		flags, _ := s.store.ContactFlags(user.Email, target.Email)
		if flags.Allow {
			if _, err := s.store.RemoveContact(user.Email, "AL", target.Email); err != nil {
				writeSkypeWebError(w, http.StatusBadRequest, "The contact could not be blocked")
				return
			}
		}
		if !flags.Block {
			if _, err := s.store.AddContact(user.Email, "BL", target.Email, target.DisplayName); err != nil && !errors.Is(err, ErrContactExists) {
				writeSkypeWebError(w, http.StatusBadRequest, "The contact could not be blocked")
				return
			}
		}
	case r.Method == http.MethodPut && action == "unblock":
		if flags, err := s.store.ContactFlags(user.Email, target.Email); err == nil && flags.Block {
			if _, err := s.store.RemoveContact(user.Email, "BL", target.Email); err != nil {
				writeSkypeWebError(w, http.StatusBadRequest, "The contact could not be unblocked")
				return
			}
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// Privacy mutations must fan the presence transition out to every
	// frontend: without it the Yahoo side keeps whatever stale state the
	// viewer had, because routine federated pushes skip them silently.
	if action == "block" || action == "unblock" {
		if allowed, err := s.store.AllowsContact(user.Email, target.Email); err == nil {
			s.hub.notifyPrivacyPresence(user.Email, target.Email, allowed)
		}
	}
	writeSkypeWebJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleSkypeWebContacts(w http.ResponseWriter, r *http.Request) {
	user, ok := s.skypeWebUser(r)
	if !ok {
		writeSkypeWebError(w, http.StatusUnauthorized, "A valid Skype token is required")
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/contacts/v2/users/") || !strings.HasSuffix(r.URL.Path, "/contacts") {
		http.NotFound(w, r)
		return
	}
	contacts, err := s.store.CombinedContacts(user.Email)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	items := make([]map[string]any, 0, len(contacts))
	for _, contact := range contacts {
		if !contact.Forward || contact.Deleted || contact.Block {
			continue
		}
		displayName := contact.DisplayName
		if displayName == "" {
			if target, err := s.store.GetUser(contact.Email); err == nil {
				displayName = target.DisplayName
			}
		}
		if displayName == "" {
			displayName = contact.Email
		}
		mood, avatarURL := s.skypeWebProfileDetails(r, contact.Email)
		items = append(items, map[string]any{
			"mri":          "8:" + msnp24LiveID(contact.Email),
			"display_name": displayName,
			"authorized":   true,
			"blocked":      false,
			"suggested":    false,
			"profile": map[string]any{
				"name": map[string]any{
					"first":   displayName,
					"surname": "",
				},
				"mood":       mood,
				"locations":  []any{},
				"avatar_url": avatarURL,
			},
		})
	}
	writeSkypeWebJSON(w, http.StatusOK, map[string]any{"contacts": items})
}
