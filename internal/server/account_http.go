package server

import (
	"encoding/json"
	"errors"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	signupRateLimit       = 10
	signupRateWindow      = time.Hour
	signupAttemptMapLimit = 1024
	minimumPasswordLength = 6
	maximumPasswordLength = 128
)

type signupAttempt struct {
	count int
	reset time.Time
}

func accountPage(title, body string) []byte {
	return []byte(`<!doctype html><html><head><meta charset="utf-8"><title>` + html.EscapeString(title) + `</title><style>body{font-family:sans-serif;max-width:34em;margin:3em auto;line-height:1.45}label{display:block;margin-top:1em}input{width:100%;padding:.45em}button{margin-top:1em;padding:.5em 1em}.error{color:#9d0006}.success{color:#006100}</style></head><body><h1>` + html.EscapeString(title) + `</h1>` + body + `</body></html>`)
}

func writeAccountPage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(accountPage(title, body))
}

func signupForm(message, email, displayName string, errorMessage bool) string {
	class := "success"
	if errorMessage {
		class = "error"
	}
	return `<p class="` + class + `">` + html.EscapeString(message) + `</p><form method="post" action="/signup"><label>Email address <input required type="email" name="email" value="` + html.EscapeString(email) + `"></label><label>Display name <input required maxlength="128" name="display_name" value="` + html.EscapeString(displayName) + `"></label><label>Password <input required type="password" minlength="6" maxlength="128" name="password"></label><label>Confirm password <input required type="password" minlength="6" maxlength="128" name="confirm"></label><button type="submit">Create account</button></form>`
}

func accountProfileForm(message, email string, errorMessage bool) string {
	class := "success"
	if errorMessage {
		class = "error"
	}
	return `<p class="` + class + `">` + html.EscapeString(message) + `</p><form method="post" action="/account/profile"><label>Email address <input required type="email" name="email" value="` + html.EscapeString(email) + `"></label><label>Current password <input required type="password" name="current_password"></label><label>New password <input required type="password" minlength="6" maxlength="128" name="new_password"></label><label>Confirm new password <input required type="password" minlength="6" maxlength="128" name="confirm"></label><button type="submit">Change password</button></form>`
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) allowSignup(ip string, now time.Time) bool {
	s.signupMu.Lock()
	defer s.signupMu.Unlock()
	if len(s.signupAttempts) >= signupAttemptMapLimit {
		for address, attempt := range s.signupAttempts {
			if now.After(attempt.reset) {
				delete(s.signupAttempts, address)
			}
		}
		if len(s.signupAttempts) >= signupAttemptMapLimit {
			return false
		}
	}
	attempt := s.signupAttempts[ip]
	if now.After(attempt.reset) {
		attempt = signupAttempt{reset: now.Add(signupRateWindow)}
	}
	if attempt.count >= signupRateLimit {
		s.signupAttempts[ip] = attempt
		return false
	}
	attempt.count++
	s.signupAttempts[ip] = attempt
	return true
}

func validAccountPassword(password string) bool {
	return len(password) >= minimumPasswordLength && len(password) <= maximumPasswordLength
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.SignupEnabled {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeAccountPage(w, http.StatusOK, "Create a Messenger account", signupForm("Create an account for this Messenger server.", "", "", false))
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			writeAccountPage(w, http.StatusBadRequest, "Create a Messenger account", signupForm("The form could not be read.", "", "", true))
			return
		}
		email := NormalizeEmail(r.PostForm.Get("email"))
		displayName := strings.TrimSpace(r.PostForm.Get("display_name"))
		password := r.PostForm.Get("password")
		if !s.allowSignup(remoteIP(r), time.Now()) {
			writeAccountPage(w, http.StatusTooManyRequests, "Create a Messenger account", signupForm("Too many accounts were created from this network address. Try again later.", email, displayName, true))
			return
		}
		if !ValidEmail(email) {
			writeAccountPage(w, http.StatusBadRequest, "Create a Messenger account", signupForm("Enter a valid email address.", email, displayName, true))
			return
		}
		if displayName == "" || len(displayName) > 128 {
			writeAccountPage(w, http.StatusBadRequest, "Create a Messenger account", signupForm("Enter a display name up to 128 characters.", email, displayName, true))
			return
		}
		if password != r.PostForm.Get("confirm") {
			writeAccountPage(w, http.StatusBadRequest, "Create a Messenger account", signupForm("The passwords do not match.", email, displayName, true))
			return
		}
		if !validAccountPassword(password) {
			writeAccountPage(w, http.StatusBadRequest, "Create a Messenger account", signupForm("Passwords must be 6 to 128 characters.", email, displayName, true))
			return
		}
		if _, err := s.store.CreateUser(email, displayName, password); err != nil {
			if errors.Is(err, ErrUserExists) {
				writeAccountPage(w, http.StatusConflict, "Create a Messenger account", signupForm("That account already exists.", email, displayName, true))
				return
			}
			writeAccountPage(w, http.StatusInternalServerError, "Create a Messenger account", signupForm("The account could not be created.", email, displayName, true))
			return
		}
		writeAccountPage(w, http.StatusCreated, "Create a Messenger account", signupForm("Account created. You can now sign in with your Messenger client.", email, displayName, false))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAccountProfile(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeAccountPage(w, http.StatusOK, "Messenger account settings", accountProfileForm("Change your account password.", "", false))
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			writeAccountPage(w, http.StatusBadRequest, "Messenger account settings", accountProfileForm("The form could not be read.", "", true))
			return
		}
		email := NormalizeEmail(r.PostForm.Get("email"))
		newPassword := r.PostForm.Get("new_password")
		if newPassword != r.PostForm.Get("confirm") {
			writeAccountPage(w, http.StatusBadRequest, "Messenger account settings", accountProfileForm("The new passwords do not match.", email, true))
			return
		}
		if !validAccountPassword(newPassword) {
			writeAccountPage(w, http.StatusBadRequest, "Messenger account settings", accountProfileForm("Passwords must be 6 to 128 characters.", email, true))
			return
		}
		if err := s.store.UpdatePasswordWithCurrent(email, r.PostForm.Get("current_password"), newPassword); err != nil {
			if errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrUserNotFound) {
				writeAccountPage(w, http.StatusUnauthorized, "Messenger account settings", accountProfileForm("The email address or current password is incorrect.", email, true))
				return
			}
			writeAccountPage(w, http.StatusInternalServerError, "Messenger account settings", accountProfileForm("The password could not be changed.", email, true))
			return
		}
		writeAccountPage(w, http.StatusOK, "Messenger account settings", accountProfileForm("Password changed. Existing Passport tokens were revoked.", email, false))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleServicePlaceholder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if name == "" {
		name = "service"
	}
	writeAccountPage(w, http.StatusOK, "Messenger service", `<p>The `+html.EscapeString(name)+` web service is not provided by this server.</p><p><a href="/account/profile">Account settings</a></p>`)
}

func (s *Server) safeServiceRedirect(rawRU, rawRRU string) string {
	base := s.notificationHTTPBaseURL()
	if rawRRU != "" && strings.HasPrefix(rawRRU, "/") && !strings.HasPrefix(rawRRU, "//") {
		return base + rawRRU
	}
	if rawRU != "" {
		target, err := url.Parse(rawRU)
		origin, originErr := url.Parse(base)
		if err == nil && originErr == nil && target.IsAbs() && strings.EqualFold(target.Scheme, origin.Scheme) && strings.EqualFold(target.Host, origin.Host) {
			return target.String()
		}
	}
	return base + "/"
}

func passportTokenFromFields(values url.Values) string {
	for _, key := range []string{"token", "auth", "ticket"} {
		value := values.Get(key)
		if value == "" {
			continue
		}
		if nested, err := url.ParseQuery(value); err == nil {
			for _, nestedKey := range []string{"t", "token", "auth", "ticket"} {
				if token := passportTicket(nested.Get(nestedKey)); token != "" {
					return token
				}
			}
		}
		if token := passportTicket(value); token != "" {
			return token
		}
	}
	return ""
}

func (s *Server) authenticatedBrowserUser(values url.Values) bool {
	if token := passportTokenFromFields(values); token != "" {
		_, err := s.store.AuthenticateTokenIdentity(token, tokenDomainMessenger, tokenDomainWebProfile, tokenDomainContacts)
		return err == nil
	}
	email := values.Get("login")
	if email == "" {
		email = values.Get("email")
	}
	if email == "" {
		email = values.Get("user")
	}
	password := values.Get("passwd")
	if password == "" {
		password = values.Get("password")
	}
	if email == "" || password == "" {
		return false
	}
	_, err := s.store.AuthenticatePassword(email, password)
	return err == nil
}

func hiddenServiceFields(values url.Values) string {
	var out strings.Builder
	for _, key := range []string{"ru", "rru", "id", "lc"} {
		out.WriteString(`<input type="hidden" name="` + html.EscapeString(key) + `" value="` + html.EscapeString(values.Get(key)) + `">`)
	}
	return out.String()
}

func (s *Server) handleMD5Auth(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeAccountPage(w, http.StatusBadRequest, "Messenger sign in", `<p class="error">The sign-in form could not be read.</p>`)
		return
	}
	values := r.Form
	target := s.safeServiceRedirect(values.Get("ru"), values.Get("rru"))
	if r.Method == http.MethodPost && s.authenticatedBrowserUser(values) {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	message := "Sign in to continue to the Messenger service."
	if r.Method == http.MethodPost {
		message = "The email address or password is incorrect."
	}
	body := `<p>` + html.EscapeString(message) + `</p><form method="post" action="/ppsecure/md5auth.srf">` + hiddenServiceFields(values) + `<label>Email address <input required type="email" name="login"></label><label>Password <input required type="password" name="passwd"></label><button type="submit">Sign in</button></form>`
	writeAccountPage(w, http.StatusOK, "Messenger sign in", body)
}

func (s *Server) handleSHA1Auth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeAccountPage(w, http.StatusBadRequest, "Messenger sign in", `<p class="error">The sign-in form could not be read.</p>`)
		return
	}
	values := r.PostForm
	if token := values.Get("token"); token != "" {
		if nested, err := url.ParseQuery(token); err == nil {
			for _, key := range []string{"ru", "rru"} {
				if nested.Get(key) != "" {
					values.Set(key, nested.Get(key))
				}
			}
		}
	}
	if !s.authenticatedBrowserUser(values) {
		writeAccountPage(w, http.StatusUnauthorized, "Messenger sign in", `<p class="error">The supplied Passport token is invalid or expired.</p>`)
		return
	}
	http.Redirect(w, r, s.safeServiceRedirect(values.Get("ru"), values.Get("rru")), http.StatusFound)
}

func signupURL(base string) string {
	return base + "/signup"
}

func accountProfileURL(base string) string {
	return base + "/account/profile"
}

func passportNexusURLs(base, loginHost string, signupEnabled bool) string {
	values := "DARealm=Passport.Net,DALogin=" + loginHost + "/login2.srf,"
	if signupEnabled {
		values += "DAReg=" + signupURL(base) + ","
	}
	return values + "Properties=" + accountProfileURL(base) + ",ConfigVersion=15"
}

func passportWebLoginForm(message, email string, failed bool, values url.Values) string {
	class := "success"
	if failed {
		class = "error"
	}
	var hidden strings.Builder
	for _, key := range []string{"wa", "wreply", "wctx", "wp", "id", "uaid", "mkt", "lc", "client_id", "scope", "response_type", "redirect_uri", "state", "locale", "PPFT"} {
		if value := values.Get(key); value != "" {
			hidden.WriteString(`<input type="hidden" name="` + html.EscapeString(key) + `" value="` + html.EscapeString(value) + `">`)
		}
	}
	return `<p class="` + class + `">` + html.EscapeString(message) + `</p><form method="post" action="/ppsecure/post.srf">` + hidden.String() + `<label>Email address <input required type="text" name="loginfmt" autocomplete="username" value="` + html.EscapeString(email) + `"></label><label>Password <input required type="password" name="passwd" autocomplete="current-password"></label><button type="submit">Sign in</button></form>`
}

func passportCookieDomain(host string) string {
	host = strings.ToLower(strings.Split(host, ":")[0])
	for _, domain := range []string{"live.com", "passport.com", "msn.com", "hotmail.com"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return "." + domain
		}
	}
	return ""
}

func setPassportCookie(w http.ResponseWriter, r *http.Request, name, token string, expires time.Time) {
	value := token
	if token != "" {
		value = url.QueryEscape("t=" + token + "&p=")
	}
	cookie := &http.Cookie{Name: name, Value: value, Path: "/", Expires: expires, HttpOnly: true}
	if domain := passportCookieDomain(r.Host); domain != "" {
		cookie.Domain = domain
	}
	http.SetCookie(w, cookie)
}

func allowedPassportWReply(raw string, configuredBase string) string {
	if raw == "" {
		return ""
	}
	target, err := url.Parse(raw)
	if err != nil || !target.IsAbs() || (target.Scheme != "https" && target.Scheme != "http") || target.User != nil {
		return ""
	}
	host := strings.ToLower(target.Hostname())
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return target.String()
	}
	if host == "localhost" {
		return target.String()
	}
	for _, domain := range []string{"live.com", "passport.com", "msn.com", "hotmail.com", "passport.net"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return target.String()
		}
	}
	if base, err := url.Parse(configuredBase); err == nil && strings.EqualFold(host, base.Hostname()) {
		return target.String()
	}
	return ""
}

func passportWebSigninSuccessHTML(action, token, wctx string) []byte {
	inputs := `<input type="hidden" name="wa" value="wsignin1.0"><input type="hidden" name="t" value="` + html.EscapeString(token) + `">`
	if wctx != "" {
		inputs += `<input type="hidden" name="wctx" value="` + html.EscapeString(wctx) + `">`
	}
	return []byte(`<!doctype html><html><head><meta charset="utf-8"><title>Continue</title><script>function DoSubmit(){document.fmHF.submit();}</script></head><body onload="DoSubmit()"><form name="fmHF" method="post" action="` + html.EscapeString(action) + `">` + inputs + `<noscript><button type="submit">Continue</button></noscript></form></body></html>`)
}

func validOAuthScope(scope string) bool {
	if len(scope) == 0 || len(scope) > 512 {
		return false
	}
	return strings.IndexFunc(scope, func(r rune) bool {
		return r <= 0x20 || r == 0x7f
	}) < 0
}

func allowedOAuthRedirect(raw, configuredBase string) bool {
	target, err := url.Parse(raw)
	if err != nil || !target.IsAbs() || target.User != nil || target.Fragment != "" || (target.Scheme != "https" && target.Scheme != "http") {
		return false
	}
	host := strings.ToLower(target.Hostname())
	if host == "login.live.com" && target.EscapedPath() == "/oauth20_desktop.srf" {
		return true
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	if base, err := url.Parse(configuredBase); err == nil && strings.EqualFold(host, base.Hostname()) {
		return true
	}
	return false
}

func (s *Server) passportCookieUser(r *http.Request) (*User, error) {
	cookie, err := r.Cookie("MSPAuth")
	if err != nil {
		return nil, err
	}
	token := passportTicket(unescapeCookieValue(cookie.Value))
	return s.store.AuthenticateTokenIdentity(token, tokenDomainMessenger)
}

func (s *Server) createOAuthTokens(user *User, scope string) (accessToken, refreshToken string, err error) {
	accessToken, err = s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, scope, "")
	if err != nil {
		return "", "", err
	}
	refreshToken, err = s.store.CreateAuthTokenWithSecret(user.Email, 30*24*time.Hour, tokenDomainOAuthRefresh+":"+scope, "")
	if err != nil {
		return "", "", err
	}
	return accessToken, refreshToken, nil
}

func oauthResponseValues(user *User, scope, accessToken, refreshToken, state string) url.Values {
	values := make(url.Values)
	values.Set("access_token", accessToken)
	values.Set("token_type", "bearer")
	values.Set("expires_in", "86400")
	values.Set("scope", scope)
	values.Set("refresh_token", refreshToken)
	values.Set("user_id", strconv.FormatInt(user.ID, 16))
	if state != "" {
		values.Set("state", state)
	}
	return values
}

func (s *Server) redirectOAuthAuthorize(w http.ResponseWriter, redirectURI string, user *User, scope, state string) bool {
	accessToken, refreshToken, err := s.createOAuthTokens(user, scope)
	if err != nil {
		return false
	}
	w.Header().Set("Location", redirectURI+"#"+oauthResponseValues(user, scope, accessToken, refreshToken, state).Encode())
	w.WriteHeader(http.StatusFound)
	return true
}

func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	values := r.URL.Query()
	scope := values.Get("scope")
	redirectURI := values.Get("redirect_uri")
	if values.Get("client_id") == "" || values.Get("response_type") != "token" || !validOAuthScope(scope) || !allowedOAuthRedirect(redirectURI, s.notificationHTTPBaseURL()) {
		writeAccountPage(w, http.StatusBadRequest, "Sign in", `<p class="error">The OAuth sign-in request is invalid.</p>`)
		return
	}
	user, err := s.passportCookieUser(r)
	if err != nil {
		formValues := make(url.Values, len(values))
		for key, value := range values {
			formValues[key] = append([]string(nil), value...)
		}
		if ppft, tokenErr := randomToken(); tokenErr == nil {
			formValues.Set("PPFT", ppft)
			cookie := &http.Cookie{Name: "MSPOK", Value: ppft, Path: "/", HttpOnly: true}
			if domain := passportCookieDomain(r.Host); domain != "" {
				cookie.Domain = domain
			}
			http.SetCookie(w, cookie)
		}
		writeAccountPage(w, http.StatusOK, "Sign in", passportWebLoginForm("Sign in with your Messenger account.", "", false, formValues))
		return
	}
	if !s.redirectOAuthAuthorize(w, redirectURI, user, scope, values.Get("state")) {
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func (s *Server) handleOAuthDesktop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeAccountPage(w, http.StatusOK, "Sign in complete", `<p class="success">Sign-in is complete. You can return to the application.</p>`)
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	scope := r.PostForm.Get("scope")
	if r.PostForm.Get("grant_type") != "refresh_token" || !validOAuthScope(scope) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// The refresh token is bound to the audience it was issued for; a token
	// granted for one service cannot mint access tokens for another.
	user, err := s.store.AuthenticateTokenIdentity(r.PostForm.Get("refresh_token"), tokenDomainOAuthRefresh+":"+scope)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	accessToken, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, scope, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	values := oauthResponseValues(user, scope, accessToken, r.PostForm.Get("refresh_token"), "")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	response := make(map[string]string, len(values))
	for key, value := range values {
		response[key] = value[0]
	}
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) handlePassportWebLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeAccountPage(w, http.StatusBadRequest, "Sign in", `<p class="error">The sign-in form could not be read.</p>`)
		return
	}
	if r.Method == http.MethodGet {
		writeAccountPage(w, http.StatusOK, "Sign in", passportWebLoginForm("Sign in with your Messenger account.", "", false, r.URL.Query()))
		return
	}
	values := r.PostForm
	email := values.Get("loginfmt")
	if email == "" {
		email = values.Get("login")
	}
	if email == "" {
		email = values.Get("email")
	}
	email = NormalizeEmail(email)
	password := values.Get("passwd")
	if password == "" {
		password = values.Get("password")
	}
	user, err := s.store.AuthenticatePassword(email, password)
	if err != nil {
		writeAccountPage(w, http.StatusUnauthorized, "Sign in", passportWebLoginForm("The email address or password is incorrect.", email, true, values))
		return
	}
	expiry := time.Now().Add(24 * time.Hour)
	messengerToken, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainMessenger, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	profileToken, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainWebProfile, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	rpstToken, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainRPST, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	setPassportCookie(w, r, "MSPAuth", messengerToken, expiry)
	setPassportCookie(w, r, "MSPProf", profileToken, expiry)
	setPassportCookie(w, r, "MSPSec", messengerToken, expiry)
	setPassportCookie(w, r, "WLSSC", messengerToken, expiry)
	setPassportCookie(w, r, "RPSTAuth", rpstToken, expiry)
	responseType := passportWebLoginValue(r, values, "response_type")
	redirectURI := passportWebLoginValue(r, values, "redirect_uri")
	if responseType == "token" && redirectURI != "" {
		scope := passportWebLoginValue(r, values, "scope")
		if !validOAuthScope(scope) || !allowedOAuthRedirect(redirectURI, s.notificationHTTPBaseURL()) {
			writeAccountPage(w, http.StatusBadRequest, "Sign in", `<p class="error">The OAuth sign-in request is invalid.</p>`)
			return
		}
		if !s.redirectOAuthAuthorize(w, redirectURI, user, scope, passportWebLoginValue(r, values, "state")) {
			w.WriteHeader(http.StatusInternalServerError)
		}
		return
	}
	if target := allowedPassportWReply(passportWebLoginValue(r, values, "wreply"), s.notificationHTTPBaseURL()); target != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(passportWebSigninSuccessHTML(target, messengerToken, passportWebLoginValue(r, values, "wctx")))
		return
	}
	writeAccountPage(w, http.StatusOK, "Sign in", `<p class="success">Signed in as `+html.EscapeString(user.Email)+`.</p>`)
}

func passportWebLoginValue(r *http.Request, values url.Values, key string) string {
	if value := values.Get(key); value != "" {
		return value
	}
	return r.URL.Query().Get(key)
}

func (s *Server) handleInlineSignup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.cfg.SignupEnabled {
		writeAccountPage(w, http.StatusOK, "Create a Microsoft account", `<p>Account registration is disabled on this Messenger server.</p>`)
		return
	}
	writeAccountPage(w, http.StatusOK, "Create a Microsoft account", signupForm("Create an account for this Messenger server.", "", "", false))
}
