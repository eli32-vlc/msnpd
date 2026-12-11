package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const passportAuthPrefix = "Passport1.4 "

func (s *Server) listenHTTPAuth(ctx context.Context) error {
	if s.cfg.HTTPAuthTLSCert == "" && !loopbackListener(s.cfg.HTTPAuthAddr) {
		return fmt.Errorf("HTTP auth listener %s is not loopback; configure http_auth_tls_cert and http_auth_tls_key", s.cfg.HTTPAuthAddr)
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.HTTPAuthAddr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/nexus-mock", s.handlePassportNexus)
	mux.HandleFunc("/rdr/pprdr.asp", s.handlePassportNexus)
	mux.HandleFunc("/login", s.handlePassportLogin)
	mux.HandleFunc("/NotRST.srf", s.handleNotRST)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		ln.Close()
	}()
	if s.cfg.HTTPAuthTLSCert != "" {
		err = server.ServeTLS(ln, s.cfg.HTTPAuthTLSCert, s.cfg.HTTPAuthTLSKey)
	} else {
		err = server.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

func loopbackListener(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Split(host, "%")[0])
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handlePassportNexus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header()["PassportURLs"] = []string{"DALogin=http://" + publicAddress(s.cfg.PublicHost, s.cfg.HTTPAuthAddr) + "/login"}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handlePassportLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	email, password, ok := parsePassportAuthorization(r.Header.Get("Authorization"))
	if !ok {
		passportAuthFailed(w)
		return
	}
	user, err := s.store.AuthenticatePassword(email, password)
	if err != nil {
		passportAuthFailed(w)
		return
	}
	token, err := s.store.CreateAuthToken(user.Email, 5*time.Minute)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Authentication-Info", passportAuthPrefix+"da-status=success,from-PP='"+token+"'")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleNotRST(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST")
	w.Header().Set("Access-Control-Expose-Headers", "X-Token")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Headers", "X-User, X-Password, Content-Type")
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	user, authErr := s.store.AuthenticatePassword(r.Header.Get("X-User"), r.Header.Get("X-Password"))
	if authErr == nil {
		token, err := s.store.CreateAuthToken(user.Email, 24*time.Hour)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Token", token)
	}
	w.WriteHeader(http.StatusOK)
}

func passportAuthFailed(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", passportAuthPrefix+"da-status=failed")
	w.WriteHeader(http.StatusUnauthorized)
}

func parsePassportAuthorization(header string) (string, string, bool) {
	if !strings.HasPrefix(header, passportAuthPrefix) {
		return "", "", false
	}
	values := make(map[string]string)
	for _, part := range strings.Split(strings.TrimPrefix(header, passportAuthPrefix), ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		decodedKey, err := url.QueryUnescape(strings.TrimSpace(key))
		if err != nil {
			continue
		}
		decodedValue, err := url.QueryUnescape(strings.Trim(strings.TrimSpace(value), "'"))
		if err != nil {
			continue
		}
		values[decodedKey] = decodedValue
	}
	email := NormalizeEmail(values["sign-in"])
	password := values["pwd"]
	return email, password, ValidEmail(email) && password != ""
}
