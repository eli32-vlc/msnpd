package server

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Yahoo Messenger HTTP file-transfer fallback. When a direct peer-to-peer
// transfer is impossible, official clients POST a truncated YMSG FileTransfer
// packet to /notifyft with the file bytes appended after key 29; the server
// stores the file and notifies the recipient with a download URL in key 20.

const ymsgFTMaxSize = 1 << 20 // matches the historic HTTP transfer server's effective limit

func (s *Server) ymsgFileStoreDir() string {
	dir := filepath.Dir(s.cfg.DatabasePath)
	if dir == "" || dir == "." {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "ymsg-files")
}

func (s *Server) ymsgPublicBaseURL() string {
	if raw := strings.TrimSpace(s.cfg.HTTPAuthPublicURL); raw != "" {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			scheme := u.Scheme
			if scheme == "" {
				scheme = "http"
			}
			return scheme + "://" + u.Host
		}
	}
	host := s.cfg.PublicHost
	if host == "" {
		host = "127.0.0.1"
	}
	if _, port, err := net.SplitHostPort(s.cfg.HTTPAuthAddr); err == nil && port != "" && port != "80" {
		if !strings.Contains(host, ":") {
			host = net.JoinHostPort(host, port)
		}
	}
	return "http://" + host
}

func parseYmsgCookieToken(cookieHeader, name string) string {
	for _, part := range strings.Split(cookieHeader, ";") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, name+"=") {
			continue
		}
		value := strings.TrimPrefix(part, name+"=")
		// The T cookie carries the token in its z= field.
		for _, field := range strings.Split(value, "&") {
			if strings.HasPrefix(field, "z=") {
				return strings.TrimPrefix(field, "z=")
			}
		}
		return ""
	}
	return ""
}

func (s *Server) handleYmsgFTNotify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	token := parseYmsgCookieToken(r.Header.Get("Cookie"), "T")
	if token == "" {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	user, err := s.store.AuthenticateTokenIdentity(token, tokenDomainYmsgCookie)
	if err != nil || user == nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, ymsgFTMaxSize+4096))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if len(body) < 20 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// Locate the empty key-29 marker by walking the key/value stream so a
	// length or message value containing the bytes "29" is never mistaken
	// for it. Keys sit at even positions in the separator-split token list.
	streamLoc := -1
	pos := 20
	tokenIndex := 0
	for pos+4 <= len(body) {
		sep := bytes.Index(body[pos:], ymsgSeparator)
		if sep < 0 {
			break
		}
		token := string(body[pos : pos+sep])
		if tokenIndex%2 == 0 && token == "29" {
			streamLoc = pos
			break
		}
		pos += sep + 2
		tokenIndex++
	}
	if streamLoc < 0 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	bodyBytes := []byte(body)
	stream := bodyBytes[streamLoc+4:]
	rawYmsg := bodyBytes[:streamLoc]
	if len(rawYmsg) < 20 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// Rebuild the length field so the packet parser accepts the truncated body.
	fixed := make([]byte, 0, len(rawYmsg))
	fixed = append(fixed, rawYmsg[0:8]...)
	payloadLen := make([]byte, 2)
	binary.BigEndian.PutUint16(payloadLen, uint16(len(rawYmsg)-20))
	fixed = append(fixed, payloadLen...)
	fixed = append(fixed, rawYmsg[10:]...)
	frame, _, ok := parseYmsgFrame(fixed)
	if !ok || frame.version > 16 || (frame.service != ymsgServiceFileTransfer && frame.service != ymsgServicePictureUpload) {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	kv := frame.kv
	senderID := yahooUsernameForEmail(user.Email)
	if senderID == "" {
		senderID = kv.get("0")
	}
	if frame.service == ymsgServicePictureUpload {
		// Display-picture upload: no recipient, keyed by the uploader. The
		// server stores the image, hosts it over HTTP and pushes the URL
		// back over the pager connection (pidgin yahoo_picture.c evidence).
		if len(stream) == 0 || len(stream) > ymsgFTMaxSize {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		url, storeErr := s.storeYmsgPicture(senderID, stream)
		if storeErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		s.pushYmsgPictureUploadResult(senderID, kv.get("27"), url, kv.get("38"))
		return
	}
	recipientID := kv.get("5")
	message := kv.get("14")
	filePathRaw := kv.get("27")
	fileLen, _ := strconv.Atoi(kv.get("28"))
	if recipientID == "" || filePathRaw == "" || fileLen != len(stream) || len(stream) > ymsgFTMaxSize {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if len(message) > 600 || len(filePathRaw) > 600 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	filename := filepath.Base(strings.ReplaceAll(filePathRaw, "\\", "/"))
	if filename == "" || filename == "." || filename == "/" {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	fileTokenBytes := make([]byte, 15)
	if _, err := rand.Read(fileTokenBytes); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	fileToken := fmt.Sprintf("%x", fileTokenBytes)
	dir := filepath.Join(s.ymsgFileStoreDir(), fileToken)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, filename), stream, 0o600); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	uploadTime := time.Now()
	urlPath := fmt.Sprintf("/storage/file/%s?%s", url.PathEscape(filename), fileToken)
	fullURL := s.ymsgPublicBaseURL() + urlPath
	expiry := strconv.FormatInt(uploadTime.Add(24*time.Hour).Unix(), 10)
	for _, target := range s.ymsg.lookup(recipientID) {
		notify := newYmsgKeyValues()
		notify.add("1", recipientID)
		notify.add("5", senderID)
		notify.add("4", recipientID)
		notify.add("14", message)
		notify.add("38", expiry)
		notify.add("20", fullURL)
		target.send(ymsgServiceFileTransfer, ymsgStatusBRB, target.sessID, notify)
	}
	// Confirm the upload to the sender's sessions.
	for _, sender := range s.ymsg.lookup(senderID) {
		confirm := newYmsgKeyValues()
		confirm.add("1", senderID)
		confirm.add("5", recipientID)
		confirm.add("4", senderID)
		confirm.add("14", message)
		sender.send(ymsgServiceFileTransfer, ymsgStatusNotAtDesk, sender.sessID, confirm)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleYmsgFileDownload(w http.ResponseWriter, r *http.Request) {
	filename := filepath.Base(strings.TrimPrefix(r.URL.Path, "/storage/file/"))
	token := ""
	for key := range r.URL.Query() {
		token = key
		break
	}
	if len(token) != 30 || strings.Trim(token, "0123456789abcdef") != "" {
		http.NotFound(w, r)
		return
	}
	dir := filepath.Join(s.ymsgFileStoreDir(), token)
	path := filepath.Join(dir, filename)
	info, err := os.Stat(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if time.Since(info.ModTime()) > 24*time.Hour {
		_ = os.RemoveAll(dir)
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		defer os.RemoveAll(dir)
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
