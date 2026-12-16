package server

// Yahoo display pictures ("buddy icons"), implemented from pidgin's
// yahoo_picture.c evidence:
//
//   - Upload: the client POSTs a PICTURE_UPLOAD (0xc2) packet to /notifyft
//     on the file-transfer host — same wire pattern as file transfer —
//     keys 1/0=id, 38=expire seconds, 28=size, 27=filename, then the 29
//     marker and the raw image bytes.
//   - The server answers over the pager connection with service 0xc2
//     carrying key 20=<url where the image is hosted>.
//   - The client broadcasts its checksum (service 0xbd, keys 1, 212, 192)
//     which the server redistributes to online contacts, and presence
//     frames carry key 192 so contacts know when to re-fetch.
//   - Peers exchange PICTURE (0xbe) packets: 13=1 requests info, 13=2
//     answers with 20=url and 192=checksum. These relay peer-to-peer.
//   - PICTURE_UPDATE (0xc1) / AVATAR_UPDATE (0xc7) with key 3=target
//     relay peer-to-peer.

import (
	"crypto/sha1"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func (s *Server) ymsgPictureStoreDir() string {
	return filepath.Join(filepath.Dir(s.ymsgFileStoreDir()), "ymsg-pictures")
}

// storeYmsgPicture writes the image bytes for a user and returns the public
// URL contacts can fetch it from. The file is keyed by the user rather than
// the content: a display picture is a current-only resource, so each account
// occupies exactly one file and re-uploads overwrite it in place — storage
// stays bounded by the number of accounts no matter how often users upload.
func (s *Server) storeYmsgPicture(yahooID string, data []byte) (string, error) {
	dir := s.ymsgPictureStoreDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	sum := sha1.Sum([]byte("ymsgpic\x00" + yahooID))
	name := fmt.Sprintf("%x", sum)
	// Write-then-rename: a direct write truncates the live file first, so a
	// failure mid-upload would leave the published URL serving a partial
	// image. The rename keeps the previous picture intact until the new
	// one is complete.
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return s.ymsgPublicBaseURL() + "/ymsgpic/" + name, nil
}

func (s *Server) handleYmsgPictureDownload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/ymsgpic/")
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Trim(name, "0123456789abcdef") != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(filepath.Join(s.ymsgPictureStoreDir(), name))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// Sniff the common formats; the era's clients accepted png/jpg/gif/bmp.
	contentType := "image/png"
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 {
		contentType = "image/jpeg"
	} else if len(data) >= 6 && string(data[:3]) == "GIF" {
		contentType = "image/gif"
	} else if len(data) >= 2 && string(data[:2]) == "BM" {
		contentType = "image/bmp"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleYmsgPictureUploadPager completes the upload flow: after a 0xc2
// upload is accepted over /notifyft, the server pushes the picture URL to
// the uploader's pager sessions.
func (s *Server) pushYmsgPictureUploadResult(yahooID, filename, url, expire string) {
	kv := newYmsgKeyValues()
	kv.add("5", yahooID)
	kv.add("20", url)
	if filename != "" {
		kv.add("27", filename)
	}
	if expire != "" {
		kv.add("38", expire)
	}
	for _, session := range s.ymsg.lookup(yahooID) {
		session.send(ymsgServicePictureUpload, ymsgStatusAvailable, session.sessID, kv)
	}
}

// distributeYmsgPictureChecksum redistributes a checksum broadcast (service
// 0xbd) to every online contact of the sender, as the original server did —
// clients send it exactly once.
func (s *Server) distributeYmsgPictureChecksum(sender *ymsgSession, kv *ymsgKeyValues) {
	if sender.user == nil {
		return
	}
	yahooID := yahooUsernameForEmail(sender.user.Email)
	if checksum := kv.get("192"); checksum != "" {
		s.ymsg.setPictureChecksum(yahooID, checksum)
	}
	out := newYmsgKeyValues()
	out.add("1", yahooID)
	if v := kv.get("212"); v != "" {
		out.add("212", v)
	}
	if v := kv.get("192"); v != "" {
		out.add("192", v)
	}
	for _, targetID := range s.ymsgContactOnlineIDs(sender.user.Email) {
		for _, target := range s.ymsg.lookup(targetID) {
			target.send(ymsgServicePictureChecksum, ymsgStatusAvailable, target.sessID, out)
		}
	}
}

// ymsgContactOnlineIDs returns the online Yahoo IDs of users who have
// email on their contact list or whom the user has on theirs.
func (s *Server) ymsgContactOnlineIDs(email string) []string {
	ids := make(map[string]bool)
	if contacts, err := s.store.Contacts(email, "FL"); err == nil {
		for _, contact := range contacts {
			if id := yahooUsernameForEmail(contact.Email); id != "" && s.ymsg.onlineIDs()[id] {
				ids[id] = true
			}
		}
	}
	if reverse, err := s.store.reverseContacts(email); err == nil {
		for _, contact := range reverse {
			if id := yahooUsernameForEmail(contact.Email); id != "" && s.ymsg.onlineIDs()[id] {
				ids[id] = true
			}
		}
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}

// relayYmsgAvatarUpdate forwards PICTURE_UPDATE / AVATAR_UPDATE packets,
// which are addressed with key 3 instead of the usual key 5.
func (s *ymsgSession) relayYmsgAvatarUpdate(service uint16, kv *ymsgKeyValues) {
	targetID := kv.get("3")
	if targetID == "" {
		targetID = kv.get("5")
	}
	if targetID == "" {
		return
	}
	for _, target := range s.state.lookup(targetID) {
		target.send(service, ymsgStatusBRB, target.sessID, kv)
	}
}
