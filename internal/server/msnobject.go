package server

import (
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"time"
)

func userTileObjectReference(email string, data []byte) string {
	sha1d := base64.StdEncoding.EncodeToString(sha1sum(data))
	location := "usertile.dat"
	checksumInput := "Creator" + email + "Size" + fmt.Sprint(len(data)) + "Type3Location" + location + "FriendlyAAA=SHA1D" + sha1d
	sha1c := base64.StdEncoding.EncodeToString(sha1sum([]byte(checksumInput)))
	plain := `<msnobj Creator="` + xmlEscape(email) + `" Size="` + fmt.Sprint(len(data)) + `" Type="3" Location="` + location + `" Friendly="AAA=" SHA1D="` + sha1d + `" SHA1C="` + sha1c + `" />`
	return plain
}

func sha1sum(data []byte) []byte {
	sum := sha1.Sum(data)
	return sum[:]
}

type userTileObjectCacheEntry struct {
	updatedAt time.Time
	size      int
	context   string
}

func (h *hub) userTileObjectReference(email string) string {
	email = NormalizeEmail(email)
	summary, err := h.store.UserTileSummary(email)
	if err != nil || summary == nil {
		return ""
	}
	h.tileObjectMu.RLock()
	cached, ok := h.tileObjects[email]
	h.tileObjectMu.RUnlock()
	if ok && cached.updatedAt.Equal(summary.UpdatedAt) && cached.size == summary.StaticSize {
		return cached.context
	}
	tile, err := h.store.UserTile(email)
	if err != nil || tile == nil || len(tile.StaticData) == 0 {
		return ""
	}
	context := userTileObjectReference(email, tile.StaticData)
	h.tileObjectMu.Lock()
	h.tileObjects[email] = userTileObjectCacheEntry{updatedAt: summary.UpdatedAt, size: summary.StaticSize, context: context}
	h.tileObjectMu.Unlock()
	return context
}

func (h *hub) presenceObjectReference(observed *notificationSession) string {
	if observed == nil || observed.user == nil {
		return ""
	}
	_, _, observedMSNObj := observed.presenceDetails()
	if observedMSNObj != "" || observed.presenceObjectSet() {
		return observedMSNObj
	}
	return h.userTileObjectReference(observed.user.Email)
}
