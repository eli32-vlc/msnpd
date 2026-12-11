package server

import (
	"strings"
)

const maxUUXPayloadBytes = 16 * 1024

const shieldsConfig = `<?xml version="1.0" encoding="utf-8" ?><config><shield><cli maj="7" min="0" minbld="0" maxbld="9999" deny=" " /></shield><block></block></config>`

func (n *notificationSession) setUUX(payload []byte) {
	n.statusMu.Lock()
	n.uux = append([]byte(nil), payload...)
	n.uuxPending = true
	n.statusMu.Unlock()
}

func (n *notificationSession) consumePendingUUX() []byte {
	n.statusMu.Lock()
	defer n.statusMu.Unlock()
	if !n.uuxPending {
		return nil
	}
	n.uuxPending = false
	return append([]byte(nil), n.uux...)
}

func (n *notificationSession) uuxPayload() []byte {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	return append([]byte(nil), n.uux...)
}

func (n *notificationSession) handleUUX(trid string, payload []byte) bool {
	if len(payload) > maxUUXPayloadBytes {
		return false
	}
	trimmed := strings.TrimSpace(string(payload))
	if !(strings.HasPrefix(trimmed, "<Data>") || strings.HasPrefix(trimmed, "<Data ")) || !strings.HasSuffix(trimmed, "</Data>") {
		return false
	}
	n.setUUX(payload)
	n.send("UUX", trid, "0")
	if visibleStatus(n.currentStatus()) {
		n.consumePendingUUX()
		n.server.hub.broadcastUUX(n.user.Email)
	}
	return true
}

func (n *notificationSession) handleSBP(trid string, args []string) {
	contactEmail := NormalizeEmail(strings.TrimPrefix(args[0], "C="))
	key := strings.ToUpper(args[1])
	value := args[2]
	valid := map[string]bool{"MFN": true, "MOB": true, "WWE": true, "PHM": true, "HSB": true, "MNI": true}
	if !valid[key] || (!ValidEmail(contactEmail) && !ValidTelephoneAddress(contactEmail)) {
		n.send("715", trid)
		return
	}
	flags, err := n.server.store.ContactFlags(n.user.Email, contactEmail)
	if err != nil || !flags.Forward {
		n.send("216", trid)
		return
	}
	if key == "MFN" {
		if encodedWireLength(value) > 387 {
			n.send("715", trid)
			return
		}
		displayName := value
		if displayName == "" {
			displayName = contactEmail
		}
		if _, err := n.server.store.RenameContact(n.user.Email, contactEmail, displayName); err != nil {
			n.send("216", trid)
			return
		}
	}
	response := append([]string{trid}, args...)
	n.send("SBP", response...)
}

func (n *notificationSession) handleLKP(trid, mobileAddress string) {
	mobileAddress = NormalizeEmail(mobileAddress)
	if !ValidTelephoneAddress(mobileAddress) {
		n.send("232", trid)
		return
	}
	n.send("LKP", trid, mobileAddress)
}
