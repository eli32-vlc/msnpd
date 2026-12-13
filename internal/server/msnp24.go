package server

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

type msnp24Header struct {
	name  string
	value string
}

func msnp24Payload(headers []msnp24Header, body string) []byte {
	var out strings.Builder
	for _, header := range headers {
		out.WriteString(header.name)
		out.WriteString(": ")
		out.WriteString(header.value)
		out.WriteString("\r\n")
	}
	out.WriteString("\r\n")
	out.WriteString(body)
	return []byte(out.String())
}

func msnp24XMLBody(payload []byte) []byte {
	payload = bytes.TrimPrefix(payload, []byte("\r\n"))
	payload = bytes.TrimPrefix(payload, []byte("\n"))
	return payload
}

func msnp24XMLRoot(payload []byte) (*xmlNode, bool) {
	root, err := parseXMLTree(msnp24XMLBody(payload))
	return root, err == nil && root != nil
}

func (n *notificationSession) handleCNT(trid string, args []string, payload []byte) bool {
	if n.dialect != 0 || n.user != nil || len(args) != 1 || args[0] != "CON" {
		return false
	}
	root, ok := msnp24XMLRoot(payload)
	if !ok || root.name != "connect" || xmlText(xmlChild(root, "ver")) == "" || xmlChild(root, "agent") == nil {
		return false
	}
	version := xmlText(xmlChild(root, "ver"))
	versionNumber, err := strconv.Atoi(version)
	if err != nil || versionNumber < 1 {
		return false
	}
	n.dialect = 24
	n.msnp24Version = versionNumber
	response := `<connect-response><ver>` + xmlEscape(version) + `</ver><qostest>false</qostest>`
	if version != "1" {
		response += `<nonce>` + randomUUID() + `</nonce>`
	}
	response += `</connect-response>`
	return n.sendPayload("CNT", []string{trid, "CON"}, msnp24Payload(nil, response)) == nil
}

func (n *notificationSession) handleATH(trid string, args []string, payload []byte) bool {
	if n.dialect != 24 || n.user != nil || len(args) != 1 || args[0] != `CON\USER` {
		return false
	}
	if len(payload) == 0 {
		if n.msnp24Version != 1 {
			return false
		}
	} else {
		root, ok := msnp24XMLRoot(payload)
		if !ok || root.name != "user" {
			return false
		}
	}
	user, token, err := n.authenticateGatewayWeb()
	if err != nil {
		_ = n.sendPayload("911", []string{trid, "CON", "23"}, msnp24Payload(nil, "Authentication failed"))
		return false
	}
	n.pendingEmail = user.Email
	n.authToken = token
	response := `<auth-response><new-thread-allowed>false</new-thread-allowed><p2p-migration-allowed>false</p2p-migration-allowed></auth-response>`
	return n.sendPayload("ATH", []string{trid, "CON"}, msnp24Payload(nil, response)) == nil
}

func (n *notificationSession) handleBND(trid string, args []string, payload []byte) bool {
	if n.dialect != 24 || n.registered || n.pendingEmail == "" || len(args) != 1 || args[0] != `CON\MSGR` {
		return false
	}
	root, ok := msnp24XMLRoot(payload)
	if !ok || root.name != "msgr" || xmlText(xmlChild(root, "ver")) == "" {
		return false
	}
	machineGUID, ok := normalizeMachineGUID(xmlText(xmlFind(root, "epid")))
	if !ok {
		return false
	}
	n.machineGUID = machineGUID
	user, err := n.server.store.GetUser(n.pendingEmail)
	if err != nil || !n.registerAuthenticatedUser(user) {
		return false
	}
	now := time.Now().UTC().Unix()
	expiry := time.Now().UTC().Add(24 * time.Hour).Unix()
	registration, err := randomTokenBytes(32)
	if err != nil {
		return false
	}
	rawRegistration, err := hex.DecodeString(registration)
	if err != nil {
		return false
	}
	registration = base64.StdEncoding.EncodeToString(rawRegistration)
	contextValue, err := randomTokenBytes(8)
	if err != nil {
		return false
	}
	nowText := strconv.FormatInt(now, 10)
	headers := []msnp24Header{
		{name: "UtcTime", value: nowText},
		{name: "Set-Registration", value: registration},
		{name: "Registration-Token-Expiry", value: strconv.FormatInt(expiry, 10)},
		{name: "Context", value: contextValue},
	}
	body := `<msgr-response><ver>2</ver><utctime>` + nowText + `</utctime><nonce>` + randomUUID() + `</nonce><sample-window>0</sample-window></msgr-response>`
	return n.sendPayload("BND", []string{trid, "CON"}, msnp24Payload(headers, body)) == nil
}
