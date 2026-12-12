package server

import (
	"strings"
)

const maxUUXPayloadBytes = 16 * 1024

const shieldsConfig = `<?xml version="1.0" encoding="utf-8" ?><config><shield><cli maj="7" min="0" minbld="0" maxbld="9999" deny=" " /></shield><block></block></config>`

func (n *notificationSession) handleUUX(trid string, payload []byte) bool {
	if len(payload) > maxUUXPayloadBytes {
		return false
	}
	trimmed := strings.TrimSpace(string(payload))
	legacyData := (strings.HasPrefix(trimmed, "<Data>") || strings.HasPrefix(trimmed, "<Data ")) && strings.HasSuffix(trimmed, "</Data>")
	rootName := ""
	var root *xmlNode
	if legacyData {
		rootName = "Data"
	} else {
		var err error
		root, err = parseXMLTree(payload)
		if err != nil || root == nil {
			return false
		}
		rootName = root.name
	}
	switch rootName {
	case "Data":
		if !legacyData {
			return false
		}
		if root, err := parseXMLTree(payload); err == nil {
			if psmNode := xmlChild(root, "PSM"); psmNode != nil {
				psm := xmlText(psmNode)
				if len(psm) > maxUUXPayloadBytes {
					return false
				}
				if err := n.server.store.UpdateStorageProfile(n.user.Email, nil, &psm); err != nil {
					return false
				}
			}
		}
		incomingFields := userDataPayloadFields(payload)
		mergedFields := userDataPayloadFields(n.server.hub.userUUXPayload(n.user.Email))
		for field, value := range incomingFields {
			mergedFields[field] = value
		}
		n.server.hub.setUserUUX(n.user.Email, renderUserDataPayload(mergedFields))
	case "EndpointData":
		if n.dialect < 16 {
			return false
		}
		capabilities := xmlText(xmlChild(root, "Capabilities"))
		if !validCapabilities(capabilities) {
			return false
		}
		n.setEndpointCapabilities(capabilities)
	case "PrivateEndpointData":
		if n.dialect < 16 {
			return false
		}
		nameNode := xmlChild(root, "EpName")
		idleNode := xmlChild(root, "Idle")
		clientTypeNode := xmlChild(root, "ClientType")
		stateNode := xmlChild(root, "State")
		idle := false
		if idleNode != nil {
			switch xmlText(idleNode) {
			case "true":
				idle = true
			case "false":
			default:
				return false
			}
		}
		state := xmlText(stateNode)
		if stateNode != nil && !validStatuses[state] {
			return false
		}
		n.setPrivateEndpointData(
			xmlText(nameNode), nameNode != nil,
			idle, idleNode != nil,
			xmlText(clientTypeNode), clientTypeNode != nil,
			state, stateNode != nil,
		)
	default:
		return false
	}
	n.send("UUX", trid, "0")
	n.server.hub.broadcastUUX(n.user.Email)
	return true
}

func (n *notificationSession) handleSBP(trid string, args []string) {
	contactEmail, err := n.contactEmailForWire(strings.TrimPrefix(args[0], "C="), true)
	if err != nil {
		n.send("216", trid)
		return
	}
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
	} else {
		switch key {
		case "PHM":
			if len(value) > 95 {
				n.send("715", trid)
				return
			}
		case "MOB", "WWE", "HSB":
			if value != "" && value != "Y" && value != "N" {
				n.send("715", trid)
				return
			}
		case "MNI":
			if value != "" && !ValidEmail(NormalizeEmail(value)) {
				n.send("715", trid)
				return
			}
		}
		if err := n.server.store.SetContactProperty(n.user.Email, contactEmail, key, value); err != nil {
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
