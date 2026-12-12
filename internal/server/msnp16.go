package server

import (
	"strconv"
	"strings"
)

func normalizeMachineGUID(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
		value = value[1 : len(value)-1]
	} else if strings.ContainsAny(value, "{}") {
		return "", false
	}
	parts := strings.Split(value, "-")
	lengths := []int{8, 4, 4, 4, 12}
	if len(parts) != len(lengths) {
		return "", false
	}
	for i, part := range parts {
		if len(part) != lengths[i] {
			return "", false
		}
		for _, c := range part {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return "", false
			}
		}
	}
	return "{" + strings.ToLower(value) + "}", true
}

func validCapabilities(value string) bool {
	parts := strings.Split(value, ":")
	if len(parts) > 2 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return false
		}
	}
	return true
}

func normalizeCapabilities(value string) string {
	parts := strings.Split(value, ":")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return value
		}
		out = append(out, strconv.FormatUint(n, 10))
	}
	return strings.Join(out, ":")
}

func capabilitiesForDialect(value string, dialect int) string {
	if value == "" {
		value = "0"
	}
	base, ex, hasEx := strings.Cut(value, ":")
	if dialect >= 16 {
		if !hasEx {
			return base + ":0"
		}
		return base + ":" + ex
	}
	return base
}

type endpointDataSnapshot struct {
	machineGUID    string
	capabilities   string
	peCapabilities string
	peVersion      string
	peVersionSet   bool
	peType         string
	peTypeSet      bool
	name           string
	nameSet        bool
	idle           bool
	idleSet        bool
	clientType     string
	clientTypeSet  bool
	state          string
	stateSet       bool
}

func (n *notificationSession) setEndpointCapabilities(capabilities string) {
	n.statusMu.Lock()
	n.endpointCapabilities = normalizeCapabilities(capabilities)
	n.statusMu.Unlock()
}

func (n *notificationSession) setEndpointPEProperties(capabilities string, capabilitiesSet bool, version string, versionSet bool, endpointType string, endpointTypeSet bool) {
	n.statusMu.Lock()
	if capabilitiesSet {
		n.endpointPECapabilities = normalizeCapabilities(capabilities)
	}
	if versionSet {
		n.endpointPEVersion = version
		n.endpointPEVersionSet = true
	}
	if endpointTypeSet {
		n.endpointPEType = endpointType
		n.endpointPETypeSet = true
	}
	n.statusMu.Unlock()
}

func (n *notificationSession) setPrivateEndpointData(name string, nameSet bool, idle bool, idleSet bool, clientType string, clientTypeSet bool, state string, stateSet bool) {
	n.statusMu.Lock()
	n.endpointName = name
	n.endpointNameSet = nameSet
	n.endpointIdle = idle
	n.endpointIdleSet = idleSet
	n.endpointClientType = clientType
	n.endpointClientTypeSet = clientTypeSet
	n.endpointState = state
	n.endpointStateSet = stateSet
	n.statusMu.Unlock()
}

func (n *notificationSession) endpointSnapshot() endpointDataSnapshot {
	n.statusMu.RLock()
	defer n.statusMu.RUnlock()
	capabilities := n.endpointCapabilities
	if capabilities == "" {
		capabilities = n.capabilities
	}
	return endpointDataSnapshot{
		machineGUID:    n.machineGUID,
		capabilities:   capabilities,
		peCapabilities: n.endpointPECapabilities,
		peVersion:      n.endpointPEVersion,
		peVersionSet:   n.endpointPEVersionSet,
		peType:         n.endpointPEType,
		peTypeSet:      n.endpointPETypeSet,
		name:           n.endpointName,
		nameSet:        n.endpointNameSet,
		idle:           n.endpointIdle,
		idleSet:        n.endpointIdleSet,
		clientType:     n.endpointClientType,
		clientTypeSet:  n.endpointClientTypeSet,
		state:          n.endpointState,
		stateSet:       n.endpointStateSet,
	}
}

func mpopEnabled(dialect int, userEnabled bool) int {
	if dialect >= 16 && userEnabled {
		return 1
	}
	return 0
}

func (n *notificationSession) handleVAS(trid, target, networkIDValue, unknown string, payload []byte) bool {
	target = NormalizeEmail(target)
	if (!ValidEmail(target) && !ValidTelephoneAddress(target)) || unknown != "0" || string(payload) != "<x></x>" {
		return false
	}
	networkID, err := strconv.Atoi(networkIDValue)
	if err != nil || (networkID != 1 && networkID != 4) {
		return false
	}
	n.send("VAS", trid)
	return true
}

func splitEndpointAddress(value string) (email, machineGUID string, ok bool) {
	email, endpoint, hasEndpoint := strings.Cut(value, ";")
	email = NormalizeEmail(email)
	if email == "" || !ValidEmail(email) {
		return "", "", false
	}
	if !hasEndpoint {
		return email, "", true
	}
	machineGUID, ok = normalizeMachineGUID(endpoint)
	if !ok {
		return "", "", false
	}
	return email, machineGUID, true
}

func endpointAddress(email, machineGUID string) string {
	if machineGUID == "" {
		return email
	}
	return email + ";" + machineGUID
}
