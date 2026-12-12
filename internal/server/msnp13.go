package server

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const msnp13Policies = `<Policies>
	<Policy type="SHIELDS" checksum="D9705A71BA841CB38955822E048970C3"><config> <shield><cli maj="7" min="0" minbld="0" maxbld="9999" deny=" " /></shield> <block></block></config></Policy>
	<Policy type="ABCH" checksum="03DC55910A9CB79133F1576221A80346"><policy><set id="push" service="ABCH" priority="200">      <r id="pushstorage" threshold="180000" />    </set><set id="delaysup" service="ABCH" priority="150">  <r id="whatsnew" threshold="1800000" />  <r id="whatsnew_storage_ABCH_delay" timer="1800000" />  <r id="whatsnewt_link" threshold="900000" trigger="QueryActivities" /></set>  <c id="PROFILE_Rampup">100</c></policy></Policy>
	<Policy type="ERRORRESPONSETABLE" checksum="6127EEDCE860F45C1692896F5248AF6F"><Policy> <Feature type="3" name="P2P">  <Entry hr="0x81000398" action="3"/>  <Entry hr="0x82000020" action="3"/> </Feature> <Feature type="4">  <Entry hr="0x81000440" /> </Feature> <Feature type="6" name="TURN">  <Entry hr="0x8007274C" action="3" />  <Entry hr="0x82000020" action="3" />  <Entry hr="0x8007274A" action="3" /> </Feature></Policy></Policy>
	<Policy type="P2P" checksum="815D4F1FF8E39A85F1F97C4B16C45177"><ObjStr SndDly="1" /></Policy>
</Policies>`

const (
	mlForward = 1
	mlAllow   = 2
	mlBlock   = 4
	mlReverse = 8
	mlPending = 16
)

var errMembershipSyntax = errors.New("invalid membership list XML")

type membershipListXML struct {
	XMLName   xml.Name           `xml:"ml"`
	Initial   string             `xml:"l,attr"`
	Domains   []membershipDomain `xml:"d"`
	Telephone membershipDomain   `xml:"t"`
}

type membershipDomain struct {
	Name     string                 `xml:"n,attr"`
	Contacts []membershipContactXML `xml:"c"`
}

type membershipContactXML struct {
	Name      string                 `xml:"n,attr"`
	Lists     int                    `xml:"l,attr"`
	NetworkID string                 `xml:"t,attr"`
	Services  []membershipServiceXML `xml:"s"`
}

type membershipServiceXML struct {
	Name  string `xml:"n,attr"`
	Lists int    `xml:"l,attr"`
}

type membershipOperation struct {
	email       string
	bits        int
	telephone   bool
	networkID   int
	circleID    string
	service     bool
	serviceBits int
}

func parseMembershipPayload(payload []byte) ([]membershipOperation, string, error) {
	var document membershipListXML
	if err := xml.Unmarshal(payload, &document); err != nil {
		return nil, "", errMembershipSyntax
	}
	var operations []membershipOperation
	for _, domain := range document.Domains {
		if domain.Name == "" || len(domain.Contacts) == 0 {
			return nil, "", errors.New("241")
		}
		for _, contact := range domain.Contacts {
			if contact.Name == "" || (contact.Lists == 0 && len(contact.Services) == 0) {
				return nil, "", errors.New("241")
			}
			if contact.Lists&(mlReverse|mlPending) != 0 || contact.Lists&^(mlForward|mlAllow|mlBlock|mlReverse|mlPending) != 0 {
				return nil, "", errors.New("241")
			}
			serviceOnly := len(contact.Services) > 0
			serviceBits := 0
			if serviceOnly {
				for _, service := range contact.Services {
					if !validMembershipServiceName(service.Name) || service.Lists == 0 || service.Lists&^(mlForward|mlAllow|mlBlock) != 0 {
						return nil, "", errors.New("241")
					}
					if service.Name == "IM" {
						serviceBits |= service.Lists
					}
				}
			}
			networkID, err := strconv.Atoi(contact.NetworkID)
			if err != nil || !validMSNP13NetworkID(networkID) {
				return nil, "", errors.New("204")
			}
			if networkID == 9 {
				circleID, ok := circleIDFromGUID(contact.Name)
				if !ok && validCircleID(normalizeCircleID(contact.Name)) {
					circleID, ok = normalizeCircleID(contact.Name), true
				}
				if !strings.EqualFold(domain.Name, "live.com") || !ok {
					return nil, "", errors.New("933")
				}
				operations = append(operations, membershipOperation{bits: contact.Lists, networkID: networkID, circleID: circleID})
				continue
			}
			email := NormalizeEmail(contact.Name + "@" + domain.Name)
			if !ValidEmail(email) {
				return nil, "", errors.New("241")
			}
			operations = append(operations, membershipOperation{email: email, bits: contact.Lists, networkID: networkID, service: serviceOnly, serviceBits: serviceBits})
		}
	}
	for _, contact := range document.Telephone.Contacts {
		if contact.Name == "" || contact.Lists == 0 {
			return nil, "", errors.New("241")
		}
		if contact.Lists&(mlReverse|mlPending) != 0 || contact.Lists&^(mlForward|mlAllow|mlBlock|mlReverse|mlPending) != 0 {
			return nil, "", errors.New("241")
		}
		email := NormalizeEmail(contact.Name)
		if !ValidTelephoneAddress(email) {
			return nil, "", errors.New("241")
		}
		operations = append(operations, membershipOperation{email: email, bits: contact.Lists, telephone: true})
	}
	return operations, document.Initial, nil
}

func validMembershipServiceName(name string) bool {
	switch name {
	case "IM", "PE", "PD", "PF":
		return true
	default:
		return false
	}
}

func validMSNP13NetworkID(networkID int) bool {
	switch networkID {
	case 1, 2, 4, 8, 9, 16, 32:
		return true
	default:
		return false
	}
}

func (n *notificationSession) handleMembershipPayload(trid, command string, payload []byte) {
	operations, initial, err := parseMembershipPayload(payload)
	if err != nil {
		if errors.Is(err, errMembershipSyntax) {
			n.send("241", trid)
			return
		}
		n.send(err.Error(), trid)
		return
	}
	if allServiceMembershipOperations(operations) {
		for _, operation := range operations {
			if n.user == nil {
				n.send("241", trid)
				return
			}
			if !strings.EqualFold(operation.email, n.user.Email) {
				if _, err := n.server.store.ContactFlags(n.user.Email, operation.email); err != nil {
					n.send("241", trid)
					return
				}
			}
			if operation.serviceBits != 0 {
				n.updateServiceSubscription(operation.email, operation.serviceBits, command == "ADL")
			}
		}
		n.send(command, trid, "OK")
		if command == "ADL" && initial == "1" {
			n.server.hub.sendInitialPresence(n, trid)
		}
		return
	}
	if hasCircleMembershipOperation(operations) {
		n.handleCircleMembershipPayload(trid, command, operations)
		return
	}
	if command == "ADL" && initial == "1" {
		n.send("ADL", trid, "OK")
		return
	}
	if len(operations) == 0 {
		n.send("240", trid)
		return
	}
	if code := n.validateMembershipOperations(operations, command == "ADL"); code != "" {
		n.send(code, trid)
		return
	}
	failed := false
	for _, operation := range operations {
		if !n.applyMembershipOperation(trid, operation, command == "ADL") {
			failed = true
		}
	}
	if failed {
		n.send("500", trid)
		return
	}
	n.send(command, trid, "OK")
}

func allServiceMembershipOperations(operations []membershipOperation) bool {
	if len(operations) == 0 {
		return false
	}
	for _, operation := range operations {
		if !operation.service {
			return false
		}
	}
	return true
}

func hasCircleMembershipOperation(operations []membershipOperation) bool {
	for _, operation := range operations {
		if operation.networkID == 9 {
			return true
		}
	}
	return false
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (n *notificationSession) handleCircleMembershipPayload(trid, command string, operations []membershipOperation) {
	if len(operations) == 0 {
		n.send("240", trid)
		return
	}
	if !n.circleAuthenticated {
		n.send("933", trid)
		return
	}
	for _, operation := range operations {
		if operation.networkID != 9 || operation.circleID == "" {
			n.send("933", trid)
			return
		}
		if operation.bits&(mlAllow|mlBlock) == mlAllow|mlBlock {
			n.send("219", trid)
			return
		}
		membership, err := n.server.store.CircleMembership(operation.circleID, n.user.Email)
		if err != nil || membership.State != circleStateAccepted {
			n.send("933", trid)
			return
		}
	}
	failed := false
	joins := make([]string, 0, len(operations))
	leaves := make([]string, 0, len(operations))
	blocks := make([]string, 0, len(operations))
	unblocks := make([]string, 0, len(operations))
	for _, operation := range operations {
		membership, err := n.server.store.CircleMembership(operation.circleID, n.user.Email)
		if err != nil {
			failed = true
			continue
		}
		if command == "ADL" {
			if operation.bits&(mlForward|mlAllow) != 0 && operation.bits&mlBlock == 0 {
				if membership.Blocking {
					if err := n.server.store.SetCircleMembershipBlocking(operation.circleID, n.user.Email, false); err != nil {
						failed = true
						continue
					}
					unblocks = append(unblocks, operation.circleID)
				}
				joins = append(joins, operation.circleID)
			}
			if operation.bits&mlBlock != 0 {
				if err := n.server.store.SetCircleMembershipBlocking(operation.circleID, n.user.Email, true); err != nil {
					failed = true
					continue
				}
				if !membership.Blocking {
					blocks = append(blocks, operation.circleID)
				}
			}
			continue
		}
		if operation.bits&(mlForward|mlAllow) != 0 {
			leaves = append(leaves, operation.circleID)
		}
		if operation.bits&mlBlock != 0 && membership.Blocking {
			if err := n.server.store.SetCircleMembershipBlocking(operation.circleID, n.user.Email, false); err != nil {
				failed = true
				continue
			}
			unblocks = append(unblocks, operation.circleID)
		}
	}
	if failed {
		n.send("500", trid)
		return
	}
	n.send(command, trid, "OK")
	syncedUnblocks := make(map[string]bool)
	for _, circleID := range joins {
		hadUser := n.server.hub.circleHasUser(circleID, n.user.Email)
		n.server.hub.joinCircle(circleID, n)
		if containsString(unblocks, circleID) {
			if hadUser {
				n.server.hub.broadcastCirclePresence(circleID, n.user.Email)
				n.server.hub.broadcastCircleRoster(circleID)
			}
			syncedUnblocks[circleID] = true
		}
	}
	for _, circleID := range leaves {
		n.server.hub.leaveCircle(circleID, n)
	}
	for _, circleID := range unblocks {
		if syncedUnblocks[circleID] || !n.server.hub.circleHasUser(circleID, n.user.Email) {
			continue
		}
		n.server.hub.broadcastCirclePresence(circleID, n.user.Email)
		n.server.hub.broadcastCircleRoster(circleID)
	}
	for _, circleID := range blocks {
		n.server.hub.broadcastCircleBlocked(circleID, n.user.Email)
		n.server.hub.broadcastCircleRoster(circleID)
	}
}

func (n *notificationSession) validateMembershipOperations(operations []membershipOperation, adding bool) string {
	plannedBits := make(map[string]int)
	for _, operation := range operations {
		plannedBits[operation.email] |= operation.bits
		if adding && plannedBits[operation.email]&(mlAllow|mlBlock) == mlAllow|mlBlock {
			return "219"
		}
		if !operation.telephone {
			if _, err := n.server.store.GetUser(operation.email); err != nil {
				if adding {
					return "208"
				}
				return "216"
			}
		}
		flags, err := n.server.store.ContactFlags(n.user.Email, operation.email)
		missing := errors.Is(err, ErrContactMissing)
		if err != nil && !missing {
			return "500"
		}
		if adding {
			if operation.bits&(mlAllow|mlBlock) == mlAllow|mlBlock {
				return "219"
			}
			if operation.bits&mlAllow != 0 && flags.Block {
				return "219"
			}
			if operation.bits&mlBlock != 0 && flags.Allow {
				return "219"
			}
			continue
		}
		if missing {
			return "216"
		}
		if operation.bits&mlForward != 0 && !flags.Forward {
			return "216"
		}
		if operation.bits&mlAllow != 0 && !flags.Allow {
			return "216"
		}
		if operation.bits&mlBlock != 0 && !flags.Block {
			return "216"
		}
	}
	return ""
}

func (n *notificationSession) applyMembershipOperation(trid string, operation membershipOperation, adding bool) bool {
	wasAllowed, beforeErr := n.server.store.AllowsContact(n.user.Email, operation.email)
	flags, err := n.server.store.ContactFlags(n.user.Email, operation.email)
	if err != nil && !errors.Is(err, ErrContactMissing) {
		return false
	}
	displayName := operation.email
	if !operation.telephone {
		if target, err := n.server.store.GetUser(operation.email); err == nil {
			displayName = target.DisplayName
		}
	}
	forwardAdded := false
	reverseRevision := 0
	pendingReverse := false
	failed := false
	apply := func(bit int, list string, present bool) {
		if operation.bits&bit == 0 || failed {
			return
		}
		var mutation *ContactMutation
		var err error
		if adding {
			if present {
				return
			}
			mutation, err = n.server.store.AddContact(n.user.Email, list, operation.email, displayName)
			if err != nil {
				failed = true
				return
			}
			if list == "FL" {
				forwardAdded = mutation.ForwardAdded
				reverseRevision = mutation.ReverseRevision
				pendingReverse = mutation.PendingReverse
			}
			return
		}
		if !present {
			return
		}
		mutation, err = n.server.store.RemoveContact(n.user.Email, list, operation.email)
		if err != nil {
			failed = true
			return
		}
		if list == "FL" {
			reverseRevision = mutation.ReverseRevision
			pendingReverse = mutation.PendingReverse
		}
	}
	apply(mlForward, "FL", flags.Forward)
	apply(mlAllow, "AL", flags.Allow)
	apply(mlBlock, "BL", flags.Block)

	if operation.bits&mlForward != 0 {
		if adding && forwardAdded {
			n.server.hub.sendContactPresence(n, trid, operation.email)
			for _, reverse := range n.server.hub.notificationSessions(operation.email) {
				sendReverseListUpdate(reverse, n.user, reverseRevision, true, pendingReverse)
			}
		} else if !adding {
			for _, reverse := range n.server.hub.notificationSessions(operation.email) {
				sendReverseListUpdate(reverse, n.user, reverseRevision, false, pendingReverse)
			}
		}
	}
	if operation.bits&(mlAllow|mlBlock) != 0 {
		allowed, afterErr := n.server.store.AllowsContact(n.user.Email, operation.email)
		if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
			n.server.hub.notifyPrivacyPresence(n.user.Email, operation.email, allowed)
		}
	}
	return !failed
}

func sendReverseListUpdate(reverse *notificationSession, user *User, reverseRevision int, added bool, pending bool) {
	list := "RL"
	mask := 8
	if pending && reverse.dialect >= 10 {
		list = "PL"
		mask = 16
	}
	if reverse.dialect >= 13 {
		command := "RML"
		if added {
			command = "ADL"
		}
		reverse.sendPayload(command, []string{"0"}, []byte(reverseMembershipPayload(user.Email, mask)))
		return
	}
	if reverse.dialect >= 10 {
		if added {
			reverse.send("ADC", "0", list, "N="+user.Email, "F="+user.DisplayName)
		} else {
			reverse.send("REM", "0", list, user.Email)
		}
		return
	}
	if added {
		reverse.send("ADD", "0", "RL", fmt.Sprint(reverseRevision), user.Email, user.DisplayName)
	} else {
		reverse.send("REM", "0", "RL", fmt.Sprint(reverseRevision), user.Email)
	}
}

func reverseMembershipPayload(email string, listMask int) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok {
		return `<ml/>`
	}
	return `<ml><d n="` + xmlEscape(domain) + `"><c n="` + xmlEscape(local) + `" l="` + strconv.Itoa(listMask) + `" t="1"/></d></ml>`
}

func (n *notificationSession) handleUUN(trid, target, notificationType string, payload []byte) {
	targetEmail, targetGUID, ok := splitEndpointAddress(target)
	if !ok {
		return
	}
	typeNumber, err := strconv.Atoi(notificationType)
	if err != nil || typeNumber < 1 || typeNumber > 12 {
		return
	}
	if typeNumber >= 4 && typeNumber <= 8 {
		if n.dialect < 16 || !strings.EqualFold(targetEmail, n.user.Email) {
			n.send("201", trid)
			return
		}
	}
	sessions := n.server.hub.notificationSessions(targetEmail)
	online := false
	for _, session := range sessions {
		if visibleStatus(session.currentStatus()) && (targetGUID == "" || session.machineGUID == targetGUID) {
			online = true
			break
		}
	}
	allowed, allowErr := n.server.store.AllowsContact(targetEmail, n.user.Email)
	if !online || allowErr != nil || !allowed {
		n.send("217", trid)
		return
	}
	delivered := false
	for _, session := range sessions {
		if session.dialect < 13 || (targetGUID != "" && session.machineGUID != targetGUID) {
			continue
		}
		if session.dialect >= 21 {
			messageType := ""
			switch typeNumber {
			case 3:
				messageType = "Signal/P2P"
			case 5:
				messageType = "Signal/CloseIMWindow"
			case 6:
				messageType = "Signal/ForceAbchSync"
			case 10:
				messageType = "Signal/Turn"
			case 11:
				messageType = "Signal/AudioMeta"
			case 12:
				messageType = "Signal/AudioTunnel"
			default:
				continue
			}
			converted := msnp21SignalPayload(messageType, targetEmail, targetGUID, n.user.Email, "", payload)
			if err := session.sendPayload("SDG", []string{"0"}, converted); err == nil {
				delivered = true
			}
			continue
		}
		source := n.user.Email
		if n.machineGUID != "" && session.dialect >= 16 {
			source = endpointAddress(n.user.Email, n.machineGUID)
		}
		if err := session.sendPayload("UBN", []string{source, notificationType}, payload); err == nil {
			delivered = true
		}
	}
	if !delivered {
		n.send("217", trid)
		return
	}
	n.send("UUN", trid, "OK")
}
