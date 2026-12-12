package server

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleCreateCircle(user *User, info soapRequestInfo) (string, error) {
	if xmlText(xmlFind(info.actionXML, "Domain")) != "1" ||
		!strings.EqualFold(xmlText(xmlFind(info.actionXML, "HostedDomain")), "live.com") ||
		xmlText(xmlFind(info.actionXML, "Type")) != "2" ||
		!strings.EqualFold(xmlText(xmlFind(info.actionXML, "IsPresenceEnabled")), "true") {
		return "", errors.New("invalid circle service request")
	}
	membershipAccess, err := strconv.Atoi(xmlText(xmlFind(info.actionXML, "MembershipAccess")))
	if err != nil || membershipAccess < 0 || membershipAccess > 100 {
		return "", errors.New("invalid circle membership access")
	}
	name := xmlText(xmlFind(info.actionXML, "DisplayName"))
	ownerFriendly := xmlText(xmlFind(info.actionXML, "PublicDisplayName"))
	if name == "" || len(name) > 128 || ownerFriendly == "" || len(ownerFriendly) > 128 {
		return "", errors.New("invalid circle display name")
	}
	circle, err := s.store.CreateCircle(user.Email, name, ownerFriendly, membershipAccess)
	if err != nil {
		return "", err
	}
	s.notifyCircleAddressBook(user.Email, circle.ID)
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<CreateCircleResponse xmlns="http://www.msn.com/webservices/AddressBook"><CreateCircleResult><Id>`)
	out.WriteString(circleGUID(circle.ID))
	out.WriteString(`</Id></CreateCircleResult></CreateCircleResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func circleRoleName(role int) string {
	switch role {
	case circleRoleAdmin:
		return "Admin"
	case circleRoleAssistantAdmin:
		return "AssistantAdmin"
	case circleRoleMember:
		return "Member"
	case circleRoleStatePendingOutbound:
		return "StatePendingOutbound"
	default:
		return "Empty"
	}
}

func circleStateName(state int) string {
	switch state {
	case circleStateWaitingResponse:
		return "WaitingResponse"
	case circleStateLeft:
		return "Left"
	case circleStateAccepted:
		return "Accepted"
	case circleStateRejected:
		return "Rejected"
	default:
		return "Empty"
	}
}

func renderCircleInverseInfo(out *strings.Builder, userCircle UserCircle, now string) {
	circle := userCircle.Circle
	membership := userCircle.Membership
	fmt.Fprintf(out, `<CircleInverseInfo><Content><Handle><Id>%s</Id></Handle><Info><Domain>1</Domain><HostedDomain>live.com</HostedDomain><Type>2</Type><MembershipAccess>%d</MembershipAccess><IsPresenceEnabled>true</IsPresenceEnabled><RequestMembershipOption>0</RequestMembershipOption><DisplayName>%s</DisplayName><ProfileLastUpdated>0001-01-01T00:00:00</ProfileLastUpdated><Changes /><CreateDate>0001-01-01T00:00:00</CreateDate><LastUpdated>%s</LastUpdated></Info></Content><PersonalInfo><MembershipInfo><CirclePersonalMembership><Role>%s</Role><State>%s</State></CirclePersonalMembership></MembershipInfo><Name>%s</Name><IsNotMobileVisible>false</IsNotMobileVisible><IsFavorite>false</IsFavorite><IsFamily>false</IsFamily><Changes /></PersonalInfo><Deleted>false</Deleted></CircleInverseInfo>`,
		circleGUID(circle.ID), circle.MembershipAccess, xmlEscape(circle.Name), now, circleRoleName(membership.Role), circleStateName(membership.State), xmlEscape(circle.Name),
	)
}

func circleNFYPayload(circleID, toEmail, stream, reliabilityExtra, publicationHeader, content string) []byte {
	return []byte(fmt.Sprintf("Routing: 1.0\r\nTo: 1:%s\r\nFrom: 9:%s@live.com\r\n\r\nReliability: 1.0\r\nStream: %s%s\r\n\r\n%sContent-Type: application/circles+xml\r\nContent-Length: %d\r\n\r\n%s",
		NormalizeEmail(toEmail), circleGUID(circleID), stream, reliabilityExtra, publicationHeader, len(content), content))
}

func circleBootstrapNFYPayload(circleID, toEmail string) []byte {
	return circleNFYPayload(circleID, toEmail, "0", "", "Notification: 1.0\r\nNotifNum: 0\r\nUri: /circle\r\nNotifType: Full\r\n", "")
}

func circlePublicationNFYPayload(circleID, toEmail, stream, notifType, content string) []byte {
	return circleNFYPayload(circleID, toEmail, stream, "", "Publication: 1.0\r\nUri: /circle\r\nNotifType: "+notifType+"\r\n", content)
}

func circleDeletionNFYPayload(circleID, toEmail, fromEmail string) []byte {
	return circleNFYPayload(circleID, toEmail, "0", "", "Notification: 1.0\r\nNotifNum: 2\r\nUri: /circle/roster(IM)/user(1:"+NormalizeEmail(fromEmail)+")\r\nNotifType: Partial\r\n", "")
}

func (n *notificationSession) sendCircleBootstraps() {
	circles, err := n.server.store.CirclesForUser(n.user.Email)
	if err != nil {
		return
	}
	for _, userCircle := range circles {
		if userCircle.Membership.State != circleStateAccepted {
			continue
		}
		n.sendPayload("NFY", []string{"PUT"}, circleBootstrapNFYPayload(userCircle.Circle.ID, n.user.Email))
	}
}

func (h *hub) sendCircleRoster(circleID string, viewer *notificationSession) {
	if !h.circleViewerAccepted(circleID, viewer) {
		return
	}
	viewerEmail := NormalizeEmail(viewer.user.Email)
	seen := map[string]bool{viewerEmail: true}
	emails := []string{viewerEmail}
	for _, session := range h.circleSessionsCopy(circleID) {
		if session.user == nil {
			continue
		}
		email := NormalizeEmail(session.user.Email)
		if seen[email] {
			continue
		}
		membership, err := h.store.CircleMembership(circleID, email)
		if err != nil || membership.Blocking {
			continue
		}
		status, _, online := h.presenceSession(email)
		if !online || !visibleStatus(status) {
			continue
		}
		seen[email] = true
		emails = append(emails, email)
	}
	sort.Strings(emails[1:])
	var users strings.Builder
	for _, email := range emails {
		users.WriteString(`<user><id>1:`)
		users.WriteString(xmlEscape(email))
		users.WriteString(`</id></user>`)
	}
	content := `<roster><id>IM</id>` + users.String() + `</roster>`
	viewer.sendPayload("NFY", []string{"PUT"}, circlePublicationNFYPayload(circleID, viewerEmail, "0", "Partial", content))
}

func (h *hub) sendCircleProps(circleID string, viewer *notificationSession) {
	if !h.circleViewerAccepted(circleID, viewer) {
		return
	}
	circle, err := h.store.Circle(circleID)
	if err != nil {
		return
	}
	content := `<circle><props><presence dtype="xml"><Data><UTL></UTL><MFN>` + xmlEscape(circle.Name) + `</MFN><PSM>` + xmlEscape(circle.PSM) + `</PSM><CurrentMedia>` + xmlEscape(circle.CurrentMedia) + `</CurrentMedia></Data></presence></props></circle>`
	viewer.sendPayload("NFY", []string{"PUT"}, circlePublicationNFYPayload(circleID, viewer.user.Email, "1\r\nSegment: 0", "Full", content))
}

func renderCirclePseudoContact(out *strings.Builder, userCircle UserCircle, now string) {
	circle := userCircle.Circle
	membership := userCircle.Membership
	deleted := membership.State != circleStateAccepted && membership.State != circleStateWaitingResponse
	guid := circleGUID(circle.ID)
	upperGUID := strings.ToUpper(guid)
	displayName := upperGUID
	if membership.Role == circleRoleAdmin {
		displayName = circle.Name
	}
	out.WriteString(`<Contact><contactId>`)
	out.WriteString(guid)
	out.WriteString(`</contactId><contactInfo><contactType>Circle</contactType><quickName>circle</quickName><passportName>`)
	out.WriteString(upperGUID)
	out.WriteString(`@hotmail.com</passportName><IsPassportNameHidden>false</IsPassportNameHidden><displayName>`)
	out.WriteString(xmlEscape(displayName))
	out.WriteString(`</displayName><puid>0</puid><CID>`)
	out.WriteString(cidFromUUID(guid))
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible><isMobileIMEnabled>false</isMobileIMEnabled><isMessengerUser>false</isMessengerUser><isFavorite>false</isFavorite><isSmtp>false</isSmtp><hasSpace>false</hasSpace><spotWatchState>NoDevice</spotWatchState><birthdate>0001-01-01T00:00:00</birthdate><primaryEmailType>ContactEmailPersonal</primaryEmailType><PrimaryLocation>ContactLocationPersonal</PrimaryLocation><PrimaryPhone>ContactPhonePersonal</PrimaryPhone><IsPrivate>false</IsPrivate><IsHidden>true</IsHidden><Gender>Unspecified</Gender><TimeZone>None</TimeZone><NetworkInfoList><NetworkInfo><DomainId>1</DomainId><SourceId>WL</SourceId>`)
	if membership.Role != circleRoleAdmin {
		out.WriteString(`<DomainTag>` + upperGUID + `</DomainTag><DisplayName>` + upperGUID + `</DisplayName>`)
	}
	out.WriteString(`<RelationshipType>5</RelationshipType><RelationshipState>`)
	out.WriteString(strconv.Itoa(membership.State))
	out.WriteString(`</RelationshipState><RelationshipStateDate>`)
	out.WriteString(now)
	out.WriteString(`</RelationshipStateDate><RelationshipRole>`)
	if membership.Role == circleRoleStatePendingOutbound {
		out.WriteString("4")
	} else {
		out.WriteString("0")
	}
	out.WriteString(`</RelationshipRole><NDRCount>0</NDRCount>`)
	if membership.InviteMessage != "" {
		out.WriteString(`<InviterMessage>` + xmlEscape(membership.InviteMessage) + `</InviterMessage>`)
	}
	inviterCID := "0"
	if membership.InviterEmail != "" && !strings.EqualFold(membership.Email, circle.OwnerEmail) {
		inviterCID = deterministicCID(membership.InviterEmail)
	}
	out.WriteString(`<InviterCID>` + inviterCID + `</InviterCID>`)
	if membership.InviterName != "" {
		out.WriteString(`<InviterName>` + xmlEscape(membership.InviterName) + `</InviterName>`)
	}
	if membership.InviterEmail != "" {
		out.WriteString(`<InviterEmail>` + xmlEscape(membership.InviterEmail) + `</InviterEmail>`)
	}
	out.WriteString(`<CreateDate>`)
	out.WriteString(now)
	out.WriteString(`</CreateDate><LastUpdated>`)
	out.WriteString(now)
	out.WriteString(`</LastUpdated><PropertiesChanged /></NetworkInfo></NetworkInfoList><IsAutoUpdateDisabled>false</IsAutoUpdateDisabled><IsShellContact>false</IsShellContact><TrustLevel>0</TrustLevel><PropertiesChanged /></contactInfo><propertiesChanged /><fDeleted>` + strconv.FormatBool(deleted) + `</fDeleted><CreateDate>`)
	out.WriteString(now)
	out.WriteString(`</CreateDate><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange><CreatedBy>96</CreatedBy></Contact>`)
}

func circleIDFromGUID(guid string) (string, bool) {
	const prefix = "00000000-0000-0000-0009-"
	if len(guid) != len(prefix)+12 || !strings.HasPrefix(strings.ToLower(guid), prefix) {
		return "", false
	}
	id := normalizeCircleID(guid[len(prefix):])
	return id, validCircleID(id)
}

func circleContactCommonFields(email string) string {
	return `<contactType>LivePending</contactType><quickName>` + xmlEscape(email) + `</quickName><passportName>` + xmlEscape(email) + `</passportName><IsPassportNameHidden>false</IsPassportNameHidden><displayName>` + xmlEscape(email) + `</displayName><puid>0</puid><CID>` + deterministicCID(email) + `</CID><IsNotMobileVisible>false</IsNotMobileVisible><isMobileIMEnabled>false</isMobileIMEnabled><isMessengerUser>false</isMessengerUser><isFavorite>false</isFavorite><isSmtp>false</isSmtp><hasSpace>false</hasSpace><spotWatchState>NoDevice</spotWatchState><birthdate>0001-01-01T00:00:00</birthdate><primaryEmailType>ContactEmailPersonal</primaryEmailType><PrimaryLocation>ContactLocationPersonal</PrimaryLocation><PrimaryPhone>ContactPhonePersonal</PrimaryPhone><IsPrivate>false</IsPrivate><IsHidden>false</IsHidden><Gender>Unspecified</Gender><TimeZone>None</TimeZone><IsAutoUpdateDisabled>false</IsAutoUpdateDisabled><IsShellContact>false</IsShellContact><TrustLevel>0</TrustLevel><PropertiesChanged />`
}

func (s *Server) handleCircleCreateContact(user *User, info soapRequestInfo) (string, error) {
	circleID, ok := circleIDFromGUID(info.abID)
	if !ok {
		return "", errors.New("invalid circle address book")
	}
	caller, err := s.store.CircleMembership(circleID, user.Email)
	if err != nil {
		return "", err
	}
	if caller.State != circleStateAccepted || (caller.Role != circleRoleAdmin && caller.Role != circleRoleAssistantAdmin) {
		return "", ErrCirclePermissionDenied
	}
	email := NormalizeEmail(xmlText(xmlFind(info.actionXML, "Email")))
	if !ValidEmail(email) {
		return "", errors.New("invalid circle contact email")
	}
	target, err := s.store.GetUser(email)
	if err != nil {
		return "", err
	}
	membership, err := s.store.CircleMembership(circleID, email)
	if err == nil {
		if membership.State == circleStateRejected || (membership.Role == circleRoleMember && membership.State == circleStateEmpty) {
			if err := s.store.ResetCircleMembership(circleID, email); err != nil {
				return "", err
			}
		} else {
			return "", ErrCircleMemberExists
		}
	} else if errors.Is(err, ErrCircleMemberMissing) {
		if err := s.store.AddCircleMember(circleID, email); err != nil {
			return "", err
		}
	} else {
		return "", err
	}
	now := soapNow()
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<CreateContactResponse xmlns="http://www.msn.com/webservices/AddressBook"><CreateContactResult><contactId>`)
	out.WriteString(userUUID(target.Email))
	out.WriteString(`</contactId><contactInfo>`)
	out.WriteString(circleContactCommonFields(target.Email))
	out.WriteString(`</contactInfo><propertiesChanged /><fDeleted>false</fDeleted><CreateDate>`)
	out.WriteString(now)
	out.WriteString(`</CreateDate><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange><CreatedBy>96</CreatedBy></CreateContactResult></CreateContactResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func circleInviteMessage(actionXML *xmlNode) string {
	annotations := xmlFind(actionXML, "annotations")
	if annotations == nil {
		return ""
	}
	for _, annotation := range xmlChildren(annotations, "Annotation") {
		if xmlText(xmlChild(annotation, "Name")) == "MSN.IM.InviteMessage" {
			return xmlText(xmlChild(annotation, "Value"))
		}
	}
	return ""
}

func circleUUIDHighLow(uuid string) (high, low uint32, err error) {
	compact := strings.ReplaceAll(uuid, "-", "")
	if len(compact) != 32 {
		return 0, 0, errors.New("invalid uuid")
	}
	high64, err := strconv.ParseUint(compact[0:8], 16, 32)
	if err != nil {
		return 0, 0, err
	}
	node64, err := strconv.ParseUint(compact[20:32], 16, 64)
	if err != nil {
		return 0, 0, err
	}
	return uint32(high64), uint32(node64), nil
}

func addressBookNotificationPayload(email string) ([]byte, error) {
	high, low, err := circleUUIDHighLow(userUUID(email))
	if err != nil {
		return nil, err
	}
	payload := fmt.Sprintf(`<NOTIFICATION id="0" siteid="45705" siteurl="http://contacts.msn.com">
	<TO pid="0x%08x:0x%08x" name="%s">
		<VIA agent="messenger" />
	</TO>
	<MSG id="0">
		<SUBSCR url="s.htm" />
		<ACTION url="a.htm" />
		<BODY>
			&lt;NotificationData xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"&gt;
				&lt;Service&gt;ABCHInternal&lt;/Service&gt;
				&lt;CID&gt;%s&lt;/CID&gt;
				&lt;LastModifiedDate&gt;%s&lt;/LastModifiedDate&gt;
				&lt;HasNewItem&gt;false&lt;/HasNewItem&gt;
			&lt;/NotificationData&gt;
		</BODY>
	</MSG>
</NOTIFICATION>`, low, high, xmlEscape(email), xmlEscape(deterministicCID(email)), xmlEscape(soapNow()))
	return []byte(strings.ReplaceAll(payload, "\n", "\r\n")), nil
}

func (s *Server) notifyAddressBookChanged(email string) {
	payload, err := addressBookNotificationPayload(email)
	if err != nil {
		return
	}
	for _, session := range s.hub.notificationSessions(email) {
		if session.dialect >= 8 {
			session.sendPayload("NOT", nil, payload)
		}
	}
}

func circleABNotificationPayload(email, circleID string) ([]byte, error) {
	high, low, err := circleUUIDHighLow(userUUID(email))
	if err != nil {
		return nil, err
	}
	circleEntity := xmlEscape(circleGUID(circleID))
	payload := fmt.Sprintf(`<NOTIFICATION id="0" siteid="45705" siteurl="http://contacts.msn.com">
	<TO pid="0x%08x:0x%08x" name="%s">
		<VIA agent="messenger" />
	</TO>
	<MSG id="0">
		<SUBSCR url="s.htm" />
		<ACTION url="a.htm" />
		<BODY>
			&lt;NotificationData xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"&gt;
				&lt;HasNewItem&gt;true&lt;/HasNewItem&gt;
				&lt;CircleId&gt;%s&lt;/CircleId&gt;
			&lt;/NotificationData&gt;
		</BODY>
	</MSG>
</NOTIFICATION>`, low, high, xmlEscape(email), circleEntity)
	return []byte(strings.ReplaceAll(payload, "\n", "\r\n")), nil
}

func (s *Server) notifyCircleAddressBook(email, circleID string) {
	s.notifyAddressBookChanged(email)
	payload, err := circleABNotificationPayload(email, circleID)
	if err != nil {
		return
	}
	for _, session := range s.hub.notificationSessions(email) {
		if session.dialect >= 18 {
			session.sendPayload("NOT", nil, payload)
		}
	}
}

func renderManageWLConnectionResponse(host, contactID, email, circleName string, circleMode bool, now string) string {
	var out strings.Builder
	writeSOAPHeader(&out, host)
	contactType := "LivePending"
	quickName := email
	passportName := email
	displayName := email
	cid := deterministicCID(email)
	isHidden := "false"
	if circleMode {
		circleGUIDUpper := strings.ToUpper(circleGUIDFromContactID(contactID))
		contactType = "Circle"
		quickName = "circle"
		passportName = circleGUIDUpper + "@hotmail.com"
		displayName = circleName
		cid = cidFromUUID(contactID)
		isHidden = "true"
	}
	out.WriteString(`<ManageWLConnectionResponse xmlns="http://www.msn.com/webservices/AddressBook"><ManageWLConnectionResult><clientErrorData /><contactId>`)
	out.WriteString(xmlEscape(contactID))
	out.WriteString(`</contactId><contactInfo><contactType>`)
	out.WriteString(contactType)
	out.WriteString(`</contactType><quickName>`)
	out.WriteString(xmlEscape(quickName))
	out.WriteString(`</quickName><passportName>`)
	out.WriteString(xmlEscape(passportName))
	out.WriteString(`</passportName><IsPassportNameHidden>false</IsPassportNameHidden><displayName>`)
	out.WriteString(xmlEscape(displayName))
	out.WriteString(`</displayName><puid>0</puid><CID>`)
	out.WriteString(cid)
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible><isMobileIMEnabled>false</isMobileIMEnabled><isMessengerUser>false</isMessengerUser><isFavorite>false</isFavorite><isSmtp>false</isSmtp><hasSpace>false</hasSpace><spotWatchState>NoDevice</spotWatchState><birthdate>0001-01-01T00:00:00</birthdate><primaryEmailType>ContactEmailPersonal</primaryEmailType><PrimaryLocation>ContactLocationPersonal</PrimaryLocation><PrimaryPhone>ContactPhonePersonal</PrimaryPhone><IsPrivate>false</IsPrivate><IsHidden>`)
	out.WriteString(isHidden)
	out.WriteString(`</IsHidden><Gender>Unspecified</Gender><TimeZone>None</TimeZone><IsAutoUpdateDisabled>false</IsAutoUpdateDisabled><IsShellContact>false</IsShellContact><TrustLevel>0</TrustLevel><PropertiesChanged /></contactInfo><propertiesChanged /><fDeleted>false</fDeleted><CreateDate>`)
	out.WriteString(now)
	out.WriteString(`</CreateDate><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange><CreatedBy>96</CreatedBy></ManageWLConnectionResult></ManageWLConnectionResponse>`)
	finishSOAP(&out)
	return out.String()
}

func (s *Server) handleBreakConnection(user *User, info soapRequestInfo) (string, error) {
	deleteContact := strings.EqualFold(xmlText(xmlFind(info.actionXML, "deleteContact")), "true")
	blockContact := strings.EqualFold(xmlText(xmlFind(info.actionXML, "blockContact")), "true")
	if circleID, ok := circleIDFromGUID(info.abID); ok {
		if !strings.EqualFold(xmlText(xmlFind(info.actionXML, "contactId")), userUUID(user.Email)) || !deleteContact || blockContact {
			return "", errors.New("invalid circle break connection")
		}
		if err := s.store.LeaveCircle(circleID, user.Email); err != nil {
			return "", err
		}
		s.hub.leaveCircleForUser(circleID, user.Email)
		s.notifyCircleAddressBook(user.Email, circleID)
	} else {
		if !validSOAPABID(info) || !deleteContact {
			return "", errors.New("invalid break connection")
		}
		email, err := s.contactEmailForUUID(user, xmlText(xmlFind(info.actionXML, "contactId")), false)
		if err != nil {
			return "", err
		}
		var target *User
		if blockContact {
			var err error
			target, err = s.store.GetUser(email)
			if err != nil {
				return "", err
			}
		}
		if err := s.removeContactResource(user, email, true); err != nil {
			return "", err
		}
		if blockContact {
			wasAllowed, beforeErr := s.store.AllowsContact(user.Email, email)
			if _, err := s.store.AddContact(user.Email, "BL", email, target.DisplayName); err != nil && !errors.Is(err, ErrContactExists) {
				return "", err
			}
			allowed, afterErr := s.store.AllowsContact(user.Email, email)
			if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
				s.hub.notifyPrivacyPresence(user.Email, email, allowed)
			}
		}
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<BreakConnectionResponse xmlns="http://www.msn.com/webservices/AddressBook"/>`)
	finishSOAP(&out)
	return out.String(), nil
}

func circleGUIDFromContactID(contactID string) string {
	circleID, ok := circleIDFromGUID(contactID)
	if !ok {
		return contactID
	}
	return strings.ToUpper(circleGUID(circleID))
}

func (s *Server) handleManageWLConnection(user *User, info soapRequestInfo) (string, error) {
	if !strings.EqualFold(xmlText(xmlFind(info.actionXML, "connection")), "true") {
		return "", errors.New("invalid connection state")
	}
	relationshipType := xmlText(xmlFind(info.actionXML, "relationshipType"))
	relationshipRole, err := strconv.Atoi(xmlText(xmlFind(info.actionXML, "relationshipRole")))
	if err != nil {
		return "", errors.New("invalid relationship role")
	}
	wlAction, err := strconv.Atoi(xmlText(xmlFind(info.actionXML, "action")))
	if err != nil {
		return "", errors.New("invalid relationship action")
	}
	contactID := xmlText(xmlFind(info.actionXML, "contactId"))
	circleSelfMode := strings.EqualFold(info.abID, zeroABID) || info.abID == ""
	if relationshipType != "5" {
		if circleSelfMode && relationshipType == "1" {
			email, err := s.contactEmailForUUID(user, contactID, false)
			if err != nil {
				return "", err
			}
			switch wlAction {
			case 1:
				flags, err := s.store.ContactFlags(user.Email, email)
				if err != nil {
					return "", err
				}
				if !flags.Forward {
					mutation, err := s.store.AddContact(user.Email, "FL", email, flags.DisplayName)
					if err != nil && !errors.Is(err, ErrContactExists) {
						return "", err
					}
					if err == nil && mutation.ForwardAdded {
						s.notifyReverseMembership(email, user, mutation.ReverseRevision, true, mutation.PendingReverse)
						s.hub.broadcastPresence(email)
					}
				}
			case 2:
				mutation, err := s.store.RemoveContact(user.Email, "FL", email)
				if err != nil && !errors.Is(err, ErrContactMissing) {
					return "", err
				}
				if err == nil {
					s.notifyReverseMembership(email, user, mutation.ReverseRevision, false, mutation.PendingReverse)
					for _, session := range s.hub.notificationSessions(user.Email) {
						sendFLN(session, email)
					}
				}
			default:
				return "", errors.New("unsupported individual relationship action")
			}
			return renderManageWLConnectionResponse(s.cfg.PublicHost, contactID, email, "", false, soapNow()), nil
		}
		return "", errors.New("unsupported relationship type")
	}

	var circleID string
	var target *User
	if circleSelfMode {
		var ok bool
		circleID, ok = circleIDFromGUID(contactID)
		if !ok {
			return "", errors.New("invalid circle contact")
		}
		target = user
	} else {
		var ok bool
		circleID, ok = circleIDFromGUID(info.abID)
		if !ok {
			return "", errors.New("invalid circle address book")
		}
		target, err = s.store.UserByUUID(contactID)
		if err != nil {
			return "", err
		}
	}
	if _, err := s.store.Circle(circleID); err != nil {
		return "", err
	}
	now := soapNow()
	switch wlAction {
	case 1:
		if relationshipRole == 0 && circleSelfMode {
			if err := s.store.AcceptCircleInvite(circleID, user.Email); err != nil {
				return "", err
			}
			s.notifyCircleAddressBook(user.Email, circleID)
		} else if relationshipRole == 3 && !circleSelfMode {
			if err := s.store.InviteCircleMember(circleID, user.Email, target.Email, circleInviteMessage(info.actionXML)); err != nil {
				return "", err
			}
			s.notifyCircleAddressBook(target.Email, circleID)
		} else {
			return "", errors.New("unsupported circle relationship role")
		}
	case 2:
		if !circleSelfMode || relationshipRole != 0 {
			return "", errors.New("unsupported circle decline")
		}
		if err := s.store.DeclineCircleInvite(circleID, user.Email); err != nil {
			return "", err
		}
		s.notifyCircleAddressBook(user.Email, circleID)
	default:
		return "", errors.New("unsupported circle relationship action")
	}
	circle, err := s.store.Circle(circleID)
	if err != nil {
		return "", err
	}
	return renderManageWLConnectionResponse(s.cfg.PublicHost, contactID, target.Email, circle.Name, circleSelfMode, now), nil
}

func circleRelationshipState(state int) int {
	if state == circleStateWaitingResponse {
		return 2
	}
	return state
}

func circleRelationshipRole(role int) int {
	if role == circleRoleStatePendingOutbound {
		return 3
	}
	return role
}

func renderCircleMemberContact(out *strings.Builder, membership CircleMembership, ownerEmail, now string) {
	if membership.UpdatedAt != 0 {
		now = soapTimeFromMilli(membership.UpdatedAt)
	}
	email := membership.Email
	contactType := "Live"
	if membership.State == circleStateWaitingResponse || membership.State == circleStateRejected || (membership.Role == circleRoleEmpty && membership.State == circleStateEmpty) {
		contactType = "LivePending"
	}
	deleted := membership.State == circleStateRejected || (membership.State == circleStateEmpty && membership.Role != circleRoleEmpty)
	out.WriteString(`<Contact><contactId>`)
	out.WriteString(userUUID(email))
	out.WriteString(`</contactId><contactInfo><contactType>`)
	out.WriteString(contactType)
	out.WriteString(`</contactType><quickName>`)
	out.WriteString(xmlEscape(email))
	out.WriteString(`</quickName><passportName>`)
	out.WriteString(xmlEscape(email))
	out.WriteString(`</passportName><IsPassportNameHidden>false</IsPassportNameHidden><displayName>`)
	out.WriteString(xmlEscape(email))
	out.WriteString(`</displayName><puid>0</puid><CID>`)
	out.WriteString(deterministicCID(email))
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible><isMobileIMEnabled>false</isMobileIMEnabled><isMessengerUser>false</isMessengerUser><isFavorite>false</isFavorite><isSmtp>false</isSmtp><hasSpace>false</hasSpace><spotWatchState>NoDevice</spotWatchState><birthdate>0001-01-01T00:00:00</birthdate><primaryEmailType>ContactEmailPersonal</primaryEmailType><PrimaryLocation>ContactLocationPersonal</PrimaryLocation><PrimaryPhone>ContactPhonePersonal</PrimaryPhone><IsPrivate>false</IsPrivate><IsHidden>false</IsHidden><Gender>Unspecified</Gender><TimeZone>None</TimeZone>`)
	if membership.Role != circleRoleEmpty || membership.State != circleStateEmpty {
		out.WriteString(`<NetworkInfoList><NetworkInfo><DomainId>1</DomainId><SourceId>WL</SourceId><RelationshipType>5</RelationshipType><RelationshipState>`)
		out.WriteString(strconv.Itoa(circleRelationshipState(membership.State)))
		out.WriteString(`</RelationshipState><RelationshipStateDate>`)
		out.WriteString(now)
		out.WriteString(`</RelationshipStateDate><RelationshipRole>`)
		out.WriteString(strconv.Itoa(circleRelationshipRole(membership.Role)))
		out.WriteString(`</RelationshipRole><NDRCount>0</NDRCount>`)
		if membership.InviteMessage != "" {
			out.WriteString(`<InviterMessage>` + xmlEscape(membership.InviteMessage) + `</InviterMessage>`)
		}
		inviterCID := "0"
		if membership.InviterEmail != "" && !strings.EqualFold(email, ownerEmail) {
			inviterCID = deterministicCID(membership.InviterEmail)
		}
		out.WriteString(`<InviterCID>` + inviterCID + `</InviterCID>`)
		if membership.InviterName != "" {
			out.WriteString(`<InviterName>` + xmlEscape(membership.InviterName) + `</InviterName>`)
		}
		if membership.InviterEmail != "" {
			out.WriteString(`<InviterEmail>` + xmlEscape(membership.InviterEmail) + `</InviterEmail>`)
		}
		out.WriteString(`<CreateDate>`)
		out.WriteString(now)
		out.WriteString(`</CreateDate><LastUpdated>`)
		out.WriteString(now)
		out.WriteString(`</LastUpdated><PropertiesChanged /></NetworkInfo></NetworkInfoList>`)
	}
	out.WriteString(`<IsAutoUpdateDisabled>false</IsAutoUpdateDisabled><IsShellContact>false</IsShellContact><TrustLevel>0</TrustLevel><PropertiesChanged /></contactInfo><propertiesChanged /><fDeleted>`)
	out.WriteString(strconv.FormatBool(deleted))
	out.WriteString(`</fDeleted><CreateDate>`)
	out.WriteString(now)
	out.WriteString(`</CreateDate><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange><CreatedBy>96</CreatedBy></Contact>`)
}

func renderCircleMeContact(out *strings.Builder, circleGUIDValue, now string) {
	circleEmail := circleGUIDValue + "@live.com"
	out.WriteString(`<Contact><contactId>`)
	out.WriteString(circleGUIDValue)
	out.WriteString(`</contactId><contactInfo><contactType>Me</contactType><quickName>`)
	out.WriteString(circleGUIDValue)
	out.WriteString(`</quickName><passportName>`)
	out.WriteString(circleEmail)
	out.WriteString(`</passportName><IsPassportNameHidden>false</IsPassportNameHidden><displayName>`)
	out.WriteString(circleEmail)
	out.WriteString(`</displayName><puid>0</puid><CID>`)
	out.WriteString(cidFromUUID(circleGUIDValue))
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible><isMobileIMEnabled>false</isMobileIMEnabled><isMessengerUser>false</isMessengerUser><isFavorite>false</isFavorite><isSmtp>false</isSmtp><hasSpace>false</hasSpace><spotWatchState>NoDevice</spotWatchState><birthdate>0001-01-01T00:00:00</birthdate><primaryEmailType>ContactEmailPersonal</primaryEmailType><PrimaryLocation>ContactLocationPersonal</PrimaryLocation><PrimaryPhone>ContactPhonePersonal</PrimaryPhone><IsPrivate>false</IsPrivate><Gender>Unspecified</Gender><TimeZone>None</TimeZone></contactInfo><propertiesChanged /><fDeleted>false</fDeleted><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange></Contact>`)
}

func (s *Server) renderCircleABFindContactsPaged(user *User, circleID string, info soapRequestInfo) (string, error) {
	membership, err := s.store.CircleMembership(circleID, user.Email)
	if err != nil {
		return "", err
	}
	if membership.State != circleStateAccepted && membership.State != circleStateWaitingResponse {
		return "", ErrCirclePermissionDenied
	}
	circle, err := s.store.Circle(circleID)
	if err != nil {
		return "", err
	}
	members, err := s.store.CircleMembers(circleID)
	if err != nil {
		return "", err
	}
	watermarkMS, err := s.store.CircleMaxMembershipSyncTime(circleID)
	if err != nil {
		return "", err
	}
	if watermarkMS == 0 {
		watermarkMS = time.Now().UnixMilli()
	}
	watermark := soapTimeFromMilli(watermarkMS)
	delta := false
	var sinceMS int64
	if info.filterDeltasOnly {
		parsed, ok := parseSOAPDateTime(info.filterLastChanged)
		if !ok {
			return "", errFullSyncRequired
		}
		if parsed.Year() >= 2 {
			sinceMS = parsed.UnixMilli()
			delta = true
		}
	}
	if delta {
		filtered := members[:0]
		for _, member := range members {
			if member.UpdatedAt > sinceMS {
				filtered = append(filtered, member)
			}
		}
		members = filtered
	}
	extendedContent := info.extendedContent
	includeAll := extendedContent == ""
	extendedItems := make(map[string]bool)
	for _, item := range strings.Fields(extendedContent) {
		extendedItems[item] = true
	}
	includeAB := includeAll || extendedItems["AB"]
	guid := circleGUID(circleID)
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<ABFindContactsPagedResponse xmlns="http://www.msn.com/webservices/AddressBook"><ABFindContactsPagedResult><Contacts>`)
	for _, member := range members {
		renderCircleMemberContact(&out, member, circle.OwnerEmail, watermark)
	}
	renderCircleMeContact(&out, guid, watermark)
	out.WriteString(`</Contacts>`)
	if includeAB {
		out.WriteString(`<Ab><abId>`)
		out.WriteString(guid)
		out.WriteString(`</abId><abInfo><ownerPuid>0</ownerPuid><OwnerCID>`)
		out.WriteString(cidFromUUID(guid))
		out.WriteString(`</OwnerCID><ownerEmail>`)
		out.WriteString(guid)
		out.WriteString(`@live.com</ownerEmail><fDefault>true</fDefault><joinedNamespace>false</joinedNamespace><IsBot>false</IsBot><IsParentManaged>false</IsParentManaged><AccountTierLastChanged>0001-01-01T00:00:00</AccountTierLastChanged><ProfileVersion>0</ProfileVersion><SubscribeExternalPartner>false</SubscribeExternalPartner><NotifyExternalPartner>false</NotifyExternalPartner><AddressBookType>Circle</AddressBookType></abInfo><lastChange>`)
		out.WriteString(watermark)
		out.WriteString(`</lastChange><DynamicItemLastChanged>0001-01-01T00:00:00</DynamicItemLastChanged><createDate>`)
		out.WriteString(watermark)
		out.WriteString(`</createDate><propertiesChanged /></Ab>`)
	}
	out.WriteString(`</ABFindContactsPagedResult></ABFindContactsPagedResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}
