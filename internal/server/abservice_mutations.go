package server

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

var errDynamicItemMissing = errors.New("DynamicItemDoesNotExist")

func xmlPath(node *xmlNode, names ...string) *xmlNode {
	current := node
	for _, name := range names {
		current = xmlChild(current, name)
		if current == nil {
			return nil
		}
	}
	return current
}

func renderSOAPActionResponse(host, action, inner string) string {
	var out strings.Builder
	writeSOAPHeader(&out, host)
	if inner == "" {
		out.WriteString(`<` + action + `Response xmlns="http://www.msn.com/webservices/AddressBook"/>`)
	} else {
		out.WriteString(`<` + action + `Response xmlns="http://www.msn.com/webservices/AddressBook"><` + action + `Result>`)
		out.WriteString(inner)
		out.WriteString(`</` + action + `Result></` + action + `Response>`)
	}
	finishSOAP(&out)
	return out.String()
}

func validSOAPABID(info soapRequestInfo) bool {
	return info.abID == "" || strings.EqualFold(info.abID, zeroABID)
}

func (s *Server) contactEmailForUUID(user *User, uuidValue string, forwardOnly bool) (string, error) {
	var contacts []Contact
	var err error
	if forwardOnly {
		contacts, err = s.store.Contacts(user.Email, "FL")
	} else {
		contacts, err = s.store.CombinedContacts(user.Email)
	}
	if err != nil {
		return "", err
	}
	for _, contact := range contacts {
		if !forwardOnly && (!contact.Owned || contact.Deleted) {
			continue
		}
		if strings.EqualFold(userUUID(contact.Email), uuidValue) {
			return contact.Email, nil
		}
	}
	return "", ErrContactMissing
}

func (s *Server) contactEmailForMembershipUUID(user *User, uuidValue string) (string, error) {
	contacts, err := s.store.CombinedContacts(user.Email)
	if err != nil {
		return "", err
	}
	for _, contact := range contacts {
		if !contact.Owned {
			continue
		}
		if strings.EqualFold(userUUID(contact.Email), uuidValue) {
			return contact.Email, nil
		}
	}
	return "", ErrContactMissing
}

func (s *Server) groupIDForUUID(user *User, uuidValue string) (int, error) {
	groups, err := s.store.Groups(user.Email)
	if err != nil {
		return 0, err
	}
	for _, group := range groups {
		if group.ID == 0 {
			continue
		}
		if strings.EqualFold(group.GUID, uuidValue) {
			return group.ID, nil
		}
	}
	return 0, ErrGroupNotFound
}

func (s *Server) notifyReverseMembership(targetEmail string, user *User, reverseRevision int, added bool, pending bool) {
	for _, reverse := range s.hub.notificationSessions(targetEmail) {
		sendReverseListUpdate(reverse, user, reverseRevision, added, pending)
	}
	s.notifyAddressBookChanged(targetEmail)
}

func (s *Server) applySOAPPrivacyMutation(user *User, targetEmail, list string, add bool) error {
	wasAllowed, beforeErr := s.store.AllowsContact(user.Email, targetEmail)
	var err error
	if add {
		_, err = s.store.AddContact(user.Email, list, targetEmail, targetEmail)
	} else {
		_, err = s.store.RemoveContact(user.Email, list, targetEmail)
	}
	if err != nil {
		return err
	}
	allowed, afterErr := s.store.AllowsContact(user.Email, targetEmail)
	if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
		s.hub.notifyPrivacyPresence(user.Email, targetEmail, allowed)
	}
	return nil
}

func renderABMetadata(out *strings.Builder, user *User, watermark, dynamicWatermark string) {
	out.WriteString(`<ab><abId>` + zeroABID + `</abId><abInfo><name>My Address Book</name><ownerPuid>0</ownerPuid><OwnerCID>`)
	out.WriteString(deterministicCID(user.Email))
	out.WriteString(`</OwnerCID><ownerEmail>`)
	out.WriteString(xmlEscape(user.Email))
	out.WriteString(`</ownerEmail><fDefault>true</fDefault><joinedNamespace>false</joinedNamespace><IsBot>false</IsBot></abInfo><lastChange>`)
	out.WriteString(watermark)
	out.WriteString(`</lastChange><DynamicItemLastChanged>`)
	out.WriteString(dynamicWatermark)
	out.WriteString(`</DynamicItemLastChanged><RecentActivityItemLastChanged>0001-01-01T00:00:00</RecentActivityItemLastChanged><createDate>`)
	out.WriteString(watermark)
	out.WriteString(`</createDate><propertiesChanged /></ab>`)
}

func (s *Server) handleABFind(user *User, info soapRequestInfo) (string, error) {
	ownerPUID := xmlText(xmlFind(info.actionXML, "ownerPuid"))
	if ownerPUID == "" {
		return "", errors.New("missing owner puid")
	}
	scope, err := s.addressBookSyncScope(user.Email, false, "")
	if err != nil {
		return "", err
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	_, dynamicLastChanged, err := s.store.DynamicItems(user.Email, 0, false)
	if err != nil {
		return "", err
	}
	dynamicWatermark := soapTimeFromMilli(dynamicLastChanged)
	out.WriteString(`<ABFindResponse xmlns="http://www.msn.com/webservices/AddressBook"><ABFindResult>`)
	renderABMetadata(&out, user, scope.watermark, dynamicWatermark)
	out.WriteString(`</ABFindResult></ABFindResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func (s *Server) handleABFindByContacts(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("address book does not exist")
	}
	contactIDs := xmlChild(info.actionXML, "contactIds")
	if contactIDs == nil {
		return "", errors.New("missing contact identifiers")
	}
	guidNodes := xmlChildren(contactIDs, "guid")
	if len(guidNodes) == 0 || len(guidNodes) > 256 {
		return "", errors.New("invalid contact identifiers")
	}
	allGroups, err := s.store.Groups(user.Email)
	if err != nil {
		return "", err
	}
	scope, err := s.addressBookSyncScope(user.Email, false, "")
	if err != nil {
		return "", err
	}
	_, dynamicLastChanged, err := s.store.DynamicItems(user.Email, 0, false)
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool, len(guidNodes))
	var contacts []Contact
	for _, guidNode := range guidNodes {
		email, err := s.contactEmailForUUID(user, xmlText(guidNode), false)
		if err != nil {
			if errors.Is(err, ErrContactMissing) {
				continue
			}
			return "", err
		}
		if seen[email] {
			continue
		}
		seen[email] = true
		contact, err := s.store.ContactFlags(user.Email, email)
		if err != nil {
			if errors.Is(err, ErrContactMissing) {
				continue
			}
			return "", err
		}
		contacts = append(contacts, contact)
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<ABFindByContactsResponse xmlns="http://www.msn.com/webservices/AddressBook"><ABFindByContactsResult><contacts>`)
	for _, contact := range contacts {
		fragments, err := s.store.ContactProfileFragments(user.Email, contact.Email)
		if err != nil {
			return "", err
		}
		contactGroups, err := s.store.ContactGroups(user.Email, contact.Email)
		if err != nil {
			return "", err
		}
		renderABContact(&out, user.Email, contact, groupGUIDs(allGroups, contactGroups), fragments)
	}
	out.WriteString(`</contacts>`)
	renderABMetadata(&out, user, scope.watermark, soapTimeFromMilli(dynamicLastChanged))
	out.WriteString(`</ABFindByContactsResult></ABFindByContactsResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func (s *Server) handleABUpdate(user *User, info soapRequestInfo) (string, error) {
	ab := xmlChild(info.actionXML, "ab")
	if ab == nil || !strings.EqualFold(xmlText(xmlChild(ab, "abId")), zeroABID) {
		return "", errors.New("address book does not exist")
	}
	abInfo := xmlChild(ab, "abInfo")
	if abInfo == nil || !strings.EqualFold(xmlText(xmlChild(abInfo, "ownerEmail")), user.Email) {
		return "", errors.New("invalid address book owner")
	}
	if xmlText(xmlChild(abInfo, "fDefault")) != "true" || strings.EqualFold(xmlText(xmlChild(abInfo, "IsBot")), "true") {
		return "", errors.New("unsupported address book properties")
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABUpdate", ""), nil
}

func (s *Server) handleABAdd(user *User, info soapRequestInfo) (string, error) {
	abInfo := xmlChild(info.actionXML, "abInfo")
	if abInfo == nil || !strings.EqualFold(xmlText(xmlChild(abInfo, "ownerEmail")), user.Email) {
		return "", errors.New("invalid address book owner")
	}
	if def := xmlText(xmlChild(abInfo, "fDefault")); def != "" && def != "true" && def != "1" {
		return "", errors.New("non-default address books are unsupported")
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABAdd", zeroABID), nil
}

func (s *Server) removeContactResource(user *User, targetEmail string, breakConnection bool) error {
	forwardMutation, err := s.store.RemoveContact(user.Email, "FL", targetEmail)
	if err != nil && !errors.Is(err, ErrContactMissing) {
		return err
	}
	if err == nil {
		s.notifyReverseMembership(targetEmail, user, forwardMutation.ReverseRevision, false, forwardMutation.PendingReverse)
		for _, session := range s.hub.notificationSessions(user.Email) {
			sendFLN(session, targetEmail)
		}
	}
	deleteMutation, deleteErr := s.store.DeleteContactResource(user.Email, targetEmail)
	if deleteErr != nil && !errors.Is(deleteErr, ErrContactMissing) {
		return deleteErr
	}
	if deleteErr == nil && deleteMutation.ForwardRemoved {
		s.notifyReverseMembership(targetEmail, user, deleteMutation.ReverseRevision, false, false)
		for _, session := range s.hub.notificationSessions(user.Email) {
			sendFLN(session, targetEmail)
		}
	}
	if !breakConnection {
		return nil
	}
	wasAllowed, beforeErr := s.store.AllowsContact(user.Email, targetEmail)
	if _, err := s.store.RemoveContact(user.Email, "AL", targetEmail); err != nil && !errors.Is(err, ErrContactMissing) {
		return err
	}
	allowed, afterErr := s.store.AllowsContact(user.Email, targetEmail)
	if beforeErr == nil && afterErr == nil && allowed != wasAllowed {
		s.hub.notifyPrivacyPresence(user.Email, targetEmail, allowed)
	}
	return nil
}

func (s *Server) handleABDelete(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	deletion, err := s.store.DeleteAddressBook(user.Email)
	if err != nil {
		return "", err
	}
	for _, session := range s.hub.notificationSessions(user.Email) {
		for _, contact := range deletion.Contacts {
			sendFLN(session, contact.Email)
		}
	}
	for _, contact := range deletion.Contacts {
		if contact.ForwardRemoved {
			s.notifyReverseMembership(contact.Email, user, contact.ReverseRevision, false, false)
		}
		if contact.AllowRemoved || contact.BlockRemoved {
			wasAllowed := user.BLP != "BL"
			if contact.AllowRemoved {
				wasAllowed = true
			}
			if contact.BlockRemoved {
				wasAllowed = false
			}
			allowed, err := s.store.AllowsContact(user.Email, contact.Email)
			if err == nil && allowed != wasAllowed {
				s.hub.notifyPrivacyPresence(user.Email, contact.Email, allowed)
			}
		}
	}
	s.notifyAddressBookChanged(user.Email)
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABDelete", ""), nil
}

func (s *Server) handleDeleteContact(user *User, info soapRequestInfo) (string, error) {
	email, err := s.contactEmailForUUID(user, xmlText(xmlFind(info.actionXML, "contactId")), false)
	if err != nil {
		return "", err
	}
	if err := s.removeContactResource(user, email, false); err != nil {
		return "", err
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "DeleteContact", ""), nil
}

func (s *Server) handleCreateContact(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	email := ""
	displayName := ""
	if contactHandle := xmlFind(info.actionXML, "contactHandle"); contactHandle != nil {
		email = NormalizeEmail(xmlText(xmlChild(contactHandle, "Email")))
		displayName = email
	} else if contactInfo := xmlFind(info.actionXML, "contactInfo"); contactInfo != nil {
		number := xmlText(xmlFind(contactInfo, "number"))
		if number != "" {
			email = NormalizeEmail("tel:" + number)
			displayName = email
		}
		if quickName := xmlText(xmlChild(contactInfo, "quickName")); quickName != "" {
			displayName = quickName
		}
	}
	if !ValidEmail(email) && !ValidTelephoneAddress(email) {
		return "", errors.New("invalid contact email")
	}
	var target *User
	if !ValidTelephoneAddress(email) {
		var err error
		target, err = s.store.GetUser(email)
		if err != nil {
			return "", err
		}
		if displayName == "" {
			displayName = target.DisplayName
		}
	}
	mutation, err := s.store.CreateContactResource(user.Email, email, displayName)
	if err != nil {
		return "", err
	}
	if mutation.ForwardAdded {
		s.notifyReverseMembership(email, user, mutation.ReverseRevision, true, mutation.PendingReverse)
		s.hub.broadcastPresence(email)
	}
	now := soapNow()
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<CreateContactResponse xmlns="http://www.msn.com/webservices/AddressBook"><CreateContactResult><contactId>`)
	out.WriteString(userUUID(email))
	out.WriteString(`</contactId><contactInfo><contactType>LivePending</contactType><quickName>`)
	out.WriteString(xmlEscape(displayName))
	out.WriteString(`</quickName>`)
	if !ValidTelephoneAddress(email) {
		out.WriteString(`<passportName>`)
		out.WriteString(xmlEscape(email))
		out.WriteString(`</passportName><IsPassportNameHidden>false</IsPassportNameHidden>`)
	}
	out.WriteString(`<displayName>`)
	out.WriteString(xmlEscape(displayName))
	out.WriteString(`</displayName><puid>0</puid><CID>`)
	out.WriteString(deterministicCID(email))
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible><isMobileIMEnabled>false</isMobileIMEnabled><isMessengerUser>true</isMessengerUser><isFavorite>false</isFavorite><isSmtp>false</isSmtp><hasSpace>false</hasSpace><spotWatchState>NoDevice</spotWatchState><birthdate>0001-01-01T00:00:00</birthdate><primaryEmailType>ContactEmailPersonal</primaryEmailType><PrimaryLocation>ContactLocationPersonal</PrimaryLocation><PrimaryPhone>ContactPhonePersonal</PrimaryPhone><IsPrivate>false</IsPrivate><IsHidden>false</IsHidden><Gender>Unspecified</Gender><TimeZone>None</TimeZone><IsAutoUpdateDisabled>false</IsAutoUpdateDisabled><IsShellContact>false</IsShellContact><TrustLevel>0</TrustLevel><PropertiesChanged /></contactInfo><propertiesChanged /><fDeleted>false</fDeleted><CreateDate>`)
	out.WriteString(now)
	out.WriteString(`</CreateDate><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange><CreatedBy>96</CreatedBy></CreateContactResult></CreateContactResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func (s *Server) handleABContactAdd(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	contacts := xmlPath(info.actionXML, "contacts")
	if contacts == nil {
		return "", errors.New("missing contacts")
	}
	type contactAddition struct {
		email          string
		displayName    string
		profileUpdates []ContactProfileFragmentUpdate
	}
	var additions []contactAddition
	for _, contactXML := range xmlChildren(contacts, "Contact") {
		contactInfo := xmlChild(contactXML, "contactInfo")
		email := NormalizeEmail(xmlText(xmlChild(contactInfo, "passportName")))
		if email == "" {
			if number := xmlText(xmlFind(contactInfo, "number")); number != "" {
				email = NormalizeEmail("tel:" + number)
			}
		}
		if !ValidEmail(email) && !ValidTelephoneAddress(email) {
			return "", errors.New("invalid contact email")
		}
		if !ValidTelephoneAddress(email) {
			if _, err := s.store.GetUser(email); err != nil {
				return "", err
			}
		}
		displayName := xmlText(xmlChild(contactInfo, "quickName"))
		if displayName == "" {
			displayName = xmlText(xmlChild(contactInfo, "displayName"))
		}
		if displayName == "" {
			displayName = email
		}
		profileUpdates, err := soapContactProfileUpdates(contactInfo, nil, true, false)
		if err != nil {
			return "", err
		}
		additions = append(additions, contactAddition{email: email, displayName: displayName, profileUpdates: profileUpdates})
	}
	if len(additions) == 0 {
		return "", errors.New("missing contacts")
	}
	firstGUID := ""
	for _, addition := range additions {
		mutation, err := s.store.AddContact(user.Email, "FL", addition.email, addition.displayName)
		if err != nil {
			if errors.Is(err, ErrContactExists) {
				if firstGUID == "" {
					firstGUID = userUUID(addition.email)
				}
				continue
			}
			return "", err
		}
		profileUpdates, err := mergeContactProfileUpdates(user.Email, addition.email, s.store, addition.profileUpdates)
		if err != nil {
			return "", err
		}
		if err := s.store.ReplaceContactProfileFragments(user.Email, addition.email, profileUpdates); err != nil {
			return "", err
		}
		if mutation.ForwardAdded {
			s.notifyReverseMembership(addition.email, user, mutation.ReverseRevision, true, mutation.PendingReverse)
			s.hub.broadcastPresence(addition.email)
		}
		if firstGUID == "" {
			firstGUID = userUUID(addition.email)
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABContactAdd", `<guid>`+firstGUID+`</guid>`), nil
}

func (s *Server) handleABContactDelete(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	contacts := xmlPath(info.actionXML, "contacts")
	if contacts == nil {
		return "", errors.New("missing contacts")
	}
	var emails []string
	for _, contactXML := range xmlChildren(contacts, "Contact") {
		email, err := s.contactEmailForUUID(user, xmlText(xmlChild(contactXML, "contactId")), false)
		if err != nil {
			return "", err
		}
		emails = append(emails, email)
	}
	for _, email := range emails {
		if err := s.removeContactResource(user, email, false); err != nil {
			return "", err
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABContactDelete", ""), nil
}

func (s *Server) handleABContactUpdate(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	contacts := xmlPath(info.actionXML, "contacts")
	if contacts == nil {
		return "", errors.New("missing contacts")
	}
	type contactUpdate struct {
		xml   *xmlNode
		info  *xmlNode
		email string
		isMe  bool
	}
	var updates []contactUpdate
	for _, contactXML := range xmlChildren(contacts, "Contact") {
		contactInfo := xmlChild(contactXML, "contactInfo")
		contactID := xmlText(xmlChild(contactXML, "contactId"))
		isMe := xmlText(xmlChild(contactInfo, "contactType")) == "Me" || strings.EqualFold(contactID, userUUID(user.Email))
		email := user.Email
		if !isMe {
			var err error
			email, err = s.contactEmailForUUID(user, contactID, false)
			if err != nil {
				return "", err
			}
		}
		updates = append(updates, contactUpdate{xml: contactXML, info: contactInfo, email: email, isMe: isMe})
	}
	for _, update := range updates {
		properties := strings.Fields(xmlText(xmlChild(update.xml, "propertiesChanged")))
		profileUpdates, err := soapContactProfileUpdates(update.info, properties, false, update.isMe)
		if err != nil {
			return "", err
		}
		for _, property := range properties {
			switch property {
			case "DisplayName", "QuickName", "ContactQuickName", "ContactDisplayName":
				if update.isMe {
					continue
				}
				name := xmlText(xmlChild(update.info, "quickName"))
				if name == "" {
					name = xmlText(xmlChild(update.info, "displayName"))
				}
				if name == "" {
					return "", errors.New("missing contact name")
				}
				if _, err := s.store.RenameContact(user.Email, update.email, name); err != nil {
					return "", err
				}
			case "Annotation":
				if err := s.applySOAPContactAnnotations(user, update.email, update.info, update.isMe); err != nil {
					return "", err
				}
			}
		}
		profileUpdates, err = mergeContactProfileUpdates(user.Email, update.email, s.store, profileUpdates)
		if err != nil {
			return "", err
		}
		if err := s.store.ReplaceContactProfileFragments(user.Email, update.email, profileUpdates); err != nil {
			return "", err
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABContactUpdate", ""), nil
}

func (s *Server) mpopEnabledForUser(email string) bool {
	value, err := s.store.UserProperty(email, "MSN.IM.MPOP")
	return err != nil || value != "0"
}

func (s *Server) applySOAPContactAnnotations(user *User, email string, contactInfo *xmlNode, isMe bool) error {
	annotations := xmlPath(contactInfo, "annotations")
	for _, annotation := range xmlChildren(annotations, "Annotation") {
		name := xmlText(xmlChild(annotation, "Name"))
		value := xmlText(xmlChild(annotation, "Value"))
		switch name {
		case "AB.NickName":
			if isMe || value == "" {
				continue
			}
			if _, err := s.store.RenameContact(user.Email, email, value); err != nil {
				return err
			}
		case "MSN.IM.GTC":
			if !isMe || value == "" {
				continue
			}
			mapped := map[string]string{"1": "A", "2": "N"}[value]
			if mapped == "" {
				return errors.New("invalid GTC annotation")
			}
			if _, err := s.store.SetPrivacy(user.Email, "GTC", mapped); err != nil {
				return err
			}
		case "MSN.IM.MPOP":
			if !isMe || value == "" {
				continue
			}
			if value != "0" && value != "1" {
				return errors.New("invalid MPOP annotation")
			}
			if _, err := s.store.SetUserProperty(user.Email, "MSN.IM.MPOP", value); err != nil {
				return err
			}
		case "MSN.IM.BLP":
			if !isMe || value == "" {
				continue
			}
			mapped := map[string]string{"1": "AL", "2": "BL"}[value]
			if mapped == "" {
				return errors.New("invalid BLP annotation")
			}
			if err := s.setSOAPPrivacy(user.Email, "BLP", mapped); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) setSOAPPrivacy(email, setting, value string) error {
	allowedBefore := make(map[string]bool)
	if setting == "BLP" {
		for _, viewer := range s.hub.onlineSessions() {
			viewerEmail := NormalizeEmail(viewer.user.Email)
			if viewerEmail == NormalizeEmail(email) {
				continue
			}
			allowed, err := s.store.AllowsContact(email, viewerEmail)
			if err == nil {
				allowedBefore[viewerEmail] = allowed
			}
		}
	}
	if _, err := s.store.SetPrivacy(email, setting, value); err != nil {
		return err
	}
	for viewerEmail, wasAllowed := range allowedBefore {
		allowed, err := s.store.AllowsContact(email, viewerEmail)
		if err == nil && allowed != wasAllowed {
			s.hub.notifyPrivacyPresence(email, viewerEmail, allowed)
		}
	}
	return nil
}

func (s *Server) handleABGroupAdd(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	name := xmlText(xmlFind(info.actionXML, "name"))
	if name == "" {
		return "", errors.New("missing group name")
	}
	favorite := strings.EqualFold(xmlText(xmlPath(info.actionXML, "groupInfo", "GroupInfo", "IsFavorite")), "true")
	group, _, err := s.store.AddGroupWithFavorite(user.Email, name, favorite)
	if err != nil {
		return "", err
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABGroupAdd", `<guid>`+group.GUID+`</guid>`), nil
}

func (s *Server) handleABGroupUpdate(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	type groupRename struct {
		id   int
		name string
	}
	type groupFavorite struct {
		id       int
		favorite bool
	}
	var renames []groupRename
	var favorites []groupFavorite
	groups := xmlPath(info.actionXML, "groups")
	for _, groupXML := range xmlChildren(groups, "Group") {
		groupID, err := s.groupIDForUUID(user, xmlText(xmlChild(groupXML, "groupId")))
		if err != nil {
			return "", err
		}
		for _, property := range strings.Fields(xmlText(xmlChild(groupXML, "propertiesChanged"))) {
			if property != "GroupName" {
				continue
			}
			name := xmlText(xmlPath(groupXML, "groupInfo", "name"))
			if name == "" {
				return "", errors.New("missing group name")
			}
			renames = append(renames, groupRename{id: groupID, name: name})
		}
		if favoriteNode := xmlPath(groupXML, "groupInfo", "IsFavorite"); favoriteNode != nil {
			favorites = append(favorites, groupFavorite{id: groupID, favorite: strings.EqualFold(xmlText(favoriteNode), "true")})
		}
	}
	for _, rename := range renames {
		if _, err := s.store.RenameGroup(user.Email, rename.id, rename.name); err != nil {
			return "", err
		}
	}
	for _, favorite := range favorites {
		if _, err := s.store.SetGroupFavorite(user.Email, favorite.id, favorite.favorite); err != nil {
			return "", err
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABGroupUpdate", ""), nil
}

func (s *Server) soapGroupUUIDs(user *User, action *xmlNode) ([]int, error) {
	filter := xmlPath(action, "groupFilter", "groupIds")
	if filter == nil {
		return nil, errors.New("missing group filter")
	}
	var groupIDs []int
	for _, guidXML := range xmlChildren(filter, "guid") {
		groupID, err := s.groupIDForUUID(user, xmlText(guidXML))
		if err != nil {
			return nil, err
		}
		duplicate := false
		for _, existing := range groupIDs {
			duplicate = duplicate || existing == groupID
		}
		if !duplicate {
			groupIDs = append(groupIDs, groupID)
		}
	}
	if len(groupIDs) == 0 {
		return nil, errors.New("missing group filter")
	}
	return groupIDs, nil
}

func (s *Server) handleABGroupDelete(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	groupIDs, err := s.soapGroupUUIDs(user, info.actionXML)
	if err != nil {
		return "", err
	}
	for _, groupID := range groupIDs {
		removal, err := s.store.RemoveGroup(user.Email, groupID)
		if err != nil {
			return "", err
		}
		for _, removed := range removal.RemovedContacts {
			s.notifyReverseMembership(removed.Email, user, removed.ReverseRevision, false, false)
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABGroupDelete", ""), nil
}

type soapGroupContact struct {
	email       string
	displayName string
}

func soapContactInfoAddress(contactInfo *xmlNode) string {
	email := NormalizeEmail(xmlText(xmlChild(contactInfo, "passportName")))
	if email == "" {
		email = NormalizeEmail(xmlText(xmlChild(contactInfo, "email")))
	}
	if email == "" {
		if number := xmlText(xmlFind(contactInfo, "number")); number != "" {
			email = NormalizeEmail("tel:" + number)
		}
	}
	return email
}

func (s *Server) soapGroupContacts(user *User, action *xmlNode) ([]soapGroupContact, error) {
	var contacts []soapGroupContact
	seen := make(map[string]bool)
	addContact := func(email, displayName string) error {
		email = NormalizeEmail(email)
		if !ValidEmail(email) && !ValidTelephoneAddress(email) {
			return errors.New("invalid contact email")
		}
		if !ValidTelephoneAddress(email) {
			if _, err := s.store.GetUser(email); err != nil {
				return err
			}
		}
		if seen[email] {
			return nil
		}
		seen[email] = true
		contacts = append(contacts, soapGroupContact{email: email, displayName: displayName})
		return nil
	}
	if contactsXML := xmlChild(action, "contacts"); contactsXML != nil {
		for _, contactXML := range xmlChildren(contactsXML, "Contact") {
			contactID := xmlText(xmlChild(contactXML, "contactId"))
			contactInfo := xmlChild(contactXML, "contactInfo")
			if contactID != "" {
				email, err := s.contactEmailForUUID(user, contactID, false)
				if err != nil {
					return nil, err
				}
				if err := addContact(email, ""); err != nil {
					return nil, err
				}
				continue
			}
			if contactInfo == nil {
				return nil, errors.New("missing contact")
			}
			if err := addContact(soapContactInfoAddress(contactInfo), xmlText(xmlChild(contactInfo, "quickName"))); err != nil {
				return nil, err
			}
		}
	}
	if len(contacts) == 0 {
		if contactID := xmlText(xmlFind(action, "contactId")); contactID != "" {
			email, err := s.contactEmailForUUID(user, contactID, false)
			if err != nil {
				return nil, err
			}
			if err := addContact(email, ""); err != nil {
				return nil, err
			}
		} else if contactInfo := xmlFind(action, "contactInfo"); contactInfo != nil {
			if err := addContact(soapContactInfoAddress(contactInfo), xmlText(xmlChild(contactInfo, "quickName"))); err != nil {
				return nil, err
			}
		}
	}
	if len(contacts) == 0 {
		return nil, errors.New("missing contacts")
	}
	return contacts, nil
}

func groupMembershipContains(groups []int, groupID int) bool {
	for _, group := range groups {
		if group == groupID {
			return true
		}
	}
	return false
}

func (s *Server) handleABGroupContactAdd(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	groupIDs, err := s.soapGroupUUIDs(user, info.actionXML)
	if err != nil {
		return "", err
	}
	contacts, err := s.soapGroupContacts(user, info.actionXML)
	if err != nil {
		return "", err
	}
	for _, contact := range contacts {
		existingGroups, err := s.store.ContactGroups(user.Email, contact.email)
		if err != nil {
			return "", err
		}
		for _, groupID := range groupIDs {
			if groupMembershipContains(existingGroups, groupID) {
				return "", ErrContactExists
			}
		}
	}
	for _, contact := range contacts {
		for _, groupID := range groupIDs {
			mutation, err := s.store.AddContactResourceToGroup(user.Email, contact.email, contact.displayName, groupID)
			if err != nil {
				return "", err
			}
			if mutation.ForwardAdded {
				s.notifyReverseMembership(contact.email, user, mutation.ReverseRevision, true, mutation.PendingReverse)
				s.hub.broadcastPresence(contact.email)
			}
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABGroupContactAdd", `<guid>`+userUUID(contacts[0].email)+`</guid>`), nil
}

func (s *Server) handleABGroupContactDelete(user *User, info soapRequestInfo) (string, error) {
	if !validSOAPABID(info) {
		return "", errors.New("invalid address book")
	}
	groupIDs, err := s.soapGroupUUIDs(user, info.actionXML)
	if err != nil {
		return "", err
	}
	contacts, err := s.soapGroupContacts(user, info.actionXML)
	if err != nil {
		return "", err
	}
	for _, contact := range contacts {
		existingGroups, err := s.store.ContactGroups(user.Email, contact.email)
		if err != nil {
			return "", err
		}
		for _, groupID := range groupIDs {
			if !groupMembershipContains(existingGroups, groupID) {
				return "", ErrContactNotInGroup
			}
		}
	}
	for _, contact := range contacts {
		for _, groupID := range groupIDs {
			if _, err := s.store.RemoveContactFromGroup(user.Email, contact.email, groupID); err != nil {
				return "", err
			}
		}
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "ABGroupContactDelete", ""), nil
}

func soapMemberAddress(member *xmlNode) string {
	if passport := xmlText(xmlChild(member, "PassportName")); passport != "" {
		return NormalizeEmail(passport)
	}
	if email := xmlText(xmlChild(member, "Email")); email != "" {
		return NormalizeEmail(email)
	}
	if phone := xmlText(xmlChild(member, "PhoneNumber")); phone != "" {
		if !strings.HasPrefix(phone, "tel:") {
			phone = "tel:" + phone
		}
		return NormalizeEmail(phone)
	}
	return ""
}

func soapCircleMemberID(member *xmlNode) (string, bool) {
	circleValue := xmlText(xmlChild(member, "CircleId"))
	if circleValue == "" {
		membershipID := xmlText(xmlChild(member, "MembershipId"))
		parts := strings.SplitN(membershipID, "/", 2)
		if len(parts) == 2 {
			circleValue = parts[1]
		}
	}
	if circleValue == "" || xmlText(xmlChild(member, "Type")) != "Circle" {
		return "", false
	}
	return circleIDFromGUID(circleValue)
}

func (s *Server) soapMembershipAddress(user *User, member *xmlNode) (string, error) {
	if address := soapMemberAddress(member); address != "" {
		return address, nil
	}
	membershipID := xmlText(xmlChild(member, "MembershipId"))
	parts := strings.SplitN(membershipID, "/", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", errors.New("missing member address")
	}
	return s.contactEmailForMembershipUUID(user, parts[1])
}

func (s *Server) soapNamespaceMembershipAddress(member *xmlNode) (string, error) {
	if address := soapMemberAddress(member); address != "" {
		return address, nil
	}
	membershipID := xmlText(xmlChild(member, "MembershipId"))
	if parts := strings.SplitN(membershipID, "/", 2); len(parts) == 2 {
		membershipID = parts[1]
	}
	if membershipID == "" {
		return "", errors.New("missing member address")
	}
	target, err := s.store.UserByUUID(membershipID)
	if err != nil {
		return "", err
	}
	return target.Email, nil
}

func (s *Server) handleSharingMemberMutation(user *User, info soapRequestInfo, add bool) (string, error) {
	memberships := xmlPath(info.actionXML, "memberships")
	if memberships == nil {
		return "", errors.New("missing memberships")
	}
	type memberMutation struct {
		list           string
		role           string
		address        string
		circleID       string
		wasBlocking    bool
		profileRole    string
		profileState   string
		namespaceID    string
		namespaceRole  string
		namespaceState string
	}
	var mutations []memberMutation
	serviceHandle := xmlChild(info.actionXML, "serviceHandle")
	namespaceID := ""
	if xmlText(xmlChild(serviceHandle, "Type")) == "Namespace" || xmlPath(info.actionXML, "nsHandle", "Id") != nil {
		if xmlText(xmlChild(serviceHandle, "Type")) != "Namespace" {
			return "", errors.New("invalid namespace service handle")
		}
		var ok bool
		namespaceID, ok = namespaceGUID(xmlText(xmlPath(info.actionXML, "nsHandle", "Id")))
		if !ok {
			return "", errors.New("invalid namespace handle")
		}
		if _, err := s.store.SharingNamespace(namespaceID); err != nil {
			return "", err
		}
	}
	for _, membership := range xmlChildren(memberships, "Membership") {
		role := xmlText(xmlChild(membership, "MemberRole"))
		list := ""
		if namespaceID != "" {
			if role != "Admin" && role != "AssistantAdmin" && role != "Member" {
				return "", errors.New("unsupported namespace member role")
			}
			for _, member := range xmlChildren(xmlChild(membership, "Members"), "Member") {
				state := xmlText(xmlChild(member, "State"))
				if state != "Accepted" && state != "Pending" {
					return "", errors.New("invalid namespace member state")
				}
				if xmlText(xmlChild(member, "Type")) != "Passport" {
					return "", errors.New("unsupported namespace member type")
				}
				address, err := s.soapNamespaceMembershipAddress(member)
				if err != nil || !ValidEmail(address) {
					return "", errors.New("invalid namespace member address")
				}
				if _, err := s.store.GetUser(address); err != nil {
					return "", err
				}
				mutations = append(mutations, memberMutation{namespaceID: namespaceID, namespaceRole: role, namespaceState: state, address: address})
			}
			continue
		}
		if role == "ProfileExpression" {
			if xmlText(xmlChild(serviceHandle, "Type")) != "Profile" || !strings.EqualFold(xmlText(xmlChild(serviceHandle, "ForeignId")), "MyProfile") {
				return "", errors.New("invalid profile service handle")
			}
			for _, member := range xmlChildren(xmlChild(membership, "Members"), "Member") {
				profileRole := xmlText(xmlChild(member, "Id"))
				profileState := xmlText(xmlChild(member, "State"))
				if xmlText(xmlChild(member, "Type")) != "Role" || profileRole != "Allow" || profileState != "Accepted" {
					return "", errors.New("invalid profile expression member")
				}
				mutations = append(mutations, memberMutation{role: role, profileRole: profileRole, profileState: profileState})
			}
			continue
		}
		switch role {
		case "Allow":
			list = "AL"
		case "Block":
			list = "BL"
		case "Reverse":
			if !add {
				return "", errors.New("unsupported member role")
			}
		case "Pending":
			if add {
				return "", errors.New("unsupported member role")
			}
		default:
			return "", errors.New("unsupported member role")
		}
		members := xmlChild(membership, "Members")
		for _, member := range xmlChildren(members, "Member") {
			if circleID, ok := soapCircleMemberID(member); ok {
				if role != "Block" {
					return "", errors.New("unsupported circle member role")
				}
				circleMembership, err := s.store.CircleMembership(circleID, user.Email)
				if err != nil {
					return "", err
				}
				if circleMembership.State != circleStateAccepted {
					return "", ErrCirclePermissionDenied
				}
				mutations = append(mutations, memberMutation{list: list, role: role, circleID: circleID, wasBlocking: circleMembership.Blocking})
				continue
			}
			if xmlText(xmlChild(member, "Type")) == "Circle" {
				return "", errors.New("invalid circle member")
			}
			address, err := s.soapMembershipAddress(user, member)
			if err != nil || (!ValidEmail(address) && !ValidTelephoneAddress(address)) {
				return "", errors.New("invalid member address")
			}
			if !ValidTelephoneAddress(address) {
				if _, err := s.store.GetUser(address); err != nil {
					return "", err
				}
			}
			flags, err := s.store.ContactFlags(user.Email, address)
			if err != nil && !errors.Is(err, ErrContactMissing) {
				return "", err
			}
			if add && err == nil {
				if list == "AL" && flags.Block {
					return "", ErrConflictingLists
				}
				if list == "BL" && flags.Allow {
					return "", ErrConflictingLists
				}
			}
			mutations = append(mutations, memberMutation{list: list, role: role, address: address})
		}
	}
	for _, mutation := range mutations {
		if mutation.namespaceID != "" {
			if add {
				if err := s.store.SetSharingNamespaceRole(mutation.namespaceID, user.Email, mutation.address, mutation.namespaceRole, mutation.namespaceState); err != nil {
					return "", err
				}
			} else if err := s.store.DeleteSharingNamespaceRole(mutation.namespaceID, user.Email, mutation.address); err != nil {
				return "", err
			}
			continue
		}
		if mutation.profileRole != "" {
			if add {
				if err := s.store.SetProfileExpressionRole(user.Email, mutation.profileRole, mutation.profileState); err != nil {
					return "", err
				}
			} else if err := s.store.DeleteProfileExpressionRole(user.Email, mutation.profileRole); err != nil {
				return "", err
			}
			continue
		}
		if mutation.circleID != "" {
			if mutation.wasBlocking != add {
				if err := s.store.SetCircleMembershipBlocking(mutation.circleID, user.Email, add); err != nil {
					return "", err
				}
				s.notifyAddressBookChanged(user.Email)
				if add {
					s.hub.broadcastCircleBlocked(mutation.circleID, user.Email)
					s.hub.broadcastCircleRoster(mutation.circleID)
				} else {
					s.hub.broadcastCirclePresence(mutation.circleID, user.Email)
					s.hub.broadcastCircleRoster(mutation.circleID)
				}
			}
			continue
		}
		if mutation.role == "Reverse" || mutation.role == "Pending" {
			_, err := s.store.ClearPendingMembership(user.Email, mutation.address, mutation.role == "Reverse")
			if errors.Is(err, ErrContactMissing) && (!add || mutation.role == "Pending") {
				continue
			}
			if err != nil {
				return "", err
			}
			continue
		}
		if err := s.applySOAPPrivacyMutation(user, mutation.address, mutation.list, add); err != nil {
			if errors.Is(err, ErrContactExists) && add {
				continue
			}
			if errors.Is(err, ErrContactMissing) && !add {
				continue
			}
			return "", err
		}
	}
	action := "DeleteMember"
	if add {
		action = "AddMember"
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, action, ""), nil
}

func namespaceGUID(value string) (string, bool) {
	normalized, ok := normalizeMachineGUID(value)
	if !ok {
		return "", false
	}
	return strings.Trim(normalized, "{}"), true
}

func (s *Server) handleAddNamespace(user *User, info soapRequestInfo) (string, error) {
	nsInfo := xmlChild(info.actionXML, "nsInfo")
	displayName := xmlText(xmlChild(nsInfo, "DisplayName"))
	circleAttributes := xmlChild(nsInfo, "CircleAttributes")
	presenceValue := xmlText(xmlChild(circleAttributes, "IsPresenceEnabled"))
	domain := xmlText(xmlChild(circleAttributes, "Domain"))
	if displayName == "" || len(displayName) > 256 || (presenceValue != "true" && presenceValue != "false") || domain == "" || len(domain) > 128 {
		return "", errors.New("invalid namespace")
	}
	roles := xmlChildren(xmlChild(info.actionXML, "roleIds"), "RoleId")
	if len(roles) == 0 || len(roles) > 16 {
		return "", errors.New("invalid namespace roles")
	}
	hasAdmin := false
	for _, roleXML := range roles {
		role := xmlText(roleXML)
		if role != "Admin" && role != "AssistantAdmin" && role != "Member" {
			return "", errors.New("invalid namespace role")
		}
		if role == "Admin" {
			hasAdmin = true
		}
	}
	if !hasAdmin {
		return "", errors.New("missing namespace administrator role")
	}
	var namespace *SharingNamespace
	for range 8 {
		candidate := randomUUID()
		created, err := s.store.CreateSharingNamespace(candidate, user.Email, displayName, presenceValue == "true", domain)
		if err == nil {
			namespace = created
			break
		}
	}
	if namespace == nil {
		return "", errors.New("could not allocate namespace")
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "AddNamespace", xmlEscape(namespace.ID)), nil
}

func (s *Server) handleDeleteNamespace(user *User, info soapRequestInfo) (string, error) {
	id, ok := namespaceGUID(xmlText(xmlPath(info.actionXML, "nsHandle", "Id")))
	if !ok {
		return "", errors.New("invalid namespace")
	}
	if err := s.store.DeleteSharingNamespace(id, user.Email); err != nil {
		return "", err
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, "DeleteNamespace", ""), nil
}

func (s *Server) handleAddService(info soapRequestInfo) (string, error) {
	serviceType := xmlText(xmlFind(xmlChild(info.actionXML, "serviceInfo"), "Type"))
	if !strings.EqualFold(serviceType, "Messenger") {
		return "", errors.New("unsupported service type")
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<AddServiceResponse xmlns="http://www.msn.com/webservices/AddressBook"><AddServiceResult>1</AddServiceResult></AddServiceResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func (s *Server) handleDynamicItemMutation(user *User, info soapRequestInfo, add bool) (string, error) {
	if info.abID != "" && !strings.EqualFold(info.abID, zeroABID) {
		return "", errors.New("address book does not exist")
	}
	dynamicItems := xmlChildren(xmlChild(info.actionXML, "dynamicItems"), "DynamicItem")
	if len(dynamicItems) == 0 || len(dynamicItems) > 32 {
		return "", errors.New("invalid dynamic items")
	}
	type parsedDynamicItem struct {
		changes       string
		notifications string
	}
	items := make([]parsedDynamicItem, 0, len(dynamicItems))
	for _, itemXML := range dynamicItems {
		itemType := xmlText(xmlChild(itemXML, "Type"))
		passportName := NormalizeEmail(xmlText(xmlChild(itemXML, "PassportName")))
		if itemType != "Passport" || !strings.EqualFold(passportName, user.Email) {
			return "", errors.New("invalid dynamic item")
		}
		notifications := serializeXMLNode(xmlChild(itemXML, "Notifications"))
		changes := xmlText(xmlChild(itemXML, "Changes"))
		if changes == "" && notifications != "" {
			changes = "Notifications"
		}
		if len(changes) > 128 || len(notifications) > 32*1024 {
			return "", errors.New("dynamic item is too large")
		}
		if err := s.store.EnsurePassportDynamicItem(user.Email); err != nil {
			return "", err
		}
		exists, err := s.store.DynamicItemExists(user.Email, itemType, passportName)
		if err != nil {
			return "", err
		}
		if !add && !exists {
			return "", errDynamicItemMissing
		}
		items = append(items, parsedDynamicItem{changes: changes, notifications: notifications})
	}
	for _, item := range items {
		if err := s.store.SaveDynamicItem(user.Email, "Passport", user.Email, item.changes, item.notifications); err != nil {
			return "", err
		}
	}
	action := "UpdateDynamicItem"
	if add {
		action = "AddDynamicItem"
	}
	return renderSOAPActionResponse(s.cfg.PublicHost, action, ""), nil
}

func (s *Server) handleFindFriendsInCommon(user *User, info soapRequestInfo) (string, error) {
	targetAB := xmlChild(info.actionXML, "targetAB")
	if targetAB == nil {
		return "", errors.New("missing target address book")
	}
	cid := xmlText(xmlChild(targetAB, "Cid"))
	if cid == "" {
		cid = xmlText(xmlChild(targetAB, "CID"))
	}
	if cid == "" || cid == deterministicCID(user.Email) {
		return "", errors.New("invalid target contact")
	}
	maxResults, err := strconv.Atoi(xmlText(xmlChild(info.actionXML, "maxResults")))
	if err != nil || maxResults < 1 || maxResults > 100 {
		return "", errors.New("invalid result limit")
	}
	target, err := s.store.UserByCID(cid)
	if err != nil {
		return "", err
	}
	var matched []Contact
	allowed, allowErr := s.store.AllowsContact(target.Email, user.Email)
	if allowErr == nil && allowed {
		ownContacts, err := s.store.Contacts(user.Email, "FL")
		if err != nil {
			return "", err
		}
		targetContacts, err := s.store.Contacts(target.Email, "FL")
		if err != nil {
			return "", err
		}
		targetSet := make(map[string]bool, len(targetContacts))
		for _, contact := range targetContacts {
			targetSet[NormalizeEmail(contact.Email)] = true
		}
		for _, contact := range ownContacts {
			email := NormalizeEmail(contact.Email)
			if email == NormalizeEmail(target.Email) || !targetSet[email] {
				continue
			}
			if _, err := s.store.GetUser(email); err != nil {
				continue
			}
			matched = append(matched, contact)
			if len(matched) == maxResults {
				break
			}
		}
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<FindFriendsInCommonResponse xmlns="http://www.msn.com/webservices/AddressBook"><FindFriendsInCommonResult><MatchedList>`)
	for _, contact := range matched {
		renderABContact(&out, user.Email, contact, nil, nil)
	}
	out.WriteString(`</MatchedList><UnmatchedList /><MatchedCount>`)
	out.WriteString(strconv.Itoa(len(matched)))
	out.WriteString(`</MatchedCount><UnmatchedCount>0</UnmatchedCount><TargetContact>`)
	renderABContact(&out, user.Email, Contact{Email: target.Email, DisplayName: target.DisplayName, Forward: true, UpdatedAt: time.Now().UnixMilli()}, nil, nil)
	out.WriteString(`</TargetContact></FindFriendsInCommonResult></FindFriendsInCommonResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func mutationFaultMessage(err error) string {
	switch {
	case errors.Is(err, ErrContactMissing):
		return "Contact does not exist"
	case errors.Is(err, ErrUserNotFound):
		return "User does not exist"
	case errors.Is(err, ErrGroupNotFound):
		return "Group does not exist"
	case errors.Is(err, ErrGroupExists):
		return "Group already exists"
	case errors.Is(err, ErrGroupNameTooLong):
		return "Group name too long"
	case errors.Is(err, ErrConflictingLists):
		return "Contact is in a conflicting list"
	case errors.Is(err, errDynamicItemMissing):
		return "DynamicItemDoesNotExist"
	case errors.Is(err, ErrNamespaceNotFound):
		return "sharing namespace not found"
	case errors.Is(err, ErrNamespacePermissionDenied):
		return "sharing namespace permission denied"
	case errors.Is(err, ErrNamespaceMemberMissing):
		return "sharing namespace member not found"
	case errors.Is(err, ErrNamespaceLastAdmin):
		return "sharing namespace requires an administrator"
	default:
		return "SOAP mutation failed"
	}
}
