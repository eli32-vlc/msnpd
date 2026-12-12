package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const zeroABID = "00000000-0000-0000-0000-000000000000"

const authTokenLength = authTokenBytes * 2
const compactAuthTokenLength = 20

type soapRequestInfo struct {
	action                string
	actionXML             *xmlNode
	ticketToken           string
	abID                  string
	extendedContent       string
	deltasOnly            bool
	lastChange            string
	filterDeltasOnly      bool
	filterLastChanged     string
	dynamicItemLastChange string
}

type xmlNode struct {
	name     string
	text     strings.Builder
	attrs    map[string]string
	children []*xmlNode
}

func serializeXMLNode(node *xmlNode) string {
	if node == nil {
		return ""
	}
	var out strings.Builder
	out.WriteString("<" + node.name)
	if len(node.attrs) != 0 {
		keys := make([]string, 0, len(node.attrs))
		for key := range node.attrs {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			out.WriteString(" " + key + `="` + xmlEscape(node.attrs[key]) + `"`)
		}
	}
	out.WriteString(">")
	text := xmlText(node)
	if text != "" {
		out.WriteString(xmlEscape(text))
	}
	for _, child := range node.children {
		out.WriteString(serializeXMLNode(child))
	}
	out.WriteString("</" + node.name + ">")
	return out.String()
}

func renderDynamicItems(out *strings.Builder, items []DynamicItem) {
	if len(items) == 0 {
		return
	}
	out.WriteString(`<DynamicItems>`)
	for _, item := range items {
		out.WriteString(`<DynamicItem xsi:type="PassportDynamicItem"><Type>`)
		out.WriteString(xmlEscape(item.Type))
		out.WriteString(`</Type><PassportName>`)
		out.WriteString(xmlEscape(item.PassportName))
		out.WriteString(`</PassportName>`)
		out.WriteString(item.NotificationsXML)
		out.WriteString(`<Changes>`)
		out.WriteString(xmlEscape(item.Changes))
		out.WriteString(`</Changes></DynamicItem>`)
	}
	out.WriteString(`</DynamicItems>`)
}

func parseXMLTree(data []byte) (*xmlNode, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var root *xmlNode
	var stack []*xmlNode
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch element := token.(type) {
		case xml.StartElement:
			if len(stack) >= 128 {
				return nil, errors.New("XML nesting too deep")
			}
			node := &xmlNode{name: element.Name.Local, attrs: make(map[string]string)}
			for _, attribute := range element.Attr {
				node.attrs[attribute.Name.Local] = attribute.Value
			}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, node)
			} else if root == nil {
				root = node
			} else {
				return nil, errors.New("multiple XML roots")
			}
			stack = append(stack, node)
		case xml.CharData:
			if len(stack) > 0 {
				_, _ = stack[len(stack)-1].text.Write(element)
			}
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].name != element.Name.Local {
				return nil, errors.New("unbalanced XML")
			}
			stack = stack[:len(stack)-1]
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, errors.New("incomplete XML")
	}
	return root, nil
}

func xmlChild(node *xmlNode, name string) *xmlNode {
	if node == nil {
		return nil
	}
	for _, child := range node.children {
		if child.name == name {
			return child
		}
	}
	return nil
}

func xmlChildren(node *xmlNode, name string) []*xmlNode {
	if node == nil {
		return nil
	}
	var out []*xmlNode
	for _, child := range node.children {
		if child.name == name {
			out = append(out, child)
		}
	}
	return out
}

func xmlFind(node *xmlNode, name string) *xmlNode {
	if node == nil {
		return nil
	}
	if node.name == name {
		return node
	}
	for _, child := range node.children {
		if found := xmlFind(child, name); found != nil {
			return found
		}
	}
	return nil
}

func xmlText(node *xmlNode) string {
	if node == nil {
		return ""
	}
	return strings.TrimSpace(node.text.String())
}

func parseSOAPRequest(body []byte) (soapRequestInfo, error) {
	root, err := parseXMLTree(body)
	if err != nil {
		return soapRequestInfo{}, err
	}
	bodyXML := xmlChild(root, "Body")
	if bodyXML == nil || len(bodyXML.children) == 0 {
		return soapRequestInfo{}, errors.New("missing SOAP action")
	}
	actionXML := bodyXML.children[0]
	info := soapRequestInfo{
		action:      actionXML.name,
		actionXML:   actionXML,
		ticketToken: xmlText(xmlFind(root, "TicketToken")),
		abID:        xmlText(xmlFind(actionXML, "abId")),
	}
	if info.abID == "" {
		info.abID = xmlText(xmlFind(actionXML, "ABId"))
	}
	info.extendedContent = xmlText(xmlFind(actionXML, "extendedContent"))
	deltas := strings.ToLower(xmlText(xmlFind(actionXML, "deltasOnly")))
	info.deltasOnly = deltas == "true" || deltas == "1"
	info.lastChange = xmlText(xmlFind(actionXML, "lastChange"))
	filterOptions := xmlChild(actionXML, "filterOptions")
	filterDeltas := strings.ToLower(xmlText(xmlChild(filterOptions, "DeltasOnly")))
	info.filterDeltasOnly = filterDeltas == "true" || filterDeltas == "1"
	info.filterLastChanged = xmlText(xmlChild(filterOptions, "LastChanged"))
	info.dynamicItemLastChange = xmlText(xmlFind(actionXML, "dynamicItemLastChange"))
	return info, nil
}

func (s *Server) authenticateSOAPRequest(r *http.Request, body []byte) (*User, soapRequestInfo, error) {
	info, err := parseSOAPRequest(body)
	if err != nil {
		return nil, info, err
	}
	token := passportTicket(info.ticketToken)
	acceptedDomains := []string{tokenDomainContacts}
	if token == "" {
		if cookie, err := r.Cookie("MSPAuth"); err == nil {
			token = passportTicket(cookie.Value)
			acceptedDomains = append(acceptedDomains, tokenDomainMessenger, tokenDomainWebProfile)
		}
	}
	user, err := s.store.AuthenticateTokenIdentity(token, acceptedDomains...)
	if err != nil {
		return nil, info, err
	}
	return user, info, nil
}

func (s *Server) handleABService(w http.ResponseWriter, r *http.Request) {
	s.handleSOAPService(w, r, false)
}

func (s *Server) handleSharingService(w http.ResponseWriter, r *http.Request) {
	s.handleSOAPService(w, r, true)
}

func (s *Server) handleSOAPService(w http.ResponseWriter, r *http.Request, sharing bool) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "text/xml") {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	user, info, err := s.authenticateSOAPRequest(r, body)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var response string
	if sharing {
		switch info.action {
		case "FindMembership":
			response, err = s.renderFindMembership(user, info)
		case "FindMembershipByRole":
			response, err = s.renderFindMembershipByRole(user, info)
		case "CreateCircle":
			response, err = s.handleCreateCircle(user, info)
		case "AddMember":
			response, err = s.handleSharingMemberMutation(user, info, true)
		case "DeleteMember":
			response, err = s.handleSharingMemberMutation(user, info, false)
		case "AddService":
			response, err = s.handleAddService(info)
		case "AddNamespace":
			response, err = s.handleAddNamespace(user, info)
		case "DeleteNamespace":
			response, err = s.handleDeleteNamespace(user, info)
		default:
			writeSOAPFault(w, "Unsupported SOAP action")
			return
		}
	} else {
		switch info.action {
		case "ABFindAll":
			if info.abID != "" && !strings.EqualFold(info.abID, zeroABID) {
				writeSOAPFault(w, "Address book does not exist")
				return
			}
			response, err = s.renderABFindAll(user, info)
		case "ABFindContactsPaged":
			if circleID, ok := circleIDFromGUID(info.abID); ok {
				response, err = s.renderCircleABFindContactsPaged(user, circleID, info)
			} else {
				if info.abID != "" && !strings.EqualFold(info.abID, zeroABID) {
					writeSOAPFault(w, "Address book does not exist")
					return
				}
				response, err = s.renderABFindContactsPaged(user, info)
			}
		case "CreateContact":
			if _, ok := circleIDFromGUID(info.abID); ok {
				response, err = s.handleCircleCreateContact(user, info)
			} else {
				response, err = s.handleCreateContact(user, info)
			}
		case "ManageWLConnection":
			response, err = s.handleManageWLConnection(user, info)
		case "BreakConnection":
			response, err = s.handleBreakConnection(user, info)
		case "ABFind":
			response, err = s.handleABFind(user, info)
		case "ABFindByContacts":
			response, err = s.handleABFindByContacts(user, info)
		case "ABUpdate":
			response, err = s.handleABUpdate(user, info)
		case "ABDelete":
			response, err = s.handleABDelete(user, info)
		case "ABAdd":
			response, err = s.handleABAdd(user, info)
		case "DeleteContact":
			response, err = s.handleDeleteContact(user, info)
		case "AddDynamicItem":
			response, err = s.handleDynamicItemMutation(user, info, true)
		case "UpdateDynamicItem":
			response, err = s.handleDynamicItemMutation(user, info, false)
		case "FindFriendsInCommon":
			response, err = s.handleFindFriendsInCommon(user, info)
		case "ABContactAdd":
			response, err = s.handleABContactAdd(user, info)
		case "ABContactDelete":
			response, err = s.handleABContactDelete(user, info)
		case "ABContactUpdate":
			response, err = s.handleABContactUpdate(user, info)
		case "ABGroupAdd":
			response, err = s.handleABGroupAdd(user, info)
		case "ABGroupUpdate":
			response, err = s.handleABGroupUpdate(user, info)
		case "ABGroupDelete":
			response, err = s.handleABGroupDelete(user, info)
		case "ABGroupContactAdd":
			response, err = s.handleABGroupContactAdd(user, info)
		case "ABGroupContactDelete":
			response, err = s.handleABGroupContactDelete(user, info)
		case "FindMembership":
			response, err = s.renderFindMembership(user, info)
		case "FindMembershipByRole":
			response, err = s.renderFindMembershipByRole(user, info)
		case "CreateCircle":
			response, err = s.handleCreateCircle(user, info)
		case "AddMember":
			response, err = s.handleSharingMemberMutation(user, info, true)
		case "DeleteMember":
			response, err = s.handleSharingMemberMutation(user, info, false)
		case "AddService":
			response, err = s.handleAddService(info)
		case "AddNamespace":
			response, err = s.handleAddNamespace(user, info)
		case "DeleteNamespace":
			response, err = s.handleDeleteNamespace(user, info)
		default:
			writeSOAPFault(w, "Unsupported SOAP action")
			return
		}
	}
	if err != nil {
		if errors.Is(err, errFullSyncRequired) {
			writeSOAPFullSyncFault(w, info.action)
		} else {
			writeSOAPMutationFault(w, info.action, err)
		}
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(response))
}

func writeSOAPMutationFault(w http.ResponseWriter, action string, err error) {
	if !errors.Is(err, errDynamicItemMissing) {
		writeSOAPFault(w, mutationFaultMessage(err))
		return
	}
	message := "Dynamic item does not exist"
	code := "DynamicItemDoesNotExist"
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>%s</faultstring><faultactor>http://www.msn.com/webservices/AddressBook/%s</faultactor><detail><errorcode xmlns="http://www.msn.com/webservices/AddressBook">%s</errorcode><errorstring xmlns="http://www.msn.com/webservices/AddressBook">%s</errorstring><machineName xmlns="http://www.msn.com/webservices/AddressBook">msnpd</machineName><additionalDetails><originalExceptionErrorMessage>%s</originalExceptionErrorMessage></additionalDetails></detail></soap:Fault></soap:Body></soap:Envelope>`, xmlEscape(message), xmlEscape(action), xmlEscape(code), xmlEscape(message), xmlEscape(message))
}

func writeSOAPFullSyncFault(w http.ResponseWriter, action string) {
	message := "Full sync required.  Details: Delta syncs disabled."
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>%s</faultstring><faultactor>http://www.msn.com/webservices/AddressBook/%s</faultactor><detail><errorcode xmlns="http://www.msn.com/webservices/AddressBook">FullSyncRequired</errorcode><errorstring xmlns="http://www.msn.com/webservices/AddressBook">%s</errorstring><machineName xmlns="http://www.msn.com/webservices/AddressBook">msnpd</machineName><additionalDetails><originalExceptionErrorMessage>%s</originalExceptionErrorMessage></additionalDetails></detail></soap:Fault></soap:Body></soap:Envelope>`, xmlEscape(message), xmlEscape(action), xmlEscape(message), xmlEscape(message))
}

func writeSOAPFault(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>%s</faultstring></soap:Fault></soap:Body></soap:Envelope>`, xmlEscape(message))
}

func writeSOAPHeader(builder *strings.Builder, host string) {
	cacheKey, err := randomToken()
	if err != nil {
		cacheKey = randomUUID()
	}
	builder.WriteString(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header><ServiceHeader xmlns="http://www.msn.com/webservices/AddressBook"><Version>15.01.1408.0000</Version><CacheKey>12r1:`)
	builder.WriteString(xmlEscape(cacheKey))
	builder.WriteString(`</CacheKey><CacheKeyChanged>true</CacheKeyChanged><PreferredHostName>`)
	builder.WriteString(xmlEscape(host))
	builder.WriteString(`</PreferredHostName><SessionId>`)
	builder.WriteString(randomUUID())
	builder.WriteString(`</SessionId></ServiceHeader></soap:Header><soap:Body>`)
}

func finishSOAP(builder *strings.Builder) {
	builder.WriteString(`</soap:Body></soap:Envelope>`)
}

func soapNow() string {
	return soapTimeFromMilli(time.Now().UnixMilli())
}

func soapTimeFromMilli(ms int64) string {
	if ms <= 0 {
		return "0001-01-01T00:00:00"
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

var errFullSyncRequired = errors.New("full sync required")

type addressBookSyncScope struct {
	delta       bool
	sinceMS     int64
	watermarkMS int64
	watermark   string
}

func parseSOAPDateTime(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC(), true
	}
	if parsed, err := time.Parse("2006-01-02T15:04:05", value); err == nil {
		return parsed.UTC(), true
	}
	return time.Time{}, false
}

func (s *Server) addressBookSyncScope(ownerEmail string, deltasOnly bool, lastChange string) (addressBookSyncScope, error) {
	watermarkMS, err := s.store.addressBookMaxSyncTime(ownerEmail)
	if err != nil {
		return addressBookSyncScope{}, err
	}
	scope := addressBookSyncScope{watermarkMS: watermarkMS}
	scope.watermark = soapTimeFromMilli(scope.watermarkMS)
	if !deltasOnly {
		return scope, nil
	}
	parsed, ok := parseSOAPDateTime(lastChange)
	if !ok {
		return scope, errFullSyncRequired
	}
	if parsed.Year() < 2 {
		return scope, nil
	}
	scope.sinceMS = parsed.UnixMilli()
	epoch, err := s.store.addressBookDeltaEpoch()
	if err != nil {
		return scope, err
	}
	if scope.sinceMS <= epoch {
		return scope, errFullSyncRequired
	}
	scope.delta = true
	return scope, nil
}

func deterministicUUID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	sum[6] = (sum[6] & 0x0f) | 0x30
	sum[8] = (sum[8] & 0x3f) | 0x80
	hexValue := hex.EncodeToString(sum[:])
	return hexValue[0:8] + "-" + hexValue[8:12] + "-" + hexValue[12:16] + "-" + hexValue[16:20] + "-" + hexValue[20:32]
}

func randomUUID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return deterministicUUID("session", strconv.FormatInt(time.Now().UnixNano(), 10))
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	hexValue := hex.EncodeToString(buf)
	return hexValue[0:8] + "-" + hexValue[8:12] + "-" + hexValue[12:16] + "-" + hexValue[16:20] + "-" + hexValue[20:32]
}

func deterministicCID(email string) string {
	return cidFromUUID(userUUID(email))
}

func cidFromUUID(uuidValue string) string {
	puid, err := strconv.ParseUint(puidFromUUID(uuidValue), 16, 64)
	if err != nil {
		return "0"
	}
	return strconv.FormatInt(int64(puid), 10)
}

func puidFromUUID(uuidValue string) string {
	compact := strings.ReplaceAll(uuidValue, "-", "")
	if len(compact) != 32 {
		return "0000000000000000"
	}
	raw, err := hex.DecodeString(compact)
	if err != nil || len(raw) != 16 {
		return "0000000000000000"
	}
	high := uint64(binary.BigEndian.Uint32(raw[0:4]))
	low := uint64(binary.BigEndian.Uint32(raw[12:16]))
	return fmt.Sprintf("%016X", (high<<32)|low)
}

func userUUID(email string) string {
	return deterministicUUID("msnpd-user", NormalizeEmail(email))
}

func groupGUIDs(groups []Group, groupIDs []int) []string {
	byID := make(map[int]string, len(groups))
	for _, group := range groups {
		byID[group.ID] = group.GUID
	}
	out := make([]string, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		if guid := byID[groupID]; guid != "" {
			out = append(out, guid)
		}
	}
	return out
}

func (s *Server) renderABFindAll(user *User, info soapRequestInfo) (string, error) {
	scope, err := s.addressBookSyncScope(user.Email, info.deltasOnly, info.lastChange)
	if err != nil {
		return "", err
	}
	contacts, err := s.store.AddressBookContacts(user.Email, scope.sinceMS, scope.delta)
	if err != nil {
		return "", err
	}
	var groups []Group
	if scope.delta {
		groups, err = s.store.GroupsChangedSince(user.Email, scope.sinceMS)
	} else {
		groups, err = s.store.Groups(user.Email)
	}
	if err != nil {
		return "", err
	}
	allGroups, err := s.store.Groups(user.Email)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<ABFindAllResponse xmlns="http://www.msn.com/webservices/AddressBook"><ABFindAllResult><groups>`)
	for _, group := range groups {
		if group.ID == 0 && !group.Deleted {
			continue
		}
		renderABGroup(&out, user.Email, group)
	}
	out.WriteString(`</groups><contacts>`)
	for _, contact := range contacts {
		contactGroups, err := s.store.ContactGroups(user.Email, contact.Email)
		if err != nil {
			return "", err
		}
		fragments, err := s.store.ContactProfileFragments(user.Email, contact.Email)
		if err != nil {
			return "", err
		}
		renderABContact(&out, user.Email, contact, groupGUIDs(allGroups, contactGroups), fragments)
	}
	meFragments, err := s.store.ContactProfileFragments(user.Email, user.Email)
	if err != nil {
		return "", err
	}
	mpop := "0"
	if s.mpopEnabledForUser(user.Email) {
		mpop = "1"
	}
	renderABMeContact(&out, user, scope.watermark, meFragments, mpop)
	out.WriteString(`</contacts>`)
	dynamicSinceMS := int64(0)
	dynamicDelta := false
	if parsed, ok := parseSOAPDateTime(info.dynamicItemLastChange); ok && !parsed.IsZero() && parsed.Year() != 1 {
		dynamicSinceMS = parsed.UnixMilli()
		dynamicDelta = true
	}
	dynamicItems, dynamicLastChanged, err := s.store.DynamicItems(user.Email, dynamicSinceMS, dynamicDelta)
	if err != nil {
		return "", err
	}
	renderDynamicItems(&out, dynamicItems)
	dynamicChangeText := "0001-01-01T00:00:00"
	if dynamicLastChanged != 0 {
		dynamicChangeText = soapTimeFromMilli(dynamicLastChanged)
	}
	ticket, err := s.signedCircleTicket(user.Email)
	if err != nil {
		return "", err
	}
	out.WriteString(`<CircleResult><CircleTicket>`)
	out.WriteString(xmlEscape(ticket))
	out.WriteString(`</CircleTicket></CircleResult>`)
	out.WriteString(`<ab><abId>` + zeroABID + `</abId><abInfo><ownerPuid>0</ownerPuid><OwnerCID>`)
	out.WriteString(deterministicCID(user.Email))
	out.WriteString(`</OwnerCID><ownerEmail>`)
	out.WriteString(xmlEscape(user.Email))
	out.WriteString(`</ownerEmail><fDefault>true</fDefault><joinedNamespace>false</joinedNamespace><IsBot>false</IsBot><IsParentManaged>false</IsParentManaged><SubscribeExternalPartner>false</SubscribeExternalPartner><NotifyExternalPartner>false</NotifyExternalPartner><AddressBookType>Individual</AddressBookType></abInfo><lastChange>`)
	out.WriteString(scope.watermark)
	out.WriteString(`</lastChange><DynamicItemLastChanged>`)
	out.WriteString(dynamicChangeText)
	out.WriteString(`</DynamicItemLastChanged><RecentActivityItemLastChanged>0001-01-01T00:00:00</RecentActivityItemLastChanged><createDate>`)
	out.WriteString(scope.watermark)
	out.WriteString(`</createDate><propertiesChanged /></ab></ABFindAllResult></ABFindAllResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func (s *Server) renderABFindContactsPaged(user *User, info soapRequestInfo) (string, error) {
	scope, err := s.addressBookSyncScope(user.Email, info.filterDeltasOnly, info.filterLastChanged)
	if err != nil {
		return "", err
	}
	contacts, err := s.store.AddressBookContacts(user.Email, scope.sinceMS, scope.delta)
	if err != nil {
		return "", err
	}
	var groups []Group
	if scope.delta {
		groups, err = s.store.GroupsChangedSince(user.Email, scope.sinceMS)
	} else {
		groups, err = s.store.Groups(user.Email)
	}
	if err != nil {
		return "", err
	}
	allGroups, err := s.store.Groups(user.Email)
	if err != nil {
		return "", err
	}
	extendedContent := info.extendedContent
	includeAll := extendedContent == ""
	extendedItems := make(map[string]bool)
	for _, item := range strings.Fields(extendedContent) {
		extendedItems[item] = true
	}
	includeGroups := includeAll || extendedItems["AllGroups"]
	includeCircleResult := includeAll || extendedItems["CircleResult"]
	includeAB := includeAll || extendedItems["AB"]
	userCircles, err := s.store.CirclesForUser(user.Email)
	if err != nil {
		return "", err
	}

	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<ABFindContactsPagedResponse xmlns="http://www.msn.com/webservices/AddressBook"><ABFindContactsPagedResult>`)
	if includeGroups {
		out.WriteString(`<Groups>`)
		for _, group := range groups {
			if group.ID == 0 && !group.Deleted {
				continue
			}
			renderABGroup(&out, user.Email, group)
		}
		out.WriteString(`</Groups>`)
	}
	out.WriteString(`<Contacts>`)
	for _, contact := range contacts {
		contactGroups, err := s.store.ContactGroups(user.Email, contact.Email)
		if err != nil {
			return "", err
		}
		fragments, err := s.store.ContactProfileFragments(user.Email, contact.Email)
		if err != nil {
			return "", err
		}
		renderABContact(&out, user.Email, contact, groupGUIDs(allGroups, contactGroups), fragments)
	}
	for _, userCircle := range userCircles {
		active := userCircle.Membership.State == circleStateAccepted || userCircle.Membership.State == circleStateWaitingResponse
		if scope.delta {
			if userCircle.Membership.UpdatedAt > scope.sinceMS {
				renderCirclePseudoContact(&out, userCircle, soapTimeFromMilli(userCircle.Membership.UpdatedAt))
			}
		} else if active {
			renderCirclePseudoContact(&out, userCircle, soapTimeFromMilli(userCircle.Membership.UpdatedAt))
		}
	}
	meFragments, err := s.store.ContactProfileFragments(user.Email, user.Email)
	if err != nil {
		return "", err
	}
	mpop := "0"
	if s.mpopEnabledForUser(user.Email) {
		mpop = "1"
	}
	renderABMeContact(&out, user, scope.watermark, meFragments, mpop)
	out.WriteString(`</Contacts>`)
	_, dynamicLastChanged, err := s.store.DynamicItems(user.Email, 0, false)
	if err != nil {
		return "", err
	}
	dynamicChangeText := "0001-01-01T00:00:00"
	if dynamicLastChanged != 0 {
		dynamicChangeText = soapTimeFromMilli(dynamicLastChanged)
	}
	if includeCircleResult {
		ticket, err := s.signedCircleTicket(user.Email)
		if err != nil {
			return "", err
		}
		out.WriteString(`<CircleResult>`)
		if len(userCircles) != 0 {
			out.WriteString(`<Circles>`)
			for _, userCircle := range userCircles {
				if userCircle.Membership.State == circleStateAccepted || userCircle.Membership.State == circleStateWaitingResponse {
					renderCircleInverseInfo(&out, userCircle, scope.watermark)
				}
			}
			out.WriteString(`</Circles>`)
		}
		out.WriteString(`<CircleTicket>`)
		out.WriteString(xmlEscape(ticket))
		out.WriteString(`</CircleTicket></CircleResult>`)
	}
	if includeAB {
		out.WriteString(`<Ab><abId>` + zeroABID + `</abId><abInfo><ownerPuid>0</ownerPuid><OwnerCID>`)
		out.WriteString(deterministicCID(user.Email))
		out.WriteString(`</OwnerCID><ownerEmail>`)
		out.WriteString(xmlEscape(user.Email))
		out.WriteString(`</ownerEmail><fDefault>true</fDefault><joinedNamespace>false</joinedNamespace><IsBot>false</IsBot><IsParentManaged>false</IsParentManaged><AccountTierLastChanged>0001-01-01T00:00:00</AccountTierLastChanged><ProfileVersion>0</ProfileVersion><SubscribeExternalPartner>false</SubscribeExternalPartner><NotifyExternalPartner>false</NotifyExternalPartner><AddressBookType>Individual</AddressBookType></abInfo><lastChange>`)
		out.WriteString(scope.watermark)
		out.WriteString(`</lastChange><DynamicItemLastChanged>`)
		out.WriteString(dynamicChangeText)
		out.WriteString(`</DynamicItemLastChanged><RecentActivityItemLastChanged>0001-01-01T00:00:00</RecentActivityItemLastChanged><createDate>`)
		out.WriteString(scope.watermark)
		out.WriteString(`</createDate><propertiesChanged /></Ab>`)
	}
	out.WriteString(`</ABFindContactsPagedResult></ABFindContactsPagedResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func renderABGroup(out *strings.Builder, ownerEmail string, group Group) {
	out.WriteString(`<Group><groupId>`)
	out.WriteString(group.GUID)
	out.WriteString(`</groupId><groupInfo><annotations><Annotation><Name>MSN.IM.Display</Name><Value>1</Value></Annotation></annotations><groupType>c8529ce2-6ead-434d-881f-341e17db3ff8</groupType><name>`)
	out.WriteString(xmlEscape(group.Name))
	out.WriteString(`</name><IsNotMobileVisible>false</IsNotMobileVisible><IsPrivate>false</IsPrivate><IsFavorite>` + strconv.FormatBool(group.IsFavorite) + `</IsFavorite></groupInfo><propertiesChanged /><fDeleted>`)
	out.WriteString(strconv.FormatBool(group.Deleted))
	out.WriteString(`</fDeleted><lastChange>`)
	out.WriteString(soapTimeFromMilli(group.UpdatedAt))
	out.WriteString(`</lastChange></Group>`)
}

func contactProfileFragmentXML(fragments map[string]ContactProfileFragment, tag string) string {
	if fragments == nil {
		return ""
	}
	return fragments[tag].Fragment
}

func writeContactProfileFragment(out *strings.Builder, fragments map[string]ContactProfileFragment, tag, fallback string) {
	if fragment := contactProfileFragmentXML(fragments, tag); fragment != "" {
		out.WriteString(fragment)
		return
	}
	out.WriteString(fallback)
}

func renderABContact(out *strings.Builder, ownerEmail string, contact Contact, contactGroups []string, fragments map[string]ContactProfileFragment) {
	displayName := contact.DisplayName
	if displayName == "" {
		displayName = contact.Email
	}
	telephone := ValidTelephoneAddress(contact.Email)
	out.WriteString(`<Contact><contactId>`)
	out.WriteString(userUUID(contact.Email))
	out.WriteString(`</contactId><contactInfo>`)
	writeContactProfileFragment(out, fragments, "emails", "")
	phoneFallback := ""
	if telephone {
		phoneFallback = `<phones><ContactPhone><contactPhoneType>ContactPhoneMobile</contactPhoneType><number>` + xmlEscape(strings.TrimPrefix(contact.Email, "tel:")) + `</number><isMessengerEnabled>true</isMessengerEnabled></ContactPhone></phones>`
	}
	writeContactProfileFragment(out, fragments, "phones", phoneFallback)
	writeContactProfileFragment(out, fragments, "locations", "")
	writeContactProfileFragment(out, fragments, "webSites", "")
	writeContactProfileFragment(out, fragments, "annotations", "")
	out.WriteString(`<contactType>Regular</contactType><quickName>`)
	out.WriteString(xmlEscape(displayName))
	out.WriteString(`</quickName>`)
	writeContactProfileFragment(out, fragments, "firstName", "")
	writeContactProfileFragment(out, fragments, "MiddleName", "")
	writeContactProfileFragment(out, fragments, "lastName", "")
	writeContactProfileFragment(out, fragments, "Suffix", "")
	writeContactProfileFragment(out, fragments, "NameTitle", "")
	if !telephone {
		out.WriteString(`<passportName>`)
		out.WriteString(xmlEscape(contact.Email))
		out.WriteString(`</passportName><IsPassportNameHidden>false</IsPassportNameHidden>`)
	}
	out.WriteString(`<displayName>`)
	out.WriteString(xmlEscape(displayName))
	out.WriteString(`</displayName><puid>0</puid>`)
	if len(contactGroups) > 0 {
		out.WriteString(`<groupIds>`)
		for _, guid := range contactGroups {
			out.WriteString(`<guid>`)
			out.WriteString(guid)
			out.WriteString(`</guid>`)
		}
		out.WriteString(`</groupIds>`)
	}
	out.WriteString(`<CID>`)
	out.WriteString(deterministicCID(contact.Email))
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible>`)
	writeContactProfileFragment(out, fragments, "comment", "")
	writeContactProfileFragment(out, fragments, "isMobileIMEnabled", `<isMobileIMEnabled>`+strconv.FormatBool(telephone)+`</isMobileIMEnabled>`)
	out.WriteString(`<isMessengerUser>true</isMessengerUser>`)
	writeContactProfileFragment(out, fragments, "isFavorite", `<isFavorite>false</isFavorite>`)
	writeContactProfileFragment(out, fragments, "isSmtp", `<isSmtp>false</isSmtp>`)
	writeContactProfileFragment(out, fragments, "hasSpace", `<hasSpace>false</hasSpace>`)
	writeContactProfileFragment(out, fragments, "spotWatchState", `<spotWatchState>NoDevice</spotWatchState>`)
	writeContactProfileFragment(out, fragments, "birthdate", `<birthdate>0001-01-01T00:00:00</birthdate>`)
	writeContactProfileFragment(out, fragments, "primaryEmailType", `<primaryEmailType>ContactEmailPersonal</primaryEmailType>`)
	writeContactProfileFragment(out, fragments, "PrimaryLocation", `<PrimaryLocation>ContactLocationPersonal</PrimaryLocation>`)
	writeContactProfileFragment(out, fragments, "PrimaryPhone", `<PrimaryPhone>ContactPhonePersonal</PrimaryPhone>`)
	writeContactProfileFragment(out, fragments, "IsPrivate", `<IsPrivate>false</IsPrivate>`)
	writeContactProfileFragment(out, fragments, "Anniversary", "")
	writeContactProfileFragment(out, fragments, "Gender", `<Gender>Unspecified</Gender>`)
	writeContactProfileFragment(out, fragments, "TimeZone", `<TimeZone>None</TimeZone>`)
	writeContactProfileFragment(out, fragments, "FileAs", "")
	out.WriteString(`</contactInfo><propertiesChanged /><fDeleted>`)
	out.WriteString(strconv.FormatBool(contact.Deleted))
	out.WriteString(`</fDeleted><lastChange>`)
	out.WriteString(soapTimeFromMilli(contact.UpdatedAt))
	out.WriteString(`</lastChange></Contact>`)
}

func renderABMeContact(out *strings.Builder, user *User, now string, fragments map[string]ContactProfileFragment, mpop string) {
	gtc := "0"
	if user.GTC == "A" {
		gtc = "1"
	} else if user.GTC == "N" {
		gtc = "2"
	}
	blp := "0"
	if user.BLP == "AL" {
		blp = "1"
	} else if user.BLP == "BL" {
		blp = "2"
	}
	out.WriteString(`<Contact><contactId>`)
	out.WriteString(userUUID(user.Email))
	out.WriteString(`</contactId><contactInfo>`)
	writeContactProfileFragment(out, fragments, "emails", "")
	writeContactProfileFragment(out, fragments, "phones", "")
	writeContactProfileFragment(out, fragments, "locations", "")
	writeContactProfileFragment(out, fragments, "webSites", "")
	out.WriteString(`<annotations><Annotation><Name>MSN.IM.MBEA</Name><Value>0</Value></Annotation><Annotation><Name>MSN.IM.MPOP</Name><Value>`)
	out.WriteString(mpop)
	out.WriteString(`</Value></Annotation><Annotation><Name>MSN.IM.GTC</Name><Value>`)
	out.WriteString(gtc)
	out.WriteString(`</Value></Annotation><Annotation><Name>MSN.IM.BLP</Name><Value>`)
	out.WriteString(blp)
	out.WriteString(`</Value></Annotation></annotations><contactType>Me</contactType><quickName>`)
	out.WriteString(xmlEscape(user.DisplayName))
	out.WriteString(`</quickName>`)
	writeContactProfileFragment(out, fragments, "firstName", "")
	writeContactProfileFragment(out, fragments, "MiddleName", "")
	writeContactProfileFragment(out, fragments, "lastName", "")
	writeContactProfileFragment(out, fragments, "Suffix", "")
	writeContactProfileFragment(out, fragments, "NameTitle", "")
	out.WriteString(`<passportName>`)
	out.WriteString(xmlEscape(user.Email))
	out.WriteString(`</passportName><IsPassportNameHidden>false</IsPassportNameHidden><displayName>`)
	out.WriteString(xmlEscape(user.DisplayName))
	out.WriteString(`</displayName><puid>0</puid><CID>`)
	out.WriteString(deterministicCID(user.Email))
	out.WriteString(`</CID><IsNotMobileVisible>false</IsNotMobileVisible>`)
	writeContactProfileFragment(out, fragments, "comment", "")
	writeContactProfileFragment(out, fragments, "isMobileIMEnabled", `<isMobileIMEnabled>false</isMobileIMEnabled>`)
	out.WriteString(`<isMessengerUser>false</isMessengerUser>`)
	writeContactProfileFragment(out, fragments, "isFavorite", `<isFavorite>false</isFavorite>`)
	writeContactProfileFragment(out, fragments, "isSmtp", `<isSmtp>false</isSmtp>`)
	writeContactProfileFragment(out, fragments, "hasSpace", `<hasSpace>false</hasSpace>`)
	writeContactProfileFragment(out, fragments, "spotWatchState", `<spotWatchState>NoDevice</spotWatchState>`)
	writeContactProfileFragment(out, fragments, "birthdate", `<birthdate>0001-01-01T00:00:00</birthdate>`)
	writeContactProfileFragment(out, fragments, "primaryEmailType", `<primaryEmailType>ContactEmailPersonal</primaryEmailType>`)
	writeContactProfileFragment(out, fragments, "PrimaryLocation", `<PrimaryLocation>ContactLocationPersonal</PrimaryLocation>`)
	writeContactProfileFragment(out, fragments, "PrimaryPhone", `<PrimaryPhone>ContactPhonePersonal</PrimaryPhone>`)
	writeContactProfileFragment(out, fragments, "IsPrivate", `<IsPrivate>false</IsPrivate>`)
	writeContactProfileFragment(out, fragments, "Anniversary", "")
	writeContactProfileFragment(out, fragments, "Gender", `<Gender>Unspecified</Gender>`)
	writeContactProfileFragment(out, fragments, "TimeZone", `<TimeZone>None</TimeZone>`)
	out.WriteString(`<IsPassportNameHidden>false</IsPassportNameHidden>`)
	writeContactProfileFragment(out, fragments, "IsNotMobileVisible", `<IsNotMobileVisible>false</IsNotMobileVisible>`)
	writeContactProfileFragment(out, fragments, "FileAs", "")
	out.WriteString(`</contactInfo><propertiesChanged /><fDeleted>false</fDeleted><lastChange>`)
	out.WriteString(now)
	out.WriteString(`</lastChange></Contact>`)
}

func (s *Server) renderFindMembership(user *User, info soapRequestInfo) (string, error) {
	if xmlPath(info.actionXML, "nsHandle", "Id") != nil {
		return s.renderNamespaceFindMembership(user, info)
	}
	return s.renderMembershipResponse(user, info, "FindMembership", map[string]bool{"Allow": true, "Block": true, "Reverse": true, "Pending": true})
}

func (s *Server) renderFindMembershipByRole(user *User, info soapRequestInfo) (string, error) {
	roles := make(map[string]bool)
	for _, roleXML := range xmlChildren(xmlChild(info.actionXML, "includedRoles"), "RoleId") {
		role := xmlText(roleXML)
		if role != "Allow" && role != "Block" && role != "Reverse" && role != "Pending" {
			return "", errors.New("invalid membership role")
		}
		roles[role] = true
	}
	if len(roles) == 0 {
		return "", errors.New("missing membership roles")
	}
	return s.renderMembershipResponse(user, info, "FindMembershipByRole", roles)
}

func (s *Server) renderNamespaceFindMembership(user *User, info soapRequestInfo) (string, error) {
	namespaceID, ok := namespaceGUID(xmlText(xmlPath(info.actionXML, "nsHandle", "Id")))
	if !ok {
		return "", errors.New("invalid namespace handle")
	}
	namespaceRequested := false
	for _, handle := range xmlChildren(xmlPath(info.actionXML, "serviceFilter", "Handles"), "ServiceHandle") {
		if xmlText(xmlChild(handle, "Type")) == "Namespace" {
			namespaceRequested = true
			break
		}
	}
	if !namespaceRequested {
		return "", errors.New("unsupported namespace service filter")
	}
	namespace, err := s.store.SharingNamespace(namespaceID)
	if err != nil {
		return "", err
	}
	_, state, err := s.store.SharingNamespaceRole(namespaceID, user.Email)
	if err != nil {
		if errors.Is(err, ErrNamespaceMemberMissing) {
			return "", ErrNamespacePermissionDenied
		}
		return "", err
	}
	if state != "Accepted" {
		return "", ErrNamespacePermissionDenied
	}
	members, latestMS, err := s.store.SharingNamespaceMembers(namespaceID)
	if err != nil {
		return "", err
	}
	if latestMS == 0 {
		latestMS = namespace.CreatedAt.UnixMilli()
	}
	watermark := soapTimeFromMilli(latestMS)
	delta := info.deltasOnly
	var sinceMS int64
	if delta {
		parsed, ok := parseSOAPDateTime(info.lastChange)
		if !ok || parsed.IsZero() || parsed.Year() == 1 {
			return "", errFullSyncRequired
		}
		sinceMS = parsed.UnixMilli()
	}
	membersByRole := map[string][]SharingNamespaceMember{
		"Admin":          {},
		"AssistantAdmin": {},
		"Member":         {},
	}
	for _, member := range members {
		if delta {
			if member.UpdatedAt.UnixMilli() <= sinceMS {
				continue
			}
		} else if member.State == "Deleted" {
			continue
		}
		if _, ok := membersByRole[member.Role]; ok {
			membersByRole[member.Role] = append(membersByRole[member.Role], member)
		}
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<FindMembershipResponse xmlns="http://www.msn.com/webservices/AddressBook"><FindMembershipResult><Services><Service><Memberships>`)
	for _, role := range []string{"Admin", "AssistantAdmin", "Member"} {
		out.WriteString(`<Membership><MemberRole>`)
		out.WriteString(role)
		out.WriteString(`</MemberRole><Members>`)
		for _, member := range membersByRole[role] {
			lastChanged := soapTimeFromMilli(member.UpdatedAt.UnixMilli())
			joined := soapTimeFromMilli(member.CreatedAt.UnixMilli())
			out.WriteString(`<Member xsi:type="PassportMember"><MembershipId>`)
			out.WriteString(userUUID(member.Email))
			out.WriteString(`</MembershipId><Type>Passport</Type><State>`)
			out.WriteString(xmlEscape(member.State))
			out.WriteString(`</State><Deleted>`)
			out.WriteString(strconv.FormatBool(member.State == "Deleted"))
			out.WriteString(`</Deleted><LastChanged>`)
			out.WriteString(lastChanged)
			out.WriteString(`</LastChanged><JoinedDate>`)
			out.WriteString(joined)
			out.WriteString(`</JoinedDate><ExpirationDate>0001-01-01T00:00:00</ExpirationDate><Changes /><PassportName>`)
			out.WriteString(xmlEscape(member.Email))
			out.WriteString(`</PassportName><IsPassportNameHidden>false</IsPassportNameHidden><PassportId>0</PassportId><CID>`)
			out.WriteString(deterministicCID(member.Email))
			out.WriteString(`</CID><PassportChanges /><LookedupByCID>false</LookedupByCID></Member>`)
		}
		out.WriteString(`</Members><MembershipIsComplete>`)
		out.WriteString(strconv.FormatBool(!delta))
		out.WriteString(`</MembershipIsComplete></Membership>`)
	}
	out.WriteString(`</Memberships><Info><Handle><Id>1</Id><Type>Namespace</Type><ForeignId /></Handle><InverseRequired>false</InverseRequired><AuthorizationCriteria>Everyone</AuthorizationCriteria><IsBot>false</IsBot></Info><Changes /><LastChange>`)
	out.WriteString(watermark)
	out.WriteString(`</LastChange><Deleted>false</Deleted></Service></Services><OwnerNamespace><Info><Handle><Id>`)
	out.WriteString(xmlEscape(namespace.ID))
	out.WriteString(`</Id><IsPassportNameHidden>false</IsPassportNameHidden><CID>0</CID></Handle><DisplayName>`)
	out.WriteString(xmlEscape(namespace.DisplayName))
	out.WriteString(`</DisplayName><CreatorPuid>0</CreatorPuid><CreatorCID>`)
	out.WriteString(deterministicCID(namespace.OwnerEmail))
	out.WriteString(`</CreatorCID><CreatorPassportName>`)
	out.WriteString(xmlEscape(namespace.OwnerEmail))
	out.WriteString(`</CreatorPassportName><CircleAttributes><IsPresenceEnabled>`)
	out.WriteString(strconv.FormatBool(namespace.IsPresenceEnabled))
	out.WriteString(`</IsPresenceEnabled><Domain>`)
	out.WriteString(xmlEscape(namespace.Domain))
	out.WriteString(`</Domain></CircleAttributes><MessengerApplicationServiceCreated>true</MessengerApplicationServiceCreated></Info><Changes /><CreateDate>`)
	out.WriteString(soapTimeFromMilli(namespace.CreatedAt.UnixMilli()))
	out.WriteString(`</CreateDate><LastChange>`)
	out.WriteString(watermark)
	out.WriteString(`</LastChange></OwnerNamespace></FindMembershipResult></FindMembershipResponse>`)
	finishSOAP(&out)
	return out.String(), nil
}

func (s *Server) renderMembershipResponse(user *User, info soapRequestInfo, action string, roles map[string]bool) (string, error) {
	scope, err := s.addressBookSyncScope(user.Email, info.deltasOnly, info.lastChange)
	if err != nil {
		return "", err
	}
	var allowContacts, blockContacts, reverseContacts, pendingContacts []Contact
	if scope.delta {
		ownChanges, err := s.store.OwnMembershipChanges(user.Email, scope.sinceMS)
		if err != nil {
			return "", err
		}
		allowContacts = filterMembershipContacts(ownChanges, func(c Contact) bool { return c.AllowChangedAt > scope.sinceMS })
		blockContacts = filterMembershipContacts(ownChanges, func(c Contact) bool { return c.BlockChangedAt > scope.sinceMS })
		reverseContacts, err = s.store.ReverseMembershipChanges(user.Email, scope.sinceMS)
		if err != nil {
			return "", err
		}
		pendingContacts, err = s.store.PendingMembershipChanges(user.Email, scope.sinceMS)
		if err != nil {
			return "", err
		}
		pendingByEmail := make(map[string]Contact, len(pendingContacts))
		for _, pending := range pendingContacts {
			pendingByEmail[pending.Email] = pending
		}
		hiddenReverse, err := s.store.hiddenReversePendingEmails(user.Email)
		if err != nil {
			return "", err
		}
		visibleReverse := reverseContacts[:0]
		for _, reverse := range reverseContacts {
			pending, hasPending := pendingByEmail[reverse.Email]
			if hiddenReverse[reverse.Email] {
				continue
			}
			if reverse.Reverse && hasPending && pending.Pending {
				continue
			}
			if !reverse.Reverse && hasPending && !pending.Pending && pending.PendingChangedAt == reverse.ForwardChangedAt {
				continue
			}
			visibleReverse = append(visibleReverse, reverse)
		}
		reverseContacts = visibleReverse
	} else {
		contacts, err := s.store.CombinedContacts(user.Email)
		if err != nil {
			return "", err
		}
		allowContacts = filterMembershipContacts(contacts, func(c Contact) bool { return c.Allow })
		blockContacts = filterMembershipContacts(contacts, func(c Contact) bool { return c.Block })
		reverseContacts = filterMembershipContacts(contacts, func(c Contact) bool { return c.Reverse && !c.ReverseHidden && !c.Pending })
		pendingContacts = filterMembershipContacts(contacts, func(c Contact) bool { return c.Pending })
	}
	userCircles, err := s.store.CirclesForUser(user.Email)
	if err != nil {
		return "", err
	}
	blockedCircles := make([]UserCircle, 0)
	for _, userCircle := range userCircles {
		if scope.delta {
			if userCircle.Membership.BlockingChangedAt > scope.sinceMS {
				blockedCircles = append(blockedCircles, userCircle)
			}
		} else if userCircle.Membership.Blocking {
			blockedCircles = append(blockedCircles, userCircle)
		}
	}
	var out strings.Builder
	writeSOAPHeader(&out, s.cfg.PublicHost)
	out.WriteString(`<` + action + `Response xmlns="http://www.msn.com/webservices/AddressBook"><` + action + `Result><Services><Service><Memberships>`)
	for _, role := range []struct {
		name     string
		contacts []Contact
	}{
		{"Allow", allowContacts},
		{"Block", blockContacts},
		{"Reverse", reverseContacts},
		{"Pending", pendingContacts},
	} {
		if roles[role.name] {
			if role.name == "Block" {
				renderMembershipRoleWithCircles(&out, role.contacts, blockedCircles, !scope.delta)
			} else {
				renderMembershipRole(&out, role.name, role.contacts, !scope.delta)
			}
		}
	}
	out.WriteString(`</Memberships><Info><Handle><Id>1</Id><Type>Messenger</Type><ForeignId /></Handle><InverseRequired>false</InverseRequired><AuthorizationCriteria>Everyone</AuthorizationCriteria><IsBot>false</IsBot></Info><Changes /><LastChange>`)
	out.WriteString(scope.watermark)
	out.WriteString(`</LastChange><Deleted>false</Deleted></Service></Services><OwnerNamespace><Info><Handle><Id>00000000-0000-0000-0000-000000000000</Id><IsPassportNameHidden>false</IsPassportNameHidden><CID>0</CID></Handle><CreatorPuid>0</CreatorPuid><CreatorCID>`)
	out.WriteString(deterministicCID(user.Email))
	out.WriteString(`</CreatorCID><CreatorPassportName>`)
	out.WriteString(xmlEscape(user.Email))
	out.WriteString(`</CreatorPassportName><CircleAttributes><IsPresenceEnabled>false</IsPresenceEnabled><Domain>WindowsLive</Domain></CircleAttributes><MessengerApplicationServiceCreated>false</MessengerApplicationServiceCreated></Info><Changes /><CreateDate>`)
	out.WriteString(scope.watermark)
	out.WriteString(`</CreateDate><LastChange>`)
	out.WriteString(scope.watermark)
	out.WriteString(`</LastChange></OwnerNamespace></` + action + `Result></` + action + `Response>`)
	finishSOAP(&out)
	return out.String(), nil
}

func filterMembershipContacts(contacts []Contact, include func(Contact) bool) []Contact {
	var out []Contact
	for _, contact := range contacts {
		if include(contact) {
			out = append(out, contact)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

func renderMembershipRoleWithCircles(out *strings.Builder, contacts []Contact, circles []UserCircle, complete bool) {
	out.WriteString(`<Membership><MemberRole>Block</MemberRole><Members>`)
	for _, contact := range contacts {
		renderMembershipMember(out, "Block", contact)
	}
	for _, userCircle := range circles {
		renderCircleMembershipMember(out, userCircle)
	}
	out.WriteString(`</Members><MembershipIsComplete>`)
	out.WriteString(strconv.FormatBool(complete))
	out.WriteString(`</MembershipIsComplete></Membership>`)
}

func renderCircleMembershipMember(out *strings.Builder, userCircle UserCircle) {
	membership := userCircle.Membership
	guid := circleGUID(membership.CircleID)
	out.WriteString(`<Member xsi:type="CircleMember"><MembershipId>Block/`)
	out.WriteString(guid)
	out.WriteString(`</MembershipId><Type>Circle</Type><State>Accepted</State><Deleted>`)
	out.WriteString(strconv.FormatBool(!membership.Blocking))
	out.WriteString(`</Deleted><LastChanged>`)
	out.WriteString(soapTimeFromMilli(membership.BlockingChangedAt))
	out.WriteString(`</LastChanged><JoinedDate>`)
	out.WriteString(soapTimeFromMilli(membership.BlockingChangedAt))
	out.WriteString(`</JoinedDate><ExpirationDate>0001-01-01T00:00:00</ExpirationDate><Changes /><CircleId>`)
	out.WriteString(guid)
	out.WriteString(`</CircleId></Member>`)
}

func renderMembershipRole(out *strings.Builder, role string, contacts []Contact, complete bool) {
	out.WriteString(`<Membership><MemberRole>`)
	out.WriteString(role)
	out.WriteString(`</MemberRole><Members>`)
	for _, contact := range contacts {
		renderMembershipMember(out, role, contact)
	}
	out.WriteString(`</Members><MembershipIsComplete>`)
	out.WriteString(strconv.FormatBool(complete))
	out.WriteString(`</MembershipIsComplete></Membership>`)
}

func membershipRoleState(role string, contact Contact) (bool, int64) {
	switch role {
	case "Allow":
		return !contact.Allow, contact.AllowChangedAt
	case "Block":
		return !contact.Block, contact.BlockChangedAt
	case "Reverse":
		return !contact.Reverse, contact.ForwardChangedAt
	case "Pending":
		return !contact.Pending, contact.PendingChangedAt
	default:
		return false, 0
	}
}

func renderMembershipMember(out *strings.Builder, role string, contact Contact) {
	telephone := ValidTelephoneAddress(contact.Email)
	deleted, lastChanged := membershipRoleState(role, contact)
	if telephone {
		out.WriteString(`<Member xsi:type="PhoneMember">`)
	} else {
		out.WriteString(`<Member xsi:type="PassportMember">`)
	}
	out.WriteString(`<MembershipId>`)
	out.WriteString(role)
	out.WriteString(`/`)
	out.WriteString(userUUID(contact.Email))
	out.WriteString(`</MembershipId><Type>`)
	if telephone {
		out.WriteString(`Phone`)
	} else {
		out.WriteString(`Passport`)
	}
	state := "Accepted"
	if role == "Pending" && contact.Pending {
		state = "Pending"
	}
	out.WriteString(`</Type><State>` + state + `</State><Deleted>`)
	out.WriteString(strconv.FormatBool(deleted))
	out.WriteString(`</Deleted><LastChanged>`)
	out.WriteString(soapTimeFromMilli(lastChanged))
	out.WriteString(`</LastChanged><JoinedDate>`)
	out.WriteString(soapTimeFromMilli(lastChanged))
	out.WriteString(`</JoinedDate><ExpirationDate>0001-01-01T00:00:00</ExpirationDate><Changes />`)
	if telephone {
		out.WriteString(`<PhoneNumber>`)
		out.WriteString(xmlEscape(strings.TrimPrefix(contact.Email, "tel:")))
		out.WriteString(`</PhoneNumber>`)
	} else {
		out.WriteString(`<PassportName>`)
		out.WriteString(xmlEscape(contact.Email))
		out.WriteString(`</PassportName><IsPassportNameHidden>false</IsPassportNameHidden><PassportId>0</PassportId><CID>`)
		out.WriteString(deterministicCID(contact.Email))
		out.WriteString(`</CID><PassportChanges /><LookedupByCID>false</LookedupByCID>`)
	}
	out.WriteString(`</Member>`)
}
