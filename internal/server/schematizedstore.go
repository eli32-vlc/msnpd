package server

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxStorageSOAPBytes = 4 * 1024 * 1024
	maxUserTileBytes    = 1024 * 1024
	storageNamespace    = "http://www.msn.com/webservices/storage/w10"
)

func (s *Server) handleSchematizedStore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStorageSOAPBytes))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	// WLM 8.5 serializes a streamless roaming photo document with the
	// closing DocumentStreams tag but no opening tag. Treat that known
	// serialization as the empty element the client means.
	body = bytes.ReplaceAll(body, []byte(`<document xsi:type="Photo"></DocumentStreams></document>`), []byte(`<document xsi:type="Photo"><DocumentStreams /></document>`))
	info, err := parseSOAPRequest(body)
	if err != nil {
		writeSOAPFault(w, "Invalid SOAP request")
		return
	}
	user, compactToken, err := s.authenticateSchematizedStore(r, info.ticketToken)
	if err != nil {
		writeSOAPFault(w, "Authentication failed")
		return
	}
	ns := schematizedStoreNamespace(r, info.actionXML)
	cid := deterministicCID(user.Email)
	var response string
	switch info.action {
	case "GetItemVersion":
		response = s.renderStorageGetItemVersion(ns, user, info.actionXML)
	case "GetProfile":
		response, err = s.renderStorageGetProfile(r, ns, user, cid, info.actionXML)
	case "CreateProfile":
		response, err = s.renderStorageCreateProfile(ns, user, cid, info.actionXML)
	case "UpdateProfile":
		response, err = s.renderStorageUpdateProfile(ns, user, cid, info.actionXML)
	case "FindDocuments":
		response, err = s.renderStorageFindDocuments(ns, user, cid, info.actionXML)
	case "CreateDocument":
		response, err = s.handleStorageDocument(ns, user, cid, info.actionXML, true)
	case "UpdateDocument":
		response, err = s.handleStorageDocument(ns, user, cid, info.actionXML, false)
	case "ShareItem":
		response, err = s.handleStorageShareItem(ns, user, info.actionXML)
	case "CreateRelationships":
		response, err = s.handleStorageCreateRelationships(ns, user, info.actionXML)
	case "DeleteRelationships":
		response, err = s.handleStorageDeleteRelationships(ns, user, cid, info.actionXML)
	default:
		writeSOAPFault(w, "Unsupported SOAP action")
		return
	}
	if err != nil {
		writeSOAPFault(w, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = w.Write([]byte(renderStorageEnvelope(ns, cid, compactToken, response)))
}

func schematizedStoreNamespace(r *http.Request, actionXML *xmlNode) string {
	action := strings.Trim(strings.TrimSpace(r.Header.Get("SOAPAction")), `"`)
	if rest, ok := strings.CutPrefix(action, "http://www.msn.com/webservices/storage/"); ok {
		if ns, _, ok := strings.Cut(rest, "/"); ok && (ns == "w10" || ns == "2008") {
			return "http://www.msn.com/webservices/storage/" + ns
		}
	}
	if actionXML != nil {
		switch actionXML.attrs["xmlns"] {
		case "http://www.msn.com/webservices/storage/w10", "http://www.msn.com/webservices/storage/2008":
			return actionXML.attrs["xmlns"]
		}
	}
	return storageNamespace
}

func (s *Server) authenticateSchematizedStore(r *http.Request, ticketToken string) (*User, string, error) {
	if ticketToken != "" {
		compact := passportTicket(ticketToken)
		user, err := s.store.AuthenticateTokenIdentity(compact, tokenDomainStorage)
		return user, compact, err
	}
	cookie, err := r.Cookie("MSPAuth")
	if err != nil {
		return nil, "", errors.New("missing credentials")
	}
	compact := passportTicket(unescapeCookieValue(cookie.Value))
	user, err := s.store.AuthenticateTokenIdentity(compact, tokenDomainStorage, tokenDomainMessenger, tokenDomainWebProfile)
	if err != nil {
		return nil, "", err
	}
	return user, compact, nil
}

func renderStorageEnvelope(ns, cid, compactToken, body string) string {
	cacheKey := base64.StdEncoding.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	ticket := ""
	if compactToken != "" {
		ticket = `<TicketToken>t=` + xmlEscape(compactToken) + `&amp;p=</TicketToken>`
	}
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header><AffinityCacheHeader xmlns="` + ns + `"><CacheKey>` + cacheKey + `</CacheKey></AffinityCacheHeader><StorageUserHeader xmlns="` + ns + `"><Puid>0</Puid><Cid>` + xmlEscape(cid) + `</Cid><ApplicationId>0</ApplicationId><DeviceId>0</DeviceId>` + ticket + `<IsTrustedDevice>false</IsTrustedDevice><IsStrongAuth>false</IsStrongAuth><IsAdmin>false</IsAdmin><LanguagePreference>0</LanguagePreference><Claims /></StorageUserHeader></soap:Header><soap:Body>` + body + `</soap:Body></soap:Envelope>`
}

func storageHexCID(email string) string {
	compact := strings.ReplaceAll(userUUID(email), "-", "")
	if len(compact) != 32 {
		return "0000000000000000"
	}
	return compact[16:32]
}

func storageObjectID(email, suffix string) string {
	return storageHexCID(email) + "!" + suffix
}

func hexCIDFromDecimal(value string) (string, bool) {
	cid, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return "", false
	}
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], uint64(cid))
	return hex.EncodeToString(raw[:]), true
}

func storageTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func validateStorageAlias(actionXML *xmlNode, handleName string, user *User, cid string) error {
	handle := xmlChild(actionXML, handleName)
	alias := xmlChild(handle, "Alias")
	if alias == nil {
		return nil
	}
	name := xmlText(xmlChild(alias, "Name"))
	if name == "" {
		return nil
	}
	switch xmlText(xmlChild(alias, "NameSpace")) {
	case "MyCidStuff":
		if name != cid {
			return errors.New("Storage resource belongs to another user")
		}
	case "MyStuff":
		if NormalizeEmail(name) != NormalizeEmail(user.Email) {
			return errors.New("Storage resource belongs to another user")
		}
	default:
		return errors.New("Unsupported storage namespace")
	}
	return nil
}

func (s *Server) renderStorageGetItemVersion(ns string, user *User, actionXML *xmlNode) string {
	requests := xmlChildren(xmlChild(actionXML, "spaceVersionRequests"), "SpaceVersionRequest")
	var out strings.Builder
	out.WriteString(`<GetItemVersionResponse xmlns="` + ns + `"><GetItemVersionResult>`)
	for _, request := range requests {
		spaceHandle := xmlChild(request, "SpaceHandle")
		name := xmlText(xmlFind(spaceHandle, "Name"))
		if name == "" {
			name = user.Email
		}
		objectCID := storageHexCID(name)
		if xmlText(xmlFind(spaceHandle, "NameSpace")) == "MyCidStuff" {
			if converted, ok := hexCIDFromDecimal(name); ok {
				objectCID = converted
			}
		}
		out.WriteString(`<SpaceVersion><HasNewItem>false</HasNewItem><LastModifiedDate>` + storageTime(time.Now()) + `</LastModifiedDate><ResourceID>` + xmlEscape(objectCID+"!blog") + `</ResourceID><Alias><Name>` + xmlEscape(name) + `</Name></Alias></SpaceVersion>`)
	}
	out.WriteString(`</GetItemVersionResult></GetItemVersionResponse>`)
	return out.String()
}

func (s *Server) renderStorageGetProfile(r *http.Request, ns string, user *User, cid string, actionXML *xmlNode) (string, error) {
	if xmlChild(actionXML, "profileHandle") == nil {
		return "", errors.New("Missing profile handle")
	}
	if err := validateStorageAlias(actionXML, "profileHandle", user, cid); err != nil {
		return "", err
	}
	profile, err := s.store.EnsureStorageProfile(user.Email)
	if err != nil {
		return "", err
	}
	tile, err := s.store.UserTile(user.Email)
	if err != nil {
		return "", err
	}
	linkedTile := false
	if tile != nil {
		linkedTile, err = s.store.HasStorageRelationship(user.Email, storageObjectID(user.Email, "118"), storageObjectID(user.Email, "205"))
		if err != nil {
			return "", err
		}
	}
	modified := storageTime(profile.Modified)
	base := s.msgrConfigBaseURL(r)
	staticURL := base + "/storage/usertile/" + cid + "/static"
	var out strings.Builder
	out.WriteString(`<GetProfileResponse xmlns="` + ns + `"><GetProfileResult><ResourceID>` + xmlEscape(storageObjectID(user.Email, "106")) + `</ResourceID><DateModified>` + modified + `</DateModified><ExpressionProfile><ResourceID>` + xmlEscape(storageObjectID(user.Email, "118")) + `</ResourceID><DateModified>` + modified + `</DateModified><Version>205</Version><Flags>0</Flags>`)
	if tile != nil && linkedTile {
		out.WriteString(`<Photo><ResourceID>` + xmlEscape(storageObjectID(user.Email, "205")) + `</ResourceID><Name>User Tile</Name><DateModified>` + storageTime(tile.UpdatedAt) + `</DateModified><DocumentStreams><DocumentStream><DocumentStreamName>UserTileStatic</DocumentStreamName><MimeType>` + xmlEscape(tile.MimeType) + `</MimeType><DataSize>` + intString(len(tile.StaticData)) + `</DataSize><PreAuthURL>` + xmlEscape(staticURL) + `</PreAuthURL><DocumentStreamType>UserTileStatic</DocumentStreamType></DocumentStream>`)
		if len(tile.DynamicData) != 0 {
			out.WriteString(`<DocumentStream><DocumentStreamName>UserTileDynamic</DocumentStreamName><MimeType>` + xmlEscape(tile.DynamicMimeType) + `</MimeType><DataSize>` + intString(len(tile.DynamicData)) + `</DataSize><PreAuthURL>` + xmlEscape(base+"/storage/usertile/"+cid+"/dynamic") + `</PreAuthURL><DocumentStreamType>UserTileDynamic</DocumentStreamType></DocumentStream>`)
		}
		out.WriteString(`<DocumentStream><DocumentStreamName>UserTileSmall</DocumentStreamName><MimeType>image/png</MimeType><DataSize>` + intString(len(tile.SmallData)) + `</DataSize><PreAuthURL>` + xmlEscape(base+"/storage/usertile/"+cid+"/small") + `</PreAuthURL><DocumentStreamType>Named</DocumentStreamType></DocumentStream></DocumentStreams></Photo>`)
	}
	out.WriteString(`<PersonalStatus>` + xmlEscape(profile.PersonalStatus) + `</PersonalStatus><PersonalStatusLastModified>` + storageTime(profile.PersonalStatusModified) + `</PersonalStatusLastModified><DisplayName>` + xmlEscape(user.DisplayName) + `</DisplayName><DisplayNameLastModified>` + storageTime(profile.DisplayNameModified) + `</DisplayNameLastModified>`)
	publicStaticURL := ""
	if tile != nil && linkedTile {
		publicStaticURL = staticURL
	}
	out.WriteString(`<StaticUserTilePublicURL>` + xmlEscape(publicStaticURL) + `</StaticUserTilePublicURL></ExpressionProfile></GetProfileResult></GetProfileResponse>`)
	return out.String(), nil
}

func (s *Server) handleStorageShareItem(ns string, user *User, actionXML *xmlNode) (string, error) {
	resourceID := xmlText(xmlChild(actionXML, "resourceID"))
	displayName := xmlText(xmlChild(actionXML, "displayName"))
	if resourceID == "" || len(resourceID) > 256 || len(displayName) == 0 || len(displayName) > 256 {
		return "", errors.New("Invalid shared item")
	}
	profileID := storageObjectID(user.Email, "106")
	expressionID := storageObjectID(user.Email, "118")
	if !strings.EqualFold(resourceID, profileID) && !strings.EqualFold(resourceID, expressionID) {
		return "", errors.New("Storage resource does not exist")
	}
	if _, err := s.store.EnsureStorageProfile(user.Email); err != nil {
		return "", err
	}
	canonical := profileID
	if strings.EqualFold(resourceID, expressionID) {
		canonical = expressionID
	}
	if err := s.store.ShareStorageItem(user.Email, canonical, displayName); err != nil {
		return "", err
	}
	return `<ShareItemResponse xmlns="` + ns + `"><ShareItemResult>shared</ShareItemResult></ShareItemResponse>`, nil
}

func (s *Server) renderStorageCreateProfile(ns string, user *User, cid string, actionXML *xmlNode) (string, error) {
	expression := xmlFind(xmlChild(actionXML, "profile"), "ExpressionProfile")
	if expression == nil {
		return "", errors.New("Missing expression profile")
	}
	personalStatus := xmlText(xmlChild(expression, "PersonalStatus"))
	if len(personalStatus) > 512 {
		return "", errors.New("Personal status is too long")
	}
	if personalStatus != "" {
		if err := s.store.UpdateStorageProfile(user.Email, nil, &personalStatus); err != nil {
			return "", err
		}
		s.syncStorageProfilePresence(user.Email, nil, &personalStatus)
	} else if _, err := s.store.EnsureStorageProfile(user.Email); err != nil {
		return "", err
	}
	return `<CreateProfileResponse xmlns="` + ns + `"><CreateProfileResult>` + xmlEscape(storageObjectID(user.Email, "118")) + `</CreateProfileResult></CreateProfileResponse>`, nil
}

func (s *Server) renderStorageUpdateProfile(ns string, user *User, cid string, actionXML *xmlNode) (string, error) {
	profileXML := xmlChild(actionXML, "profile")
	resourceID := xmlText(xmlChild(profileXML, "ResourceID"))
	if resourceID == "" || !strings.EqualFold(resourceID, storageObjectID(user.Email, "106")) {
		return "", errors.New("Profile does not exist")
	}
	expression := xmlFind(profileXML, "ExpressionProfile")
	if expression == nil {
		return "", errors.New("Missing expression profile")
	}
	var displayName, personalStatus *string
	if node := xmlChild(expression, "DisplayName"); node != nil {
		value := xmlText(node)
		if len(value) > 512 {
			return "", errors.New("Display name is too long")
		}
		if value == "" {
			value = user.Email
		}
		displayName = &value
	}
	if node := xmlChild(expression, "PersonalStatus"); node != nil {
		value := xmlText(node)
		if len(value) > 512 {
			return "", errors.New("Personal status is too long")
		}
		personalStatus = &value
	}
	deleteAttributes := xmlFind(xmlChild(actionXML, "profileAttributesToDelete"), "ExpressionProfileAttributes")
	if deleteAttributes != nil {
		if strings.EqualFold(xmlText(xmlChild(deleteAttributes, "DisplayName")), "true") {
			fallback := user.Email
			displayName = &fallback
		}
		if strings.EqualFold(xmlText(xmlChild(deleteAttributes, "PersonalStatus")), "true") {
			empty := ""
			personalStatus = &empty
		}
	}
	if err := s.store.UpdateStorageProfile(user.Email, displayName, personalStatus); err != nil {
		return "", err
	}
	s.syncStorageProfilePresence(user.Email, displayName, personalStatus)
	return `<UpdateProfileResponse xmlns="` + ns + `" />`, nil
}

func (s *Server) syncStorageProfilePresence(email string, displayName, personalStatus *string) {
	if s.hub == nil {
		return
	}
	if personalStatus != nil {
		old := s.hub.userUUXPayload(email)
		s.hub.setUserUUX(email, replaceDataPayloadPSM(old, *personalStatus))
		s.hub.broadcastUUX(email)
	}
	if displayName != nil {
		s.hub.broadcastPresence(email)
	}
}

func replaceDataPayloadPSM(payload []byte, psm string) []byte {
	if len(payload) == 0 {
		return []byte(`<Data><PSM>` + xmlEscape(psm) + `</PSM><CurrentMedia></CurrentMedia></Data>`)
	}
	text := string(payload)
	open := "<PSM>"
	close := "</PSM>"
	if start := strings.Index(text, open); start >= 0 {
		valueStart := start + len(open)
		if end := strings.Index(text[valueStart:], close); end >= 0 {
			return []byte(text[:valueStart] + xmlEscape(psm) + text[valueStart+end:])
		}
	}
	if selfClosed := strings.Index(text, "<PSM/>"); selfClosed >= 0 {
		return []byte(text[:selfClosed] + open + xmlEscape(psm) + close + text[selfClosed+len("<PSM/>"):])
	}
	if end := strings.LastIndex(text, "</Data>"); end >= 0 {
		return []byte(text[:end] + open + xmlEscape(psm) + close + text[end:])
	}
	return []byte(`<Data><PSM>` + xmlEscape(psm) + `</PSM><CurrentMedia></CurrentMedia></Data>`)
}

func (s *Server) handleStorageCreateRelationships(ns string, user *User, actionXML *xmlNode) (string, error) {
	relationships := xmlChildren(xmlChild(actionXML, "relationships"), "Relationship")
	if len(relationships) == 0 {
		return "", errors.New("Missing relationships")
	}
	sourceID := storageObjectID(user.Email, "118")
	targetID := storageObjectID(user.Email, "205")
	tile, err := s.store.UserTile(user.Email)
	if err != nil {
		return "", err
	}
	for _, relationship := range relationships {
		if xmlText(xmlChild(relationship, "RelationshipName")) != "ProfilePhoto" ||
			xmlText(xmlChild(relationship, "SourceType")) != "SubProfile" ||
			xmlText(xmlChild(relationship, "TargetType")) != "Photo" {
			return "", errors.New("Unsupported storage relationship")
		}
		if !strings.EqualFold(xmlText(xmlChild(relationship, "SourceID")), sourceID) ||
			!strings.EqualFold(xmlText(xmlChild(relationship, "TargetID")), targetID) {
			return "", errors.New("Storage resource does not exist")
		}
		if tile == nil {
			return "", errors.New("Storage resource does not exist")
		}
		if err := s.store.SaveStorageRelationship(user.Email, sourceID, targetID, "ProfilePhoto"); err != nil {
			return "", err
		}
	}
	return `<CreateRelationshipsResponse xmlns="` + ns + `" />`, nil
}

func (s *Server) handleStorageDeleteRelationships(ns string, user *User, cid string, actionXML *xmlNode) (string, error) {
	sourceHandle := xmlChild(actionXML, "sourceHandle")
	if sourceHandle == nil {
		return "", errors.New("Missing source handle")
	}
	targets := xmlChildren(xmlChild(actionXML, "targetHandles"), "ObjectHandle")
	if len(targets) == 0 {
		return "", errors.New("Missing target handles")
	}
	profileID := storageObjectID(user.Email, "118")
	tileID := storageObjectID(user.Email, "205")
	sourceID := xmlText(xmlChild(sourceHandle, "ResourceID"))
	if sourceID != "" {
		if !strings.EqualFold(sourceID, profileID) {
			return "", errors.New("Storage resource does not exist")
		}
	} else {
		if xmlText(xmlChild(sourceHandle, "RelationshipName")) != "/UserTiles" {
			return "", errors.New("Unsupported storage relationship")
		}
		if err := validateStorageAlias(actionXML, "sourceHandle", user, cid); err != nil {
			return "", err
		}
		sourceID = profileID
	}
	for _, target := range targets {
		targetID := xmlText(xmlChild(target, "ResourceID"))
		if !strings.EqualFold(targetID, tileID) {
			return "", errors.New("Storage resource does not exist")
		}
		if err := s.store.DeleteStorageRelationship(user.Email, sourceID, tileID); err != nil {
			return "", err
		}
	}
	return `<DeleteRelationshipsResponse xmlns="` + ns + `" />`, nil
}

func (s *Server) renderStorageFindDocuments(ns string, user *User, cid string, actionXML *xmlNode) (string, error) {
	if xmlChild(actionXML, "objectHandle") == nil {
		return "", errors.New("Missing object handle")
	}
	if err := validateStorageAlias(actionXML, "objectHandle", user, cid); err != nil {
		return "", err
	}
	tile, err := s.store.UserTile(user.Email)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	out.WriteString(`<FindDocumentsResponse xmlns="` + ns + `"><FindDocumentsResult>`)
	if tile != nil {
		out.WriteString(`<Document xsi:type="Photo"><ResourceID>` + xmlEscape(storageObjectID(user.Email, "205")) + `</ResourceID><Name>User Tile</Name><WhenTaken>0001-01-01T00:00:00</WhenTaken></Document>`)
	}
	out.WriteString(`</FindDocumentsResult></FindDocumentsResponse>`)
	return out.String(), nil
}

func (s *Server) handleStorageDocument(ns string, user *User, cid string, actionXML *xmlNode, create bool) (string, error) {
	document := xmlFind(actionXML, "document")
	if document == nil {
		document = xmlFind(actionXML, "Document")
	}
	if document == nil {
		return "", errors.New("Missing document")
	}
	relationship := ""
	if create {
		if xmlChild(actionXML, "parentHandle") == nil {
			return "", errors.New("Missing parent handle")
		}
		if err := validateStorageAlias(actionXML, "parentHandle", user, cid); err != nil {
			return "", err
		}
		relationship = xmlText(xmlChild(actionXML, "relationshipName"))
		parentRelationship := xmlText(xmlChild(xmlChild(actionXML, "parentHandle"), "RelationshipName"))
		switch relationship {
		case "Messenger User Tile":
			if parentRelationship != "/UserTiles" {
				return "", errors.New("Invalid document parent")
			}
		case "ProfilePhoto":
			if parentRelationship != "/MyProfile/ExpressionProfile" {
				return "", errors.New("Invalid document parent")
			}
		default:
			return "", errors.New("Unsupported document relationship")
		}
	}
	if !create {
		resourceID := xmlText(xmlChild(document, "ResourceID"))
		if resourceID == "" || !strings.EqualFold(resourceID, storageObjectID(user.Email, "205")) {
			return "", errors.New("Document does not exist")
		}
	}
	streams := xmlChildren(xmlChild(document, "DocumentStreams"), "DocumentStream")
	var data, dynamicData []byte
	dynamicMimeType := ""
	for _, stream := range streams {
		streamType := xmlText(xmlChild(stream, "DocumentStreamType"))
		if streamType != "UserTileStatic" && streamType != "UserTileDynamic" {
			continue
		}
		encodedData := strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, xmlText(xmlChild(stream, "Data")))
		decoded, err := base64.StdEncoding.DecodeString(encodedData)
		if err != nil {
			return "", errors.New("Invalid document data")
		}
		if len(decoded) == 0 || len(decoded) > maxUserTileBytes {
			return "", errors.New("Invalid document size")
		}
		if streamType == "UserTileStatic" {
			data = decoded
			continue
		}
		mimeType := strings.ToLower(strings.TrimSpace(xmlText(xmlChild(stream, "MimeType"))))
		if mimeType == "cab" {
			mimeType = "application/vnd.ms-cab-compressed"
		}
		if mimeType != "application/vnd.ms-cab-compressed" {
			return "", errors.New("Unsupported dynamic user tile type")
		}
		dynamicData = decoded
		dynamicMimeType = mimeType
	}
	if data == nil {
		if create && len(streams) == 0 {
			if relationship == "Messenger User Tile" {
				if err := s.store.SaveStorageRelationship(user.Email, storageObjectID(user.Email, "118"), storageObjectID(user.Email, "205"), "/UserTiles"); err != nil {
					return "", err
				}
			}
			return `<CreateDocumentResponse xmlns="` + ns + `"><CreateDocumentResult>` + xmlEscape(storageObjectID(user.Email, "205")) + `</CreateDocumentResult></CreateDocumentResponse>`, nil
		}
		return "", errors.New("Missing user tile data")
	}
	if !create {
		existing, err := s.store.UserTile(user.Email)
		if err != nil {
			return "", err
		}
		if existing == nil {
			return "", errors.New("Document does not exist")
		}
	}
	mimeType, small, err := processUserTile(data)
	if err != nil {
		return "", err
	}
	if err := s.store.SaveUserTile(user.Email, mimeType, data, small, dynamicMimeType, dynamicData); err != nil {
		return "", err
	}
	s.hub.broadcastPresence(user.Email)
	if create && relationship == "Messenger User Tile" {
		if err := s.store.SaveStorageRelationship(user.Email, storageObjectID(user.Email, "118"), storageObjectID(user.Email, "205"), "/UserTiles"); err != nil {
			return "", err
		}
	}
	if !create {
		return `<UpdateDocumentResponse xmlns="` + ns + `" />`, nil
	}
	return `<CreateDocumentResponse xmlns="` + ns + `"><CreateDocumentResult>` + xmlEscape(storageObjectID(user.Email, "205")) + `</CreateDocumentResult></CreateDocumentResponse>`, nil
}

var userTileDecodeBudget = make(chan struct{}, 4)

func processUserTile(data []byte) (string, []byte, error) {
	userTileDecodeBudget <- struct{}{}
	defer func() { <-userTileDecodeBudget }()
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", nil, errors.New("Unsupported image format")
	}
	if config.Width <= 0 || config.Height <= 0 || config.Width > 1024 || config.Height > 1024 {
		return "", nil, errors.New("Unsupported image dimensions")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", nil, errors.New("Unsupported image format")
	}
	small := image.NewNRGBA(image.Rect(0, 0, 21, 21))
	bounds := img.Bounds()
	for y := 0; y < 21; y++ {
		sy := bounds.Min.Y + y*bounds.Dy()/21
		for x := 0; x < 21; x++ {
			sx := bounds.Min.X + x*bounds.Dx()/21
			small.Set(x, y, img.At(sx, sy))
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, small); err != nil {
		return "", nil, err
	}
	return "image/" + format, encoded.Bytes(), nil
}

func (s *Server) handleStorageUserTile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/storage/usertile/"), "/")
	if len(parts) != 2 || parts[0] == "" || (parts[1] != "static" && parts[1] != "small" && parts[1] != "dynamic") {
		http.NotFound(w, r)
		return
	}
	tile, err := s.store.UserTileByCID(parts[0])
	if err != nil || tile == nil {
		http.NotFound(w, r)
		return
	}
	data := tile.StaticData
	contentType := tile.MimeType
	if parts[1] == "small" {
		data = tile.SmallData
		contentType = "image/png"
	} else if parts[1] == "dynamic" {
		data = tile.DynamicData
		contentType = tile.DynamicMimeType
	}
	if len(data) == 0 || contentType == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=60")
	_, _ = w.Write(data)
}

func intString(value int) string {
	return strconv.Itoa(value)
}
