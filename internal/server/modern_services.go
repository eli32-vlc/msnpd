package server

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const directoryServiceNamespace = "http://profile.live.com/"

func writeSOAPText(w http.ResponseWriter, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, body)
}

func requestUsesSOAP12(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/soap+xml")
}

func soapResponseContentType(soap12 bool) string {
	if soap12 {
		return "application/soap+xml; charset=utf-8"
	}
	return "text/xml; charset=utf-8"
}

func soapEnvelopeNamespace(soap12 bool) string {
	if soap12 {
		return "http://www.w3.org/2003/05/soap-envelope"
	}
	return "http://schemas.xmlsoap.org/soap/envelope/"
}

func soapEnvelopeWithHeader(soap12 bool, header, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="` + soapEnvelopeNamespace(soap12) + `" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Header>` + header + `</soap:Header><soap:Body>` + body + `</soap:Body></soap:Envelope>`
}

func soapEnvelope(soap12 bool, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="` + soapEnvelopeNamespace(soap12) + `" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body>` + body + `</soap:Body></soap:Envelope>`
}

func (s *Server) authenticateSOAPTicket(body []byte, domain string) (*User, soapRequestInfo, error) {
	info, err := parseSOAPRequest(body)
	if err != nil {
		return nil, info, err
	}
	user, err := s.store.AuthenticateTokenIdentity(passportTicket(info.ticketToken), domain)
	if err != nil {
		return nil, info, err
	}
	return user, info, nil
}

func readSOAPBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil, false
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "text/xml") && !strings.HasPrefix(contentType, "application/soap+xml") {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return body, true
}

func renderDirectoryIDFields(id *xmlNode, cid string) string {
	ns1 := xmlText(xmlChild(id, "Ns1"))
	if ns1 == "" {
		ns1 = "Cid"
	}
	return `<Ns1>` + xmlEscape(ns1) + `</Ns1><V1 xsi:type="xsd:long">` + xmlEscape(cid) + `</V1><Ns2>Unspecified</Ns2>`
}

func renderDirectoryID(id *xmlNode, cid string) string {
	return `<Id>` + renderDirectoryIDFields(id, cid) + `</Id>`
}

func directoryCoreProfileAttribute(out *strings.Builder, name, value string) {
	out.WriteString(`<A><N>` + xmlEscape(name) + `</N><V xsi:type="xsd:string">` + xmlEscape(value) + `</V></A>`)
}

func (s *Server) renderDirectoryProfileView(r *http.Request, requester *User, target *User, viewName string) (string, error) {
	allowed := strings.EqualFold(requester.Email, target.Email)
	if !allowed {
		var err error
		allowed, err = s.store.AllowsContact(target.Email, requester.Email)
		if err != nil {
			return "", err
		}
	}
	if !allowed {
		return "", nil
	}
	profile, err := s.store.EnsureStorageProfile(target.Email)
	if err != nil {
		return "", err
	}
	cid := deterministicCID(target.Email)
	var out strings.Builder
	out.WriteString(`<View><ViewName>` + xmlEscape(viewName) + `</ViewName><ViewVersion>1</ViewVersion><Attributes>`)
	directoryCoreProfileAttribute(&out, "PublicProfile.ResourceId", storageObjectID(target.Email, "106"))
	directoryCoreProfileAttribute(&out, "ExpressionProfile.ResourceId", storageObjectID(target.Email, "118"))
	directoryCoreProfileAttribute(&out, "PublicProfile.DisplayName", target.DisplayName)
	directoryCoreProfileAttribute(&out, "PublicProfile.DisplayName.LastModified", storageTime(profile.DisplayNameModified))
	directoryCoreProfileAttribute(&out, "PublicProfile.DisplayLastName", "")
	directoryCoreProfileAttribute(&out, "PublicProfile.DisplayLastName.LastModified", storageTime(profile.DisplayNameModified))
	directoryCoreProfileAttribute(&out, "ExpressionProfile.DisplayName", target.DisplayName)
	directoryCoreProfileAttribute(&out, "ExpressionProfile.DisplayName.LastModified", storageTime(profile.DisplayNameModified))
	directoryCoreProfileAttribute(&out, "ExpressionProfile.PersonalStatus", profile.PersonalStatus)
	directoryCoreProfileAttribute(&out, "ExpressionProfile.PersonalStatus.LastModified", storageTime(profile.PersonalStatusModified))
	directoryCoreProfileAttribute(&out, "LastModified", storageTime(profile.Modified))
	directoryCoreProfileAttribute(&out, "LCid", "1033")
	directoryCoreProfileAttribute(&out, "ProfilePage", s.msgrConfigBaseURL(r)+"/directory/profile?cid="+cid)
	if tile, err := s.store.UserTile(target.Email); err != nil {
		return "", err
	} else if tile != nil {
		linked, err := s.store.HasStorageRelationship(target.Email, storageObjectID(target.Email, "118"), storageObjectID(target.Email, "205"))
		if err != nil {
			return "", err
		}
		if linked {
			directoryCoreProfileAttribute(&out, "PictureProfile.UserTileStatic.ResourceId", storageObjectID(target.Email, "205"))
			directoryCoreProfileAttribute(&out, "UserTileStaticUrl", s.msgrConfigBaseURL(r)+"/storage/usertile/"+cid+"/static")
		}
	}
	out.WriteString(`</Attributes></View>`)
	return out.String(), nil
}

func directoryRequestIDs(actionXML *xmlNode, many bool) []*xmlNode {
	request := xmlChild(actionXML, "request")
	if many {
		return xmlChildren(xmlChild(request, "Ids"), "ProfileId")
	}
	if id := xmlChild(request, "Id"); id != nil {
		return []*xmlNode{id}
	}
	return nil
}

func (s *Server) directoryUserForID(requester *User, id *xmlNode) (*User, string, error) {
	if !strings.EqualFold(xmlText(xmlChild(id, "Ns1")), "Cid") {
		return nil, "", nil
	}
	cid := xmlText(xmlChild(id, "V1"))
	if cid == "" {
		return nil, "", nil
	}
	if cid == deterministicCID(requester.Email) {
		return requester, cid, nil
	}
	target, err := s.store.UserByCID(cid)
	if err != nil {
		return nil, cid, nil
	}
	return target, cid, nil
}

func (s *Server) handleDirectoryService(w http.ResponseWriter, r *http.Request) {
	body, ok := readSOAPBody(w, r)
	if !ok {
		return
	}
	soap12 := requestUsesSOAP12(r)
	user, info, err := s.authenticateSOAPTicket(body, tokenDomainDirectory)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	many := info.action == "GetMany"
	if info.action != "Get" && !many && info.action != "Set" {
		writeSOAPFault(w, "Unsupported SOAP action")
		return
	}
	request := xmlChild(info.actionXML, "request")
	viewName := xmlText(xmlChild(request, "ViewName"))
	if viewName == "" {
		viewName = "WLX.DC.CoreProfile"
	}
	ids := directoryRequestIDs(info.actionXML, many)
	if len(ids) == 0 {
		writeSOAPFault(w, "Missing profile identifier")
		return
	}
	if len(ids) > 256 {
		writeSOAPFault(w, "too many profile identifiers")
		return
	}
	views := make([]string, len(ids))
	renderedIDs := make([]string, len(ids))
	for i, id := range ids {
		target, cid, err := s.directoryUserForID(user, id)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		renderedIDs[i] = renderDirectoryID(id, cid)
		if target != nil {
			views[i], err = s.renderDirectoryProfileView(r, user, target, viewName)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
	}
	var result strings.Builder
	result.WriteString(`<CallStatistics><ServerName>msnpd</ServerName><ElapsedMilliseconds>0</ElapsedMilliseconds></CallStatistics>`)
	result.WriteString(renderedIDs[0])
	result.WriteString(views[0])
	if many {
		var idsXML, viewsXML strings.Builder
		for i, id := range ids {
			idsXML.WriteString(`<ProfileId>`)
			idsXML.WriteString(renderDirectoryIDFields(id, xmlText(xmlChild(id, "V1"))))
			idsXML.WriteString(`</ProfileId>`)
			if views[i] == "" {
				viewsXML.WriteString(`<View xsi:nil="true"/>`)
			} else {
				viewsXML.WriteString(views[i])
			}
		}
		result.Reset()
		result.WriteString(`<CallStatistics><ServerName>msnpd</ServerName><ElapsedMilliseconds>0</ElapsedMilliseconds></CallStatistics><Ids>`)
		result.WriteString(idsXML.String())
		result.WriteString(`</Ids><Views>`)
		result.WriteString(viewsXML.String())
		result.WriteString(`</Views>`)
	}
	action := info.action
	if action == "Set" {
		writeSOAPText(w, soapResponseContentType(soap12), soapEnvelope(soap12, `<SetResponse xmlns="`+directoryServiceNamespace+`">`+result.String()+`</SetResponse>`))
		return
	}
	writeSOAPText(w, soapResponseContentType(soap12), soapEnvelope(soap12, `<`+action+`Response xmlns="`+directoryServiceNamespace+`"><`+action+`Result>`+result.String()+`</`+action+`Result></`+action+`Response>`))
}

func (s *Server) handleWhatsUpService(w http.ResponseWriter, r *http.Request) {
	body, ok := readSOAPBody(w, r)
	if !ok {
		return
	}
	soap12 := requestUsesSOAP12(r)
	_, info, err := s.authenticateSOAPTicket(body, tokenDomainWhatsUp)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if info.action != "GetContactsRecentActivity" && info.action != "GetBatchRecentActivity" {
		writeSOAPFault(w, "Unsupported SOAP action")
		return
	}
	feedURL := s.msgrConfigBaseURL(r) + "/whatsnew/feed.xml"
	result := `<Activities/><Templates/><FeedUrl>` + xmlEscape(feedURL) + `</FeedUrl>`
	response := `<` + info.action + `Response xmlns="http://www.msn.com/webservices/AddressBook">` + result + `</` + info.action + `Response>`
	if info.action == "GetContactsRecentActivity" {
		response = `<` + info.action + `Response xmlns="http://www.msn.com/webservices/AddressBook"><` + info.action + `Result>` + result + `</` + info.action + `Result></` + info.action + `Response>`
	}
	header := `<WNServiceHeader xmlns="http://www.msn.com/webservices/AddressBook"><Version>15.01.1408.0000</Version><CacheKeyChanged>false</CacheKeyChanged><PreferredHostName>` + xmlEscape(s.cfg.PublicHost) + `</PreferredHostName></WNServiceHeader>`
	writeSOAPText(w, soapResponseContentType(soap12), soapEnvelopeWithHeader(soap12, header, response))
}

func (s *Server) handleWhatsUpFeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeSOAPText(w, "application/rss+xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Windows Live activities</title><link>`+xmlEscape(s.msgrConfigBaseURL(r))+`</link><description>No recent activities</description></channel></rss>`)
}

func parseLiveUsersStatusPath(path string) (string, bool) {
	if !strings.HasPrefix(path, "/Users(") || !strings.HasSuffix(path, ")/Status") {
		return "", false
	}
	cid := strings.TrimSuffix(strings.TrimPrefix(path, "/Users("), ")/Status")
	_, err := strconv.ParseInt(cid, 10, 64)
	return cid, err == nil
}

func (s *Server) handleLiveAtomStatus(w http.ResponseWriter, r *http.Request) {
	cid, ok := parseLiveUsersStatusPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if contentType := strings.ToLower(r.Header.Get("Content-Type")); !strings.HasPrefix(contentType, "application/atom+xml") && !strings.HasPrefix(contentType, "text/xml") {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authorization, "WLID1.0 ") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	user, err := s.store.AuthenticateTokenIdentity(passportTicket(strings.TrimSpace(strings.TrimPrefix(authorization, "WLID1.0 "))), tokenDomainRPST)
	if err != nil || deterministicCID(user.Email) != cid {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	entry, err := parseXMLTree(body)
	if err != nil || entry == nil || entry.name != "entry" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	titleNode := xmlChild(entry, "title")
	if titleNode == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	personalStatus := xmlText(titleNode)
	if len(personalStatus) > 512 {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if err := s.store.UpdateStorageProfile(user.Email, nil, &personalStatus); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.syncStorageProfilePresence(user.Email, nil, &personalStatus)
	updated := storageTime(time.Now())
	response := `<?xml version="1.0" encoding="utf-8"?><entry xmlns="http://www.w3.org/2005/Atom" xmlns:live="http://api.live.com/schemas"><id>urn:cid:` + xmlEscape(cid) + `:status</id><updated>` + xmlEscape(updated) + `</updated><live:legacyPsm>` + xmlEscape(personalStatus) + `</live:legacyPsm><title>` + xmlEscape(personalStatus) + `</title></entry>`
	writeSOAPText(w, "application/atom+xml; type=entry; charset=utf-8", response)
}
