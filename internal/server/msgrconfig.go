package server

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func validMsgrConfigHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	hostname := host
	if bare, _, err := net.SplitHostPort(host); err == nil {
		hostname = bare
	}
	if strings.Trim(hostname, "[]") == "" {
		return false
	}
	for _, r := range host {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			continue
		}
		switch r {
		case '-', '.', '_', ':', '[', ']', '%':
			continue
		default:
			return false
		}
	}
	return true
}

func (s *Server) configuredMsgrConfigPublicURL() *url.URL {
	if !validHTTPAuthPublicURL(s.cfg.HTTPAuthPublicURL) {
		return nil
	}
	u, err := url.Parse(s.cfg.HTTPAuthPublicURL)
	if err != nil {
		return nil
	}
	return u
}

func (s *Server) msgrConfigHost(r *http.Request) string {
	if u := s.configuredMsgrConfigPublicURL(); u != nil {
		return u.Host
	}
	if validMsgrConfigHost(r.Host) {
		return r.Host
	}
	if host := s.publicServiceAddr("httpauth", s.cfg.HTTPAuthAddr); validMsgrConfigHost(host) {
		return host
	}
	return "127.0.0.1"
}

func (s *Server) msgrConfigBaseURL(r *http.Request) string {
	if u := s.configuredMsgrConfigPublicURL(); u != nil {
		return u.Scheme + "://" + u.Host
	}
	scheme := "http"
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	if s.cfg.HTTPAuthTLSCert != "" || strings.EqualFold(strings.TrimSpace(proto), "https") {
		scheme = "https"
	}
	return scheme + "://" + s.msgrConfigHost(r)
}

func msgrConfigTrustedDomain(host string) string {
	if bare, _, err := net.SplitHostPort(host); err == nil {
		host = bare
	}
	return strings.Trim(host, "[]")
}

func msgrConfigP2P() string {
	return `<P2PConfig><ObjectStore><SendDelay>1</SendDelay></ObjectStore></P2PConfig>`
}

func msgrConfigErrorTable(modern bool) string {
	p2p := ``
	if modern {
		p2p = `<Feature type="3" name="P2P"><Entry hr="0x82000016" action="3"/><Entry hr="0x82000017" action="3"/><Entry hr="0x82000024" action="3"/></Feature>`
	}
	return `<ErrorResponseTable><Feature type="0" name="Login"><Entry hr="0x80004002" action="3"/><Entry hr="0x80004004" action="3"/><Entry hr="0x80004005" action="3"/><Entry hr="0x80048820" action="3"/><Entry hr="0x80048823" action="3"/><Entry hr="0x80072EE7" action="3"/><Entry hr="0x80072EFD" action="3"/><Entry hr="0x80072EFF" action="3"/><Entry hr="0x81000306" action="3"/><Entry hr="0x81000314" action="3"/><Entry hr="0x81000362" action="3"/><Entry hr="0x81000378" action="3"/><Entry hr="0x81000395" action="3"/></Feature><Feature type="2" name="MapFile"><Entry hr="0x810003F1" action="3"/><Entry hr="0x810003F6" action="3"/></Feature>` + p2p + `</ErrorResponseTable>`
}

func msgrConfigSearch() string {
	return `<MSNSearch><DesktopInstallURL>https://duckduckgo.com/?q=$QUERY$&amp;ia=web</DesktopInstallURL><ImagesURL>https://duckduckgo.com/?q=$QUERY$&amp;ia=images</ImagesURL><NearMeURL>https://duckduckgo.com/?q=$QUERY$&amp;ia=web</NearMeURL><NewsURL>https://duckduckgo.com/?q=$QUERY$+news&amp;ia=news</NewsURL><PeopleSearchURL>https://duckduckgo.com/?q=$QUERY$+people&amp;ia=web</PeopleSearchURL><PeopleSearchSiteID>73625</PeopleSearchSiteID><SearchKidsURL>https://duckduckgo.com/?q=$QUERY$&amp;ia=web</SearchKidsURL><SearchURL>https://duckduckgo.com/?q=$QUERY$&amp;ia=web</SearchURL><SharedSearchURL>https://duckduckgo.com/?q=$QUERY$&amp;ia=web</SharedSearchURL><SharedSearchURL2>https://duckduckgo.com/?q=$QUERY$&amp;ia=web</SharedSearchURL2></MSNSearch>`
}

func (s *Server) renderMsgrConfig(r *http.Request, modern bool) string {
	baseURL := s.msgrConfigBaseURL(r)
	trustedDomain := msgrConfigTrustedDomain(s.msgrConfigHost(r))
	var out strings.Builder
	out.WriteString(`<?xml version="1.0" encoding="utf-8"?><MsgrConfig><Simple><Config><ExpiresInDays>0</ExpiresInDays></Config>`)
	if modern {
		out.WriteString(msgrConfigP2P())
	}
	out.WriteString(`<DisablePhoneDialer>1</DisablePhoneDialer>`)
	if modern {
		out.WriteString(`<GetItemVersionForUnknown>false</GetItemVersionForUnknown><MinFlashPlayer BuildNumber="28" MajorVersion="9" MinorVersion="0"/>`)
	} else {
		out.WriteString(`<MinFlashPlayer BuildNumber="60" MajorVersion="7" MinorVersion="0"/>`)
	}
	out.WriteString(`<Relay><Enabled>0</Enabled><MaxCallLength>0</MaxCallLength><TimeoutToFallback>7000</TimeoutToFallback></Relay>`)
	if modern {
		out.WriteString(`<Contacts><Client ZombieServerDetectDelay="1800" ZombieServerDetectInterval="30" ZombieServerDetectResumeDelay="1800"/><Server ZombieServerDetectDelay="900" ZombieServerDetectResumeDelay="900" ZombieServerDetectConnectDelay="900" ZombieServerDetectLongDelay="900"/></Contacts>`)
	}
	out.WriteString(`<TrustedDomains><domain name="` + xmlEscape(trustedDomain) + `"/></TrustedDomains>`)
	out.WriteString(msgrConfigErrorTable(modern))
	if modern {
		out.WriteString(`<USBDevices><Device VID="0x045e" PID="0x0719"/><Device VID="0x045e" PID="0x0722"/><Device VID="0x041e" PID="0x4080"/></USBDevices><AnonymousIMSettings><SettingsPage URL="` + xmlEscape(baseURL) + `/" SiteID="76215"/></AnonymousIMSettings>`)
	}
	out.WriteString(`</Simple><TabConfig><msntabsettings><oemtotallimit>0</oemtotallimit><oemdisplaylimit>0</oemdisplaylimit></msntabsettings><msntabdata></msntabdata></TabConfig><AbchCfg><abchconfig><url>` + xmlEscape(baseURL) + `/abservice/abservice.asmx</url></abchconfig></AbchCfg>`)
	if !modern {
		out.WriteString(`<AdMainConfig><AdDownloadTimeInMinutes>120</AdDownloadTimeInMinutes><AdMainCfg>` + xmlEscape(baseURL) + `/etc/text-ad-service</AdMainCfg></AdMainConfig><AdPhoneConfig>` + xmlEscape(baseURL) + `/etc/text-ad-service</AdPhoneConfig>`)
	}
	if modern {
		out.WriteString(`<LocalizedConfig Market="en-US"><AdMainConfig><TextAdRotation>0</TextAdRotation><TextAdRefresh>0</TextAdRefresh><TextAdServer>` + xmlEscape(baseURL) + `/etc/text-ad-service</TextAdServer></AdMainConfig><AppDirConfig>`)
	} else {
		out.WriteString(`<LocalizedConfig Market="en-US"><AdMainConfig><AdBanner20URL>` + xmlEscape(baseURL) + `/etc/text-ad-service</AdBanner20URL><TextAdRefresh>0</TextAdRefresh><TextAdServer>` + xmlEscape(baseURL) + `/etc/text-ad-service</TextAdServer></AdMainConfig><AppDirConfig>`)
	}
	out.WriteString(`<AppDirPageURL>` + xmlEscape(baseURL) + `/</AppDirPageURL><AppDirSeviceURL>` + xmlEscape(baseURL) + `/</AppDirSeviceURL><AppDirVersionURL>` + xmlEscape(baseURL) + `/</AppDirVersionURL></AppDirConfig>`)
	out.WriteString(msgrConfigSearch())
	out.WriteString(`<MsnTodayConfig><MsnTodaySiteID>6528</MsnTodaySiteID><MsnTodayURL>` + xmlEscape(baseURL) + `/</MsnTodayURL><Flags>2</Flags></MsnTodayConfig><OneCare Enabled="0"/><PE Tracking=""/><PremiumAV Visibility="0"/><PSTNOut Hidden="1"/><ReportAbuse><ReportAbuseSID>0</ReportAbuseSID><ReportAbuseURL>` + xmlEscape(baseURL) + `/</ReportAbuseURL></ReportAbuse><SDrive Enabled="false"/><TermsOfUse><TermsOfUseSID>956</TermsOfUseSID><TermsOfUseURL>` + xmlEscape(baseURL) + `/</TermsOfUseURL></TermsOfUse><VoiceClip Hidden="1"/><VoiceVideo><DisableSipProxyInviteTest>1</DisableSipProxyInviteTest><DisableSipProxyCapability>1</DisableSipProxyCapability><DisableSipProxyInvite>1</DisableSipProxyInvite><DisableSipProxyCapability2>1</DisableSipProxyCapability2><DisableSipProxyInvite2>1</DisableSipProxyInvite2></VoiceVideo></LocalizedConfig></MsgrConfig>`)
	return out.String()
}

func renderMsgrConfigSOAP(config string) string {
	config = strings.TrimPrefix(config, `<?xml version="1.0" encoding="utf-8"?>`)
	return `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body><GetClientConfigResponse xmlns="http://www.msn.com/webservices/Messenger/Client"><GetClientConfigResult><![CDATA[` + config + `]]></GetClientConfigResult></GetClientConfigResponse></soap:Body></soap:Envelope>`
}

func validMsgrConfigSOAPRequest(body []byte) bool {
	root, err := parseXMLTree(body)
	if err != nil {
		return false
	}
	bodyXML := xmlChild(root, "Body")
	if bodyXML == nil {
		return false
	}
	action := xmlChild(bodyXML, "GetClientConfig")
	return action != nil && xmlChild(action, "clientinfo") != nil
}

func parseMsgrConfigMajor(value string) (int, error) {
	major, _, _ := strings.Cut(value, ".")
	return strconv.Atoi(major)
}

func msgrConfigRequestMajor(r *http.Request) (int, bool) {
	if cookie, err := r.Cookie("WLM"); err == nil {
		value := cookie.Value
		if unescaped, err := url.QueryUnescape(value); err == nil {
			value = unescaped
		}
		for _, part := range strings.Split(value, "&") {
			key, value, ok := strings.Cut(part, "=")
			if ok && key == "ver" {
				major, err := parseMsgrConfigMajor(value)
				return major, err == nil
			}
		}
	}
	return 0, false
}

func (s *Server) handleMsgrConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if !validMsgrConfigSOAPRequest(body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		major, ok := msgrConfigRequestMajor(r)
		modern := ok && major >= 14
		_, _ = w.Write([]byte(renderMsgrConfigSOAP(s.renderMsgrConfig(r, modern))))
		return
	}
	if !strings.EqualFold(r.URL.Query().Get("op"), "GetClientConfig") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	major, err := parseMsgrConfigMajor(r.URL.Query().Get("ver"))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	modern := major >= 14
	if major < 6 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_, _ = w.Write([]byte(s.renderMsgrConfig(r, modern)))
}

func plistXMLString(key, value string) string {
	return `<key>` + xmlEscape(key) + `</key><string>` + xmlEscape(value) + `</string>`
}

func (s *Server) renderPSAConfig(r *http.Request) string {
	baseURL := s.msgrConfigBaseURL(r)
	var out strings.Builder
	out.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>`)
	for _, item := range [][2]string{
		{"AbchApplicationId", "FD9D0BB5-D4B9-4833-8EE7-344690C9BF5F"},
		{"AbchFindContactsFullSyncFirstPageSize", "50"},
		{"AbchFindContactsPageSize", "200"},
		{"AbchServiceDomain", "contacts.msn.com"},
		{"AbchServiceUrl", "https://contacts.msn.com/abservice/abservice.asmx"},
		{"ApplicationGuid", "AD79C686-A93B-441F-A701-F67F1EEFB16C"},
		{"CDPApplicationGuid", "9B0DD013-3C2F-4d69-A4E4-0757FE33B0C7"},
		{"CDPProfileServiceUrl", "https://directory.services.live.com/profile/profile.asmx"},
		{"CDPServiceDomain", "directory.services.live.com"},
		{"DefaultAuthPolicy", "MBI"},
		{"DefaultServiceDomain", "live.com"},
		{"LiveFileStoreDomain", "livefilestore.com"},
		{"MailServiceDomain", "mail.live.com"},
		{"MessengerApplicationId", "PROD0121MRI8R?C_"},
		{"MessengerApplicationKey", "R48!JWGWT$G4J74_"},
		{"MessengerHttpGatewayAddress", "gateway.messenger.hotmail.com"},
		{"MSNPDomain", "messengerclear.live.com"},
		{"MSNPPolicy", "MBI_KEY_OLD"},
		{"MsnDomain", "msn.com"},
		{"PsaCatalogUrlFormat", baseURL + "/~Live.ConfigServer.PSA/~/~/~/~/~op-GetConfig/~ts-%@/~m-%@/config.xml"},
		{"SharingApplicationId", "FD9D0BB5-D4B9-4833-8EE7-344690C9BF5F"},
		{"SharingServiceUrl", "https://contacts.msn.com/abservice/SharingService.asmx"},
		{"StorageServiceDomain", "storage.msn.com"},
		{"StorageServiceUrl", "https://storage.msn.com/storageservice/SchematizedStore.asmx"},
		{"StsServiceMetadataUrl", "https://nexus.passport.com/federationmetadata/2006-12/FederationMetaData.xml"},
		{"SupApplicationID", "FD9D0BB5-D4B9-4833-8EE7-344690C9BF5F"},
		{"SupServiceAuthPolicy", "MBI"},
		{"SupServiceTag", "sup.live.com"},
		{"SupServiceUrl", "https://sup.live.com/whatsnew/whatsnewservice.asmx"},
	} {
		out.WriteString(plistXMLString(item[0], item[1]))
	}
	out.WriteString(`<key>WarmUpBackendServiceTags</key><array>`)
	for _, tag := range []string{
		"MsnDomain,DefaultAuthPolicy",
		"LiveFileStoreDomain,DefaultAuthPolicy",
		"DefaultServiceDomain,DefaultAuthPolicy",
		"SupServiceTag,SupServiceAuthPolicy",
		"MailServiceDomain,DefaultAuthPolicy",
		"StorageServiceDomain,DefaultAuthPolicy",
		"CDPServiceDomain,DefaultAuthPolicy",
		"AbchServiceDomain,DefaultAuthPolicy",
		"MSNPDomain,DefaultAuthPolicy",
		"MSNPDomain,MSNPPolicy",
	} {
		out.WriteString(`<string>` + xmlEscape(tag) + `</string>`)
	}
	out.WriteString(`</array></dict></plist>`)
	return out.String()
}

func (s *Server) handleLiveConfigServer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	if strings.HasPrefix(r.URL.Path, "/~Live.ConfigServer.PSA/") && strings.Contains(r.URL.Path, "~op-GetConfig") {
		_, _ = w.Write([]byte(s.renderPSAConfig(r)))
		return
	}
	if strings.HasPrefix(r.URL.Path, "/~Live.ConfigServer/") && strings.Contains(r.URL.Path, "~op-GetClientConfig") {
		_, _ = w.Write([]byte(s.renderMsgrConfig(r, true)))
		return
	}
	http.NotFound(w, r)
}
