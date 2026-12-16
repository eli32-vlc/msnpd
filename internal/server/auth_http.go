package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const passportAuthPrefix = "Passport1.4 "

func (s *Server) listenHTTPAuth(ctx context.Context) error {
	if s.cfg.HTTPAuthTLSCert == "" && !loopbackListener(s.cfg.HTTPAuthAddr) {
		return fmt.Errorf("HTTP auth listener %s is not loopback; configure http_auth_tls_cert and http_auth_tls_key", s.cfg.HTTPAuthAddr)
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.HTTPAuthAddr)
	if err != nil {
		return err
	}
	s.setBoundAddr("httpauth", ln.Addr().String())
	mux := http.NewServeMux()
	mux.HandleFunc("/nexus-mock", s.handlePassportNexus)
	mux.HandleFunc("/rdr/pprdr.asp", s.handlePassportNexus)
	mux.HandleFunc("/login", s.handlePassportLogin)
	mux.HandleFunc("/login2.srf", s.handlePassportLogin)
	mux.HandleFunc("/login.srf", s.handlePassportWebLogin)
	mux.HandleFunc("/inlinesignup.aspx", s.handleInlineSignup)
	mux.HandleFunc("/ppcrlcheck.srf", s.handlePassportConfigCheck)
	mux.HandleFunc("/ppcrlconfig.bin", s.handlePPCRLConfig)
	mux.HandleFunc("/ppcrlconfig600.bin", s.handlePPCRLConfig)
	mux.HandleFunc("/ppsecure/deviceaddcredential.srf", s.handleDeviceAddCredential)
	mux.HandleFunc("/uploaddata.aspx", s.handleUploadData)
	mux.HandleFunc("/api/stats/", s.handleAPIStats)
	mux.HandleFunc("/notifyft", s.handleYmsgFTNotify)
	mux.HandleFunc("/ycontent/", s.handleYmsgYcontent)
	mux.HandleFunc("/ymsgpic/", s.handleYmsgPictureDownload)
	mux.HandleFunc("/us.yimg.com/i/msgr/chat/conf-banner.html", s.handleYmsgChatBanad)
	mux.HandleFunc("/c/msg/tabs.html", s.handleYmsgChatTabad)
	mux.HandleFunc("/etc/yahoo-tab-ad", s.handleYmsgChatTabad)
	mux.HandleFunc("/c/msg/alerts.html", s.handleYmsgChatTabad)
	mux.HandleFunc("/etc/yahoo-placeholder", s.handleYmsgPlaceholder)
	mux.HandleFunc("/messenger/search/", s.handleYmsgRD)
	mux.HandleFunc("/messenger/client/", s.handleYmsgRD)
	mux.HandleFunc("/storage/file/", s.handleYmsgFileDownload)
	mux.HandleFunc("/api/ircChats", s.handleAPIIRCChats)
	mux.HandleFunc("/ca.crl", s.handleCertificateRevocationList)
	mux.HandleFunc("/ppsecure/post.srf", s.handlePassportWebLogin)
	mux.HandleFunc("/oauth20_authorize.srf", s.handleOAuthAuthorize)
	mux.HandleFunc("/oauth20_desktop.srf", s.handleOAuthDesktop)
	mux.HandleFunc("/oauth20_token.srf", s.handleOAuthToken)
	mux.HandleFunc("/rps/skypetoken", s.handleSkypeToken)
	mux.HandleFunc("/login/skypetoken", s.handleSkypeLegacyLogin)
	mux.HandleFunc("/v1/objects", s.handleSkypeASM)
	mux.HandleFunc("/v1/objects/", s.handleSkypeASM)
	mux.HandleFunc("/users/", s.handleSkypeWebUsers)
	mux.HandleFunc("/contacts/v2/users/", s.handleSkypeWebContacts)
	mux.HandleFunc("/ppsecure/md5auth.srf", s.handleMD5Auth)
	mux.HandleFunc("/ppsecure/sha1auth.srf", s.handleSHA1Auth)
	mux.HandleFunc("/signup", s.handleSignup)
	mux.HandleFunc("/account/profile", s.handleAccountProfile)
	mux.HandleFunc("/mail/", s.handleServicePlaceholder)
	mux.HandleFunc("/mobile/", s.handleServicePlaceholder)
	mux.HandleFunc("/directory/", s.handleServicePlaceholder)
	mux.HandleFunc("/net2phone/", s.handleServicePlaceholder)
	mux.HandleFunc("/addressbook", s.handleServicePlaceholder)
	mux.HandleFunc("/chat", s.handleServicePlaceholder)
	mux.HandleFunc("/NotRST.srf", s.handleNotRST)
	mux.HandleFunc("/RST.srf", s.handleRST)
	mux.HandleFunc("/RST2.srf", s.handleRST2)
	mux.HandleFunc("/abservice/abservice.asmx", s.handleABService)
	mux.HandleFunc("/abservice/SharingService.asmx", s.handleSharingService)
	mux.HandleFunc("/rsi/rsi.asmx", s.handleRSI)
	mux.HandleFunc("/OimWS/oim.asmx", s.handleOIMWS)
	mux.HandleFunc("/storageservice/SchematizedStore.asmx", s.handleSchematizedStore)
	mux.HandleFunc("/storageservice/schematizedstore.asmx", s.handleSchematizedStore)
	mux.HandleFunc("/profile/profile.asmx", s.handleDirectoryService)
	mux.HandleFunc("/whatsnew/whatsnewservice.asmx", s.handleWhatsUpService)
	mux.HandleFunc("/whatsnew/feed.xml", s.handleWhatsUpFeed)
	mux.HandleFunc("/storage/usertile/", s.handleStorageUserTile)
	mux.HandleFunc("/gateway/gateway.dll", s.handleGateway)
	mux.HandleFunc("/Config/MsgrConfig.asmx", s.handleMsgrConfig)
	mux.HandleFunc("/config/MsgrConfig.asmx", s.handleMsgrConfig)
	mux.HandleFunc("/etc/MsgrConfig", s.handleMsgrConfig)
	mux.HandleFunc("/~Live.ConfigServer/", s.handleLiveConfigServer)
	mux.HandleFunc("/~Live.ConfigServer.PSA/", s.handleLiveConfigServer)
	mux.HandleFunc("/etc/text-ad-service", s.handleTextAdService)
	mux.HandleFunc("/svcs/mms/tabs.asp", s.handleLegacyTabs)
	mux.HandleFunc("/svcs/mms/portal.asp", s.handleLegacyPortal)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/imeen_") || strings.HasPrefix(r.URL.Path, "/meen_") {
			s.handleLegacyMeenRedirect(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/Users(") {
			s.handleLiveAtomStatus(w, r)
			return
		}
		if (r.Method == http.MethodPost || r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		ln.Close()
	}()
	if s.cfg.HTTPAuthTLSCert != "" {
		err = server.ServeTLS(ln, s.cfg.HTTPAuthTLSCert, s.cfg.HTTPAuthTLSKey)
	} else {
		err = server.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

func loopbackListener(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Split(host, "%")[0])
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handlePassportNexus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	loginHost := s.publicServiceAddr("httpauth", s.cfg.HTTPAuthAddr)
	base := s.notificationHTTPBaseURL()
	if u := s.configuredMsgrConfigPublicURL(); u != nil {
		loginHost = u.Host
	}
	w.Header()["PassportURLs"] = []string{passportNexusURLs(base, loginHost, s.cfg.SignupEnabled)}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeviceAddCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	var request struct {
		Membername string `xml:"Authentication>Membername"`
	}
	if err := xml.Unmarshal(body, &request); err != nil || request.Membername == "" {
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<DeviceAddResponse><success>false</success><Error Code="dc0">invalid request</Error><ErrorSubcode>invalid-request</ErrorSubcode></DeviceAddResponse>`)
		return
	}
	sum := sha256.Sum256([]byte("msnpd-device\x00" + request.Membername))
	puid := fmt.Sprintf("0018%X", sum[:6])
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<DeviceAddResponse><success>true</success><puid>%s</puid><DeviceTpmKeyState>0</DeviceTpmKeyState></DeviceAddResponse>`, puid)
}

func (s *Server) handleUploadData(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 4*1024*1024))
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handlePPCRLConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.PPCRLConfigFile == "" {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(s.cfg.PPCRLConfigFile)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (s *Server) handlePassportConfigCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<Config>\r\n<DeviceID minversion=\"8.0.15114.0\"/>\r\n<MobileCfg minversion=\"8.0.15114.0\"/>\r\n</Config>\r\n")
}

func (s *Server) handleCertificateRevocationList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.HTTPAuthCRLFile == "" {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(s.cfg.HTTPAuthCRLFile)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handlePassportLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	email, password, ok := parsePassportAuthorization(r.Header.Get("Authorization"))
	if !ok {
		passportAuthFailed(w)
		return
	}
	user, err := s.store.AuthenticatePassword(email, password)
	if err != nil {
		passportAuthFailed(w)
		return
	}
	token, err := s.store.CreateAuthTokenWithSecret(user.Email, 5*time.Minute, tokenDomainMessenger, "")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Authentication-Info", passportAuthPrefix+"da-status=success,from-PP='t="+token+"&p=',tname=MSPAuth,tname=MSPProf,tname=MSPSec,ru=http://messenger.msn.com")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleNotRST(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST")
	w.Header().Set("Access-Control-Expose-Headers", "X-Token")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Headers", "X-User, X-Password, Content-Type")
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	user, authErr := s.store.AuthenticatePassword(r.Header.Get("X-User"), r.Header.Get("X-Password"))
	if authErr == nil {
		token, err := s.store.CreateAuthTokenWithSecret(user.Email, 24*time.Hour, tokenDomainReplacement, "")
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Token", token)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleRST(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	user, domains, ok := s.authenticateRSTRequest(body)
	if !ok {
		writeRSTAuthFailure(w, now)
		return
	}
	material, err := s.createRSTTokenMaterial(user.Email, domains)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	expiry := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(renderRSTResponse(user, material, domains, now, expiry)))
}

type rstTokenMaterial struct {
	tokens       map[string]string
	binarySecret string
	cipherValue  string
}

func (s *Server) createRSTTokenMaterial(email string, domains []string) (rstTokenMaterial, error) {
	secretBytes := make([]byte, 24)
	if _, err := rand.Read(secretBytes); err != nil {
		return rstTokenMaterial{}, err
	}
	binarySecret := base64.StdEncoding.EncodeToString(secretBytes)
	material := rstTokenMaterial{
		tokens:       make(map[string]string),
		binarySecret: binarySecret,
	}
	for _, domain := range domains {
		if !strings.EqualFold(domain, tokenDomainPassportTB) {
			continue
		}
		legacyToken, err := s.store.CreateAuthTokenWithSecret(email, 24*time.Hour, tokenDomainPassportTB, rst2LegacyBinarySecret)
		if err != nil {
			return rstTokenMaterial{}, err
		}
		material.cipherValue = legacyToken
		break
	}
	for _, domain := range domains {
		if domain == "" || strings.EqualFold(domain, tokenDomainPassportTB) {
			continue
		}
		storedBinarySecret := ""
		if strings.EqualFold(domain, tokenDomainMessengerClear) {
			storedBinarySecret = binarySecret
		}
		token, err := s.store.CreateCompactAuthTokenWithSecret(email, 24*time.Hour, domain, storedBinarySecret)
		if err != nil {
			return rstTokenMaterial{}, err
		}
		material.tokens[domain] = token
	}
	return material, nil
}

const maxRSTServiceDomains = 16

func uniqueRSTDomains(domains []string) []string {
	seen := make(map[string]bool, len(domains))
	unique := domains[:0]
	for _, domain := range domains {
		key := strings.ToLower(domain)
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, domain)
	}
	return unique
}

type rstRequestDetails struct {
	email    string
	password string
	tbCipher string
	nonce    string
	domains  []string
}

func parseRSTRequestDetails(body []byte) (rstRequestDetails, bool) {
	decoder := xml.NewDecoder(bytes.NewReader(body))
	capturing := ""
	var text strings.Builder
	var details rstRequestDetails
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return rstRequestDetails{}, false
		}
		switch element := token.(type) {
		case xml.StartElement:
			switch element.Name.Local {
			case "Username", "Password", "Address", "CipherValue", "Nonce":
				capturing = element.Name.Local
				text.Reset()
			}
		case xml.CharData:
			if capturing != "" {
				text.Write(element)
			}
		case xml.EndElement:
			if capturing != element.Name.Local {
				continue
			}
			value := text.String()
			if capturing != "Password" {
				value = strings.TrimSpace(value)
			}
			switch capturing {
			case "Username":
				if details.email == "" {
					details.email = NormalizeEmail(value)
				}
			case "Password":
				if details.password == "" {
					details.password = value
				}
			case "Address":
				if value != "" {
					details.domains = append(details.domains, value)
				}
			case "CipherValue":
				if details.tbCipher == "" {
					details.tbCipher = value
				}
			case "Nonce":
				if details.nonce == "" {
					details.nonce = value
				}
			}
			capturing = ""
		}
	}
	details.domains = uniqueRSTDomains(details.domains)
	serviceDomains := 0
	for _, domain := range details.domains {
		if !strings.EqualFold(domain, tokenDomainPassportTB) {
			serviceDomains++
		}
	}
	return details, serviceDomains <= maxRSTServiceDomains
}

func parseRSTRequest(body []byte) (email, password string, domains []string, ok bool) {
	details, valid := parseRSTRequestDetails(body)
	return details.email, details.password, details.domains, valid && ValidEmail(details.email) && details.password != ""
}

func rstRequestNonce(body []byte) string {
	details, _ := parseRSTRequestDetails(body)
	return details.nonce
}

func (s *Server) authenticateRSTRequest(body []byte) (*User, []string, bool) {
	details, ok := parseRSTRequestDetails(body)
	if !ok {
		return nil, nil, false
	}
	if details.tbCipher != "" && details.email == "" {
		if !validateRST2SignedRequest(body, details) {
			return nil, nil, false
		}
		user, err := s.store.AuthenticateTokenIdentity(details.tbCipher, tokenDomainPassportTB)
		if err != nil {
			return nil, nil, false
		}
		return user, details.domains, true
	}
	if !ValidEmail(details.email) || details.password == "" {
		return nil, nil, false
	}
	user, err := s.store.AuthenticatePassword(details.email, details.password)
	if err != nil {
		return nil, nil, false
	}
	return user, details.domains, true
}

func writeRSTAuthFailure(w http.ResponseWriter, serverTime string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="http://schemas.xmlsoap.org/ws/2003/06/secext" xmlns:psf="http://schemas.microsoft.com/Passport/SoapServices/SOAPFault"><S:Header><psf:pp><psf:serverVersion>1</psf:serverVersion><psf:authstate>0x80048800</psf:authstate><psf:reqstatus>0x80048823</psf:reqstatus><psf:serverInfo Path="Live1" RollingUpgradeState="ExclusiveNew" LocVersion="0" ServerTime="%s">msnpd</psf:serverInfo><psf:cookies/><psf:response/></psf:pp></S:Header><S:Body><S:Fault><faultcode>wsse:FailedAuthentication</faultcode><faultstring>Authentication Failure</faultstring></S:Fault></S:Body></S:Envelope>`, xmlEscape(serverTime))
}

func renderRSTResponse(user *User, material rstTokenMaterial, domains []string, created, expires string) string {
	var tokenResponses strings.Builder
	compactIndex := 1
	for _, domain := range domains {
		if strings.EqualFold(domain, tokenDomainPassportTB) {
			continue
		}
		token := material.tokens[domain]
		if token == "" {
			continue
		}
		fmt.Fprintf(&tokenResponses, `<wst:RequestSecurityTokenResponse><wst:TokenType>urn:passport:compact</wst:TokenType><wsp:AppliesTo xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/03/addressing"><wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wst:LifeTime><wsu:Created>%s</wsu:Created><wsu:Expires>%s</wsu:Expires></wst:LifeTime><wst:RequestedSecurityToken><wsse:BinarySecurityToken Id="Compact%d">t=%s&amp;p=</wsse:BinarySecurityToken></wst:RequestedSecurityToken><wst:RequestedTokenReference><wsse:KeyIdentifier ValueType="urn:passport:compact"></wsse:KeyIdentifier><wsse:Reference URI="#Compact%d"></wsse:Reference></wst:RequestedTokenReference>`, xmlEscape(domain), created, expires, compactIndex, xmlEscape(token), compactIndex)
		if strings.EqualFold(domain, tokenDomainMessengerClear) {
			fmt.Fprintf(&tokenResponses, `<wst:RequestedProofToken><wst:BinarySecret>%s</wst:BinarySecret></wst:RequestedProofToken>`, xmlEscape(material.binarySecret))
		}
		tokenResponses.WriteString(`</wst:RequestSecurityTokenResponse>`)
		compactIndex++
	}
	puid := puidFromUUID(userUUID(user.Email))
	cid := puid
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Header><psf:pp xmlns:psf="http://schemas.microsoft.com/Passport/SoapServices/SOAPFault"><psf:serverVersion>1</psf:serverVersion><psf:PUID>%s</psf:PUID><psf:configVersion>16.000.26889.00</psf:configVersion><psf:uiVersion>3.100.2179.0</psf:uiVersion><psf:mobileConfigVersion>16.000.26208.0</psf:mobileConfigVersion><psf:authstate>0x48803</psf:authstate><psf:reqstatus>0x0</psf:reqstatus><psf:serverInfo Path="Live1" RollingUpgradeState="ExclusiveNew" LocVersion="0" ServerTime="%s">msnpd</psf:serverInfo><psf:cookies/><psf:credProperties><psf:credProperty Name="CID">%s</psf:credProperty><psf:credProperty Name="AuthMembername">%s</psf:credProperty><psf:credProperty Name="Country">US</psf:credProperty><psf:credProperty Name="Language">1033</psf:credProperty></psf:credProperties><psf:response/></psf:pp></S:Header><S:Body><wst:RequestSecurityTokenResponseCollection xmlns:wst="http://schemas.xmlsoap.org/ws/2004/04/trust" xmlns:wsse="http://schemas.xmlsoap.org/ws/2003/06/secext" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wsp="http://schemas.xmlsoap.org/ws/2002/12/policy"><wst:RequestSecurityTokenResponse><wst:TokenType>urn:passport:legacy</wst:TokenType><wsp:AppliesTo xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/03/addressing"><wsa:EndpointReference><wsa:Address>http://Passport.NET/tb</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wst:LifeTime><wsu:Created>%s</wsu:Created><wsu:Expires>%s</wsu:Expires></wst:LifeTime><wst:RequestedSecurityToken><EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" Id="BinaryDAToken0" Type="http://www.w3.org/2001/04/xmlenc#Element"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc"></EncryptionMethod><CipherData><CipherValue>%s</CipherValue></CipherData></EncryptedData></wst:RequestedSecurityToken><wst:RequestedTokenReference><wsse:KeyIdentifier ValueType="urn:passport"></wsse:KeyIdentifier><wsse:Reference URI="#BinaryDAToken0"></wsse:Reference></wst:RequestedTokenReference><wst:RequestedProofToken><wst:BinarySecret>%s</wst:BinarySecret></wst:RequestedProofToken></wst:RequestSecurityTokenResponse>%s</wst:RequestSecurityTokenResponseCollection></S:Body></S:Envelope>`, puid, xmlEscape(created), xmlEscape(cid), xmlEscape(user.Email), xmlEscape(created), xmlEscape(expires), xmlEscape(material.cipherValue), xmlEscape(material.binarySecret), tokenResponses.String())
}

func xmlEscape(value string) string {
	var out bytes.Buffer
	_ = xml.EscapeText(&out, []byte(value))
	return out.String()
}

func passportAuthFailed(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("WWW-Authenticate", passportAuthPrefix+"da-status=failed,srealm=Passport.NET,ts=-1,prompt")
	w.WriteHeader(http.StatusUnauthorized)
}

func parsePassportAuthorization(header string) (string, string, bool) {
	if !strings.HasPrefix(header, passportAuthPrefix) {
		return "", "", false
	}
	values := make(map[string]string)
	for _, part := range strings.Split(strings.TrimPrefix(header, passportAuthPrefix), ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		decodedKey, err := url.QueryUnescape(strings.TrimSpace(key))
		if err != nil {
			continue
		}
		decodedValue, err := url.QueryUnescape(strings.Trim(strings.TrimSpace(value), "'"))
		if err != nil {
			continue
		}
		values[decodedKey] = decodedValue
	}
	email := NormalizeEmail(values["sign-in"])
	password := values["pwd"]
	return email, password, ValidEmail(email) && password != ""
}

func (s *Server) onlineUserCount() int {
	seen := make(map[string]bool)
	for _, ns := range s.hub.onlineSessions() {
		if ns.user != nil {
			seen[strings.ToLower(ns.user.Email)] = true
		}
	}
	s.ymsg.mu.Lock()
	for id := range s.ymsg.sessions {
		seen[id] = true
	}
	s.ymsg.mu.Unlock()
	s.irc.mu.Lock()
	for email := range s.irc.sessions {
		seen[email] = true
	}
	s.irc.mu.Unlock()
	return len(seen)
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	service := strings.TrimPrefix(r.URL.Path, "/api/stats/")
	w.Header().Set("Content-Type", "application/json")
	switch service {
	case "usersActive":
		fmt.Fprintf(w, `{"users_active":"%d"}`, s.onlineUserCount())
	case "messages":
		fmt.Fprintf(w, `{"messages_received":"%d","messages_sent":"%d"}`,
			s.statsMessagesReceived.Load(), s.statsMessagesSent.Load())
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (s *Server) handleAPIIRCChats(w http.ResponseWriter, r *http.Request) {
	type chatInfo struct {
		Channel string   `json:"channel"`
		Users   []string `json:"users"`
	}
	s.irc.mu.Lock()
	out := make([]chatInfo, 0, len(s.irc.channels))
	for name, channel := range s.irc.channels {
		users := make([]string, 0, len(channel.members))
		for member := range channel.members {
			if member.user != nil {
				users = append(users, member.user.Email)
			}
		}
		sort.Strings(users)
		out = append(out, chatInfo{Channel: name, Users: users})
	}
	s.irc.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Channel < out[j].Channel })
	w.Header().Set("Content-Type", "application/json")
	data, err := json.Marshal(out)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(data)
}
