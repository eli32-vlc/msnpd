package server

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"
)

const offlineMessageFolder = "00000000-0000-0000-0000-000000000009"

func rfc2047(value string) string {
	if value == "" {
		return ""
	}
	return "=?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte(value)) + "?="
}

func wrapBase64(value string, width int) string {
	if len(value) <= width {
		return value
	}
	var out strings.Builder
	for len(value) > width {
		out.WriteString(value[:width])
		out.WriteString("\r\n")
		value = value[width:]
	}
	out.WriteString(value)
	return out.String()
}

func offlineFILETIME(t time.Time) string {
	filetime := uint64(t.Unix()+11644473600) * 10000000
	return fmt.Sprintf("%08X:%08X", uint32(filetime), uint32(filetime>>32))
}

func formatOfflineMessage(message *OfflineMessage) string {
	sent := message.SentAt.UTC()
	pacific := sent.In(time.FixedZone("PST", -8*60*60))
	friendly := rfc2047(message.SenderName)
	if friendly != "" {
		friendly += " "
	}
	body := wrapBase64(base64.StdEncoding.EncodeToString([]byte(message.Body)), 76)
	var out strings.Builder
	out.WriteString("MIME-Version: 1.0\r\n")
	out.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	out.WriteString("Content-Transfer-Encoding: base64\r\n")
	out.WriteString("X-OIM-Message-Type: OfflineMessage\r\n")
	fmt.Fprintf(&out, "X-OIM-Run-Id: {%s}\r\n", strings.ToUpper(message.RunID))
	fmt.Fprintf(&out, "X-OIM-Sequence-Num: %d\r\n", message.Sequence)
	out.WriteString("X-Message-Info: cwRBnLifKNE8dVZlNj6AiX8142B67OTjG9BFMLMyzuui1H4Xx7m3NQ==\r\n")
	fmt.Fprintf(&out, "Received: from OIM-SSI02.phx.gbl ([65.54.237.206]) by oim1-f1.hotmail.com with Microsoft SMTPSVC(6.0.3790.211);\r\n\t %s\r\n", pacific.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	fmt.Fprintf(&out, "From: %s<%s>\r\n", friendly, message.SenderEmail)
	fmt.Fprintf(&out, "To: %s\r\n", message.RecipientEmail)
	out.WriteString("Subject: \r\n")
	out.WriteString("X-OIMProxy: MSNMSGR\r\n")
	fmt.Fprintf(&out, "X-OriginalArrivalTime: %s FILETIME=[%s]\r\n", sent.Format("02 Jan 2006 15:04:05.0000")+" (UTC)", offlineFILETIME(sent))
	fmt.Fprintf(&out, "Date: %s\r\n", pacific.Format("02 Jan 2006 15:04:05 -0700"))
	out.WriteString("Return-Path: ndr@oim.messenger.msn.com\r\n")
	fmt.Fprintf(&out, "Message-ID: <%s@oim.messenger.msn.com>\r\n", strings.ToUpper(message.ID))
	out.WriteString("\r\n")
	out.WriteString(body)
	return out.String()
}

func offlineMailData(messages []OfflineMessage, justSent bool, includeQuota bool) string {
	var entries strings.Builder
	for i := range messages {
		message := &messages[i]
		formatted := formatOfflineMessage(message)
		received := ""
		folder := offlineMessageFolder
		readState := 0
		if message.Read {
			readState = 1
		}
		if justSent {
			folder = ".!!OIM"
		} else {
			received = "<RT>" + message.SentAt.UTC().Format("2006-01-02T15:04:05.000Z") + "</RT>"
		}
		displayName := message.SenderName
		if displayName == "" {
			displayName = message.SenderEmail
		}
		entries.WriteString("<M><T>11</T><S>6</S>")
		entries.WriteString(received)
		fmt.Fprintf(&entries, "<RS>%d</RS><SZ>%d</SZ><E>%s</E><I>%s</I><F>%s</F><N>%s</N></M>", readState, len([]byte(formatted)), xmlEscape(message.SenderEmail), xmlEscape(message.ID), xmlEscape(folder), xmlEscape(rfc2047(displayName)))
		if justSent {
			entries.WriteString("<SU> </SU>")
		}
	}
	quota := ""
	if includeQuota {
		quota = "<E><I>0</I><IU>0</IU><O>0</O><OU>0</OU></E><Q><QTM>409600</QTM><QNM>204800</QNM></Q>"
	}
	return "<MD>" + quota + entries.String() + "</MD>"
}

func offlineMailNotification(contentType, mailData string) []byte {
	return []byte("MIME-Version: 1.0\r\nContent-Type: " + contentType + "; charset=UTF-8\r\n\r\nMail-Data: " + mailData + "\r\n")
}

func initialOfflineMailNotification(contentType, mailData string) []byte {
	return []byte("MIME-Version: 1.0\r\nContent-Type: " + contentType + "; charset=UTF-8\r\n\r\nMail-Data: " + mailData + "\r\nInbox-URL: /cgi-bin/HoTMaiL\r\nFolders-URL: /cgi-bin/folders\r\nPost-URL: http://www.hotmail.com\r\n")
}

func offlineDeletionNotification(deleted int) []byte {
	return []byte(fmt.Sprintf("MIME-Version: 1.0\r\nContent-Type: text/x-msmsgsactivemailnotification; charset=UTF-8\r\n\r\nSrc-Folder: .!!OIM\r\nDest-Folder: .!!trAsH\r\nMessage-Delta: %d\r\n", deleted))
}

func splitMIMEHeaders(payload []byte) (mail.Header, []byte, bool) {
	message, err := mail.ReadMessage(bytes.NewReader(payload))
	if err != nil {
		return nil, nil, false
	}
	body, err := io.ReadAll(message.Body)
	if err != nil {
		return nil, nil, false
	}
	return message.Header, body, true
}

func (n *notificationSession) sendHotmailPayload(payload []byte) {
	if n.dialect == 24 {
		if !n.msnp24Hotmail {
			return
		}
		headers := []msnp24Header{{name: "Context", value: n.msnp24Context}}
		_ = n.sendPayload("NFY", []string{"0", `MSGR\HOTMAIL`}, msnp24Payload(headers, string(payload)))
		return
	}
	_ = n.sendPayload("MSG", []string{"Hotmail", "Hotmail"}, payload)
}

func (n *notificationSession) sendOIMSentNotification(message *OfflineMessage) {
	if n.dialect < 11 {
		return
	}
	mailData := offlineMailData([]OfflineMessage{*message}, true, false)
	n.sendHotmailPayload(offlineMailNotification("text/x-msmsgsoimnotification", mailData))
}

func (n *notificationSession) sendInitialOIMMetadata() {
	if n.dialect < 11 {
		return
	}
	if n.dialect == 24 && !n.msnp24Hotmail {
		return
	}
	messages, err := n.server.store.OfflineMessages(n.user.Email)
	if err != nil {
		return
	}
	mailData := offlineMailData(messages, false, true)
	n.sendHotmailPayload(initialOfflineMailNotification("text/x-msmsgsinitialmdatanotification", mailData))
}

func (s *Server) handleRSI(w http.ResponseWriter, r *http.Request) {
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
	root, err := parseXMLTree(body)
	if err != nil {
		writeRSIFault(w, "Schema validation error")
		return
	}
	bodyXML := xmlChild(root, "Body")
	if bodyXML == nil || len(bodyXML.children) == 0 {
		writeRSIFault(w, "Schema validation error")
		return
	}
	actionXML := bodyXML.children[0]
	passportCookie := xmlFind(root, "PassportCookie")
	ticket := ""
	if passportCookie != nil {
		ticket = passportTicket(xmlText(xmlChild(passportCookie, "t")))
	}
	user, err := s.store.AuthenticateTokenIdentity(ticket, tokenDomainMessenger, tokenDomainWebProfile)
	if err != nil {
		writeRSIFault(w, "Schema validation error")
		return
	}

	var response string
	switch actionXML.name {
	case "GetMetadata":
		messages, listErr := s.store.OfflineMessages(user.Email)
		if listErr != nil {
			writeRSIFault(w, "Schema validation error")
			return
		}
		response = `<GetMetadataResponse xmlns="http://www.hotmail.msn.com/ws/2004/09/oim/rsi">` + offlineMailData(messages, false, true) + `</GetMetadataResponse>`
	case "GetMessage":
		id := xmlText(xmlChild(actionXML, "messageId"))
		message, getErr := s.store.OfflineMessage(user.Email, id)
		if getErr != nil {
			writeRSIFault(w, "Schema validation error")
			return
		}
		markRead := strings.EqualFold(xmlText(xmlChild(actionXML, "alsoMarkAsRead")), "true")
		if markRead {
			if err := s.store.MarkOfflineMessageRead(user.Email, id, true); err != nil {
				writeRSIFault(w, "Schema validation error")
				return
			}
		}
		response = `<GetMessageResponse xmlns="http://www.hotmail.msn.com/ws/2004/09/oim/rsi"><GetMessageResult>` + xmlEscape(formatOfflineMessage(message)) + `</GetMessageResult></GetMessageResponse>`
	case "DeleteMessages":
		idsXML := xmlChild(actionXML, "messageIds")
		if idsXML == nil {
			writeRSIFault(w, "Schema validation error")
			return
		}
		var ids []string
		for _, idXML := range xmlChildren(idsXML, "messageId") {
			ids = append(ids, xmlText(idXML))
		}
		if len(ids) == 0 {
			writeRSIFault(w, "Schema validation error")
			return
		}
		deleted, deleteErr := s.store.DeleteOfflineMessages(user.Email, ids)
		if deleteErr != nil {
			writeRSIFault(w, "Schema validation error")
			return
		}
		for _, session := range s.hub.notificationSessions(user.Email) {
			if session.dialect >= 11 {
				session.sendHotmailPayload(offlineDeletionNotification(deleted))
			}
		}
		response = `<DeleteMessagesResponse xmlns="http://www.hotmail.msn.com/ws/2004/09/oim/rsi" />`
	case "UpdateReadState":
		id := xmlText(xmlChild(actionXML, "messageId"))
		readValue := strings.EqualFold(xmlText(xmlChild(actionXML, "readState")), "true")
		if err := s.store.MarkOfflineMessageRead(user.Email, id, readValue); err != nil {
			writeRSIFault(w, "Schema validation error")
			return
		}
		response = `<UpdateReadStateResponse xmlns="http://www.hotmail.msn.com/ws/2004/09/oim/rsi" />`
	default:
		writeRSIFault(w, "Schema validation error")
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body>%s</soap:Body></soap:Envelope>`, response)
}

func writeRSIFault(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>%s</faultstring><faultactor>https://rsi.hotmail.com/rsi/rsi.asmx</faultactor><detail /></soap:Fault></soap:Body></soap:Envelope>`, xmlEscape(message))
}

func validOfflineMessageType(headers mail.Header) bool {
	contentType := strings.ToLower(headers.Get("Content-Type"))
	mediaType := strings.TrimSpace(strings.Split(contentType, ";")[0])
	return mediaType == "text/plain" && strings.EqualFold(headers.Get("Dest-Agent"), "client")
}
