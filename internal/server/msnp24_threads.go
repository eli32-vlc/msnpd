package server

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

type msnp24ThreadRequest struct {
	id      string
	members []MSNP24ThreadMember
	topic   *string
}

type msnp24ThreadActivity struct {
	messageType string
	topic       string
	body        string
	eventTimeMS int64
}

func (n *notificationSession) resolveMSNP24MRI(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "8:") {
		entity := strings.TrimPrefix(value, "8:")
		entity, _, _ = strings.Cut(entity, ";")
		return n.resolveMSNP24Entity(entity)
	}
	if strings.HasPrefix(strings.ToLower(value), "1:") {
		address := strings.TrimPrefix(value, "1:")
		emailPart, _, _ := strings.Cut(address, ";")
		email := NormalizeEmail(emailPart)
		if !ValidEmail(email) {
			return "", false
		}
		if _, err := n.server.store.GetUser(email); err != nil {
			return "", false
		}
		return email, true
	}
	return "", false
}

func parseMSNP24ThreadRequest(root *xmlNode) (*msnp24ThreadRequest, bool) {
	if root == nil || root.name != "thread" {
		return nil, false
	}
	request := &msnp24ThreadRequest{id: strings.ToLower(xmlText(xmlChild(root, "id")))}
	if request.id != "" {
		normalized, ok := normalizeMSNP24ThreadID(request.id)
		if !ok {
			return nil, false
		}
		request.id = normalized
	}
	for _, memberNode := range xmlChildren(xmlChild(root, "members"), "member") {
		member := MSNP24ThreadMember{
			Email: xmlText(xmlChild(memberNode, "mri")),
			Role:  strings.ToLower(xmlText(xmlChild(memberNode, "role"))),
		}
		request.members = append(request.members, member)
	}
	if properties := xmlChild(root, "properties"); properties != nil {
		if topicNode := xmlChild(properties, "topic"); topicNode != nil {
			topic := xmlText(topicNode)
			request.topic = &topic
		}
	}
	return request, true
}

func (n *notificationSession) resolveMSNP24ThreadMembers(input []MSNP24ThreadMember) ([]MSNP24ThreadMember, bool) {
	members := make([]MSNP24ThreadMember, 0, len(input))
	for _, member := range input {
		email, ok := n.resolveMSNP24MRI(member.Email)
		if !ok {
			return nil, false
		}
		member.Email = email
		members = append(members, member)
	}
	return members, true
}

func msnp24ThreadMRI(email string) string {
	return "8:" + msnp24LiveID(email)
}

func msnp24ThreadXML(thread *MSNP24Thread) string {
	var out strings.Builder
	out.WriteString(`<thread><id>` + xmlEscape(thread.ID) + `</id><version>` + strconv.FormatInt(thread.VersionMS, 10) + `</version><capabilities>2047</capabilities><properties><createdat>` + strconv.FormatInt(thread.CreatedAtMS, 10) + `</createdat><creatorcid>0</creatorcid><creator>` + xmlEscape(msnp24ThreadMRI(thread.CreatorEmail)) + `</creator>`)
	if thread.Topic != "" {
		out.WriteString(`<topic>` + xmlEscape(thread.Topic) + `</topic>`)
	}
	out.WriteString(`</properties><options /><members>`)
	for _, member := range thread.Members {
		out.WriteString(`<member><mri>` + xmlEscape(msnp24ThreadMRI(member.Email)) + `</mri><capabilities>` + strconv.Itoa(member.Capabilities) + `</capabilities><role>` + xmlEscape(member.Role) + `</role></member>`)
	}
	out.WriteString(`</members></thread>`)
	return out.String()
}

func msnp24ThreadErrorPayload(threadID, code, details, mri string) string {
	return `<thread><id>` + xmlEscape(threadID) + `</id><errors><error><code>` + xmlEscape(code) + `</code><details>` + xmlEscape(details) + `</details><mri>` + xmlEscape(mri) + `</mri></error></errors></thread>`
}

func (n *notificationSession) sendMSNP24ThreadError(trid, threadID, code, details, mri string) bool {
	headers := []msnp24Header{{name: "Context", value: n.msnp24Context}}
	return n.sendPayload("241", []string{trid, "MSGR"}, msnp24Payload(headers, msnp24ThreadErrorPayload(threadID, code, details, mri))) == nil
}

func msnp24ThreadActivityInner(threadID string, activity msnp24ThreadActivity) string {
	timestamp := time.UnixMilli(activity.eventTimeMS).UTC().Format("2006-01-02T15:04:05.000Z")
	messageID := strconv.FormatInt(activity.eventTimeMS, 10)
	return "Routing: 1.0\r\nTo: " + threadID + "\r\nFrom: " + threadID + "\r\nService-Channel: IM\r\n\r\nReliability: 1.0\r\n\r\nMessaging: 2.0\r\nMessage-ID: " + messageID + "\r\nMessage-Type: " + activity.messageType + "\r\nThread-Topic: " + msnp24SafeHeaderValue(activity.topic) + "\r\nRelationship-Type: Explicit\r\nIs-Active: true\r\nOriginal-Arrival-Time: " + timestamp + "\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Length: " + strconv.Itoa(len(activity.body)) + "\r\nX-MMS-IM-Format: FN=MS%20Shell%20Dlg; EF=; CO=0; CS=0; PF=0\r\n\r\n" + activity.body
}

func msnp24ThreadAddMemberActivity(initiator string, members []MSNP24ThreadMember, eventTimeMS int64) msnp24ThreadActivity {
	var body strings.Builder
	body.WriteString(`<addmember><eventtime>` + strconv.FormatInt(eventTimeMS, 10) + `</eventtime><initiator>` + xmlEscape(msnp24ThreadMRI(initiator)) + `</initiator>`)
	for _, member := range members {
		body.WriteString(`<target>` + xmlEscape(msnp24ThreadMRI(member.Email)) + `</target>`)
	}
	body.WriteString(`</addmember>`)
	return msnp24ThreadActivity{messageType: "ThreadActivity/AddMember", body: body.String(), eventTimeMS: eventTimeMS}
}

func msnp24ThreadDeleteMemberActivity(initiator string, removed []string, eventTimeMS int64) msnp24ThreadActivity {
	var body strings.Builder
	body.WriteString(`<deletemember><eventtime>` + strconv.FormatInt(eventTimeMS, 10) + `</eventtime><initiator>` + xmlEscape(msnp24ThreadMRI(initiator)) + `</initiator>`)
	for _, email := range removed {
		body.WriteString(`<target>` + xmlEscape(msnp24ThreadMRI(email)) + `</target>`)
	}
	body.WriteString(`</deletemember>`)
	return msnp24ThreadActivity{messageType: "ThreadActivity/DeleteMember", body: body.String(), eventTimeMS: eventTimeMS}
}

func msnp24ThreadTopicActivity(initiator, topic string, eventTimeMS int64) msnp24ThreadActivity {
	body := `<topicupdate><eventtime>` + strconv.FormatInt(eventTimeMS, 10) + `</eventtime><initiator>` + xmlEscape(msnp24ThreadMRI(initiator)) + `</initiator><value>` + xmlEscape(topic) + `</value></topicupdate>`
	return msnp24ThreadActivity{messageType: "ThreadActivity/TopicUpdate", topic: topic, body: body, eventTimeMS: eventTimeMS}
}

func msnp24ThreadRoleActivity(initiator string, member MSNP24ThreadMember, eventTimeMS int64) msnp24ThreadActivity {
	body := `<roleupdate><eventtime>` + strconv.FormatInt(eventTimeMS, 10) + `</eventtime><initiator>` + xmlEscape(msnp24ThreadMRI(initiator)) + `</initiator><target><id>` + xmlEscape(msnp24ThreadMRI(member.Email)) + `</id><role>` + xmlEscape(member.Role) + `</role></target></roleupdate>`
	return msnp24ThreadActivity{messageType: "ThreadActivity/RoleUpdate", body: body, eventTimeMS: eventTimeMS}
}

func msnp24ThreadMemberEmails(thread *MSNP24Thread) []string {
	if thread == nil {
		return nil
	}
	emails := make([]string, 0, len(thread.Members))
	for _, member := range thread.Members {
		emails = append(emails, member.Email)
	}
	return emails
}

func (s *Server) msnp24RecipientSessions(emails []string) []*notificationSession {
	seen := make(map[string]bool)
	var sessions []*notificationSession
	for _, email := range emails {
		email = NormalizeEmail(email)
		if seen[email] {
			continue
		}
		seen[email] = true
		for _, session := range s.hub.notificationSessions(email) {
			if session != nil && session.dialect == 24 && session.registered {
				sessions = append(sessions, session)
			}
		}
	}
	return sessions
}

func (s *Server) notifyMSNP24Thread(thread *MSNP24Thread, threadID string, recipients []string, activities []msnp24ThreadActivity) error {
	if thread != nil {
		threadID = thread.ID
	}
	sessions := s.msnp24RecipientSessions(recipients)
	if thread != nil {
		state := msnp24ThreadXML(thread)
		for _, session := range sessions {
			headers := []msnp24Header{{name: "Context", value: session.msnp24Context}}
			_ = session.sendPayload("NFY", []string{"0", `MSGR\THREAD`}, msnp24Payload(headers, state))
		}
	}
	for _, activity := range activities {
		if _, err := s.store.SaveCloudThreadActivity(threadID, recipients, activity.messageType, activity.body, activity.eventTimeMS); err != nil {
			return err
		}
		inner := msnp24ThreadActivityInner(threadID, activity)
		for _, session := range sessions {
			headers := []msnp24Header{{name: "Context", value: session.msnp24Context}}
			_ = session.sendPayload("SDG", []string{"0", "MSGR"}, msnp24Payload(headers, inner))
		}
	}
	return nil
}

func (n *notificationSession) handleMSNP24ThreadPUT(trid string, root *xmlNode) bool {
	request, ok := parseMSNP24ThreadRequest(root)
	if !ok {
		return false
	}
	members, ok := n.resolveMSNP24ThreadMembers(request.members)
	if !ok {
		return n.sendMSNP24ThreadError(trid, request.id, "404", "member not found", "")
	}
	if request.id == "" {
		threadTopic := ""
		if request.topic != nil {
			threadTopic = *request.topic
		}
		thread, err := n.server.store.CreateMSNP24Thread(n.user.Email, members, threadTopic)
		if err != nil {
			return n.sendMSNP24ThreadError(trid, "", "500", "thread creation failed", "")
		}
		headers := []msnp24Header{{name: "Context", value: n.msnp24Context}}
		if err := n.sendPayload("PUT", []string{trid, "MSGR"}, msnp24Payload(headers, `<thread><id>`+xmlEscape(thread.ID)+`</id></thread>`)); err != nil {
			return false
		}
		eventTime := time.Now().UnixMilli()
		if err := n.server.notifyMSNP24Thread(thread, thread.ID, msnp24ThreadMemberEmails(thread), []msnp24ThreadActivity{msnp24ThreadAddMemberActivity(n.user.Email, thread.Members, eventTime)}); err != nil {
			return false
		}
		return true
	}
	change, err := n.server.store.UpdateMSNP24Thread(n.user.Email, request.id, request.topic, members)
	if err != nil {
		code := "500"
		details := "thread update failed"
		if errors.Is(err, ErrMSNP24ThreadPermission) {
			code = "209"
			details = "operation denied"
		} else if errors.Is(err, ErrMSNP24ThreadNotFound) {
			code = "404"
			details = "thread not found"
		} else if errors.Is(err, ErrMSNP24ThreadInvalid) || errors.Is(err, ErrMSNP24ThreadLastAdmin) {
			code = "400"
			details = "invalid thread operation"
		}
		return n.sendMSNP24ThreadError(trid, request.id, code, details, "")
	}
	headers := []msnp24Header{{name: "Context", value: n.msnp24Context}}
	if err := n.sendPayload("PUT", []string{trid, "MSGR"}, msnp24Payload(headers, `<thread><id>`+xmlEscape(change.Thread.ID)+`</id></thread>`)); err != nil {
		return false
	}
	eventTime := time.Now().UnixMilli()
	activities := make([]msnp24ThreadActivity, 0, len(change.Added)+len(change.RoleUpdated)+1)
	if len(change.Added) > 0 {
		activities = append(activities, msnp24ThreadAddMemberActivity(n.user.Email, change.Added, eventTime))
	}
	for _, member := range change.RoleUpdated {
		activities = append(activities, msnp24ThreadRoleActivity(n.user.Email, member, eventTime))
	}
	if request.topic != nil && change.TopicUpdated {
		activities = append(activities, msnp24ThreadTopicActivity(n.user.Email, *request.topic, eventTime))
	}
	if len(activities) > 0 {
		if err := n.server.notifyMSNP24Thread(change.Thread, request.id, change.Recipients, activities); err != nil {
			return false
		}
	}
	return true
}

func (n *notificationSession) handleMSNP24ThreadDEL(trid string, root *xmlNode) bool {
	request, ok := parseMSNP24ThreadRequest(root)
	if !ok || request.id == "" {
		return false
	}
	members, ok := n.resolveMSNP24ThreadMembers(request.members)
	if !ok {
		return n.sendMSNP24ThreadError(trid, request.id, "404", "member not found", "")
	}
	targets := make([]string, 0, len(members))
	for _, member := range members {
		targets = append(targets, member.Email)
	}
	change, err := n.server.store.DeleteMSNP24ThreadMembers(n.user.Email, request.id, targets)
	if err != nil {
		code := "500"
		details := "thread delete failed"
		if errors.Is(err, ErrMSNP24ThreadPermission) {
			code = "209"
			details = "operation denied"
		} else if errors.Is(err, ErrMSNP24ThreadNotFound) || errors.Is(err, ErrMSNP24ThreadMemberMissing) {
			code = "404"
			details = "thread member not found"
		} else if errors.Is(err, ErrMSNP24ThreadInvalid) || errors.Is(err, ErrMSNP24ThreadLastAdmin) {
			code = "400"
			details = "invalid thread operation"
		}
		return n.sendMSNP24ThreadError(trid, request.id, code, details, "")
	}
	headers := []msnp24Header{{name: "Context", value: n.msnp24Context}}
	if err := n.sendPayload("DEL", []string{trid, "MSGR"}, msnp24Payload(headers, `<thread><id>`+xmlEscape(request.id)+`</id></thread>`)); err != nil {
		return false
	}
	eventTime := time.Now().UnixMilli()
	if err := n.server.notifyMSNP24Thread(change.Thread, request.id, change.Recipients, []msnp24ThreadActivity{msnp24ThreadDeleteMemberActivity(n.user.Email, change.Removed, eventTime)}); err != nil {
		return false
	}
	return true
}

func (n *notificationSession) handleMSNP24ThreadsGET(trid string, root *xmlNode) (string, bool) {
	if root == nil || root.name != "threads" {
		return "", false
	}
	var threads strings.Builder
	var errorsXML strings.Builder
	for _, threadNode := range xmlChildren(root, "thread") {
		id, ok := normalizeMSNP24ThreadID(xmlText(xmlChild(threadNode, "id")))
		if !ok {
			errorsXML.WriteString(`<error><code>404</code><details>thread not found</details></error>`)
			continue
		}
		thread, _, err := n.server.store.MSNP24ThreadMembership(id, n.user.Email)
		if err != nil {
			errorsXML.WriteString(`<error><code>404</code><details>thread not found</details><mri>` + xmlEscape(id) + `</mri></error>`)
			continue
		}
		threads.WriteString(msnp24ThreadXML(thread))
	}
	return `<threads-response><threads>` + threads.String() + `</threads><errors>` + errorsXML.String() + `</errors></threads-response>`, true
}

func (n *notificationSession) parseMSNP24UserEndpointAddress(value string) (email, endpoint string, ok bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(strings.ToLower(value), "8:") {
		return "", "", false
	}
	address := value[2:]
	entity, parameters, hasParameters := strings.Cut(address, ";")
	email, ok = n.resolveMSNP24Entity(entity)
	if !ok {
		return "", "", false
	}
	if hasParameters {
		for _, parameter := range strings.Split(parameters, ";") {
			key, val, found := strings.Cut(parameter, "=")
			if !found || !strings.EqualFold(strings.TrimSpace(key), "epid") {
				return "", "", false
			}
			normalized, valid := normalizeMachineGUID(val)
			if !valid {
				return "", "", false
			}
			endpoint = normalized
		}
	}
	return email, endpoint, true
}

func (n *notificationSession) handleMSNP24ThreadSDG(trid string, payload []byte) bool {
	routing, _, inner, body, ok := splitCircleMIME(payload)
	if !ok || inner["messaging"] == "" || inner["message-type"] == "" || !circleContentLength(inner, body) {
		n.send("201", trid)
		return true
	}
	threadID, ok := normalizeMSNP24ThreadID(routing["to"])
	if !ok {
		n.send("201", trid)
		return true
	}
	senderEmail, senderEndpoint, ok := n.parseMSNP24UserEndpointAddress(routing["from"])
	if !ok || senderEmail != NormalizeEmail(n.user.Email) || senderEndpoint != n.machineGUID {
		n.send("201", trid)
		return true
	}
	thread, _, err := n.server.store.MSNP24ThreadMembership(threadID, n.user.Email)
	if err != nil {
		n.send("201", trid)
		return true
	}
	var cloudMessage *CloudMessage
	messageType := inner["message-type"]
	if validCloudMessageType(messageType) && !strings.HasPrefix(messageType, "ThreadActivity/") {
		cloudMessage, err = n.server.store.SaveCloudThreadMessage(n.user.Email, thread.ID, msnp24ThreadMemberEmails(thread), messageType, string(body), inner["client-message-id"], n.machineGUID)
		if err != nil {
			n.send("500", trid)
			return true
		}
	}
	augmented := msnp24AugmentMSNP21Payload(payload, cloudMessage, n.user.DisplayName)
	delivered := false
	for _, member := range thread.Members {
		for _, viewer := range n.server.hub.notificationSessions(member.Email) {
			if viewer == nil || viewer == n || viewer.dialect != 24 || !viewer.registered {
				continue
			}
			headers := []msnp24Header{{name: "Context", value: viewer.msnp24Context}}
			if viewer.sendPayload("SDG", []string{"0", "MSGR"}, msnp24Payload(headers, string(augmented))) == nil {
				delivered = true
			}
		}
	}
	_ = delivered
	return true
}
