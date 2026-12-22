package server

// Yahoo Insider /ycontent settings synchronization. Official clients fetch
// configuration documents at startup by naming them as query keys; the
// response concatenates the requested XML documents inside a content root.

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

const ymsgYcontentSystem = "<system signature=\"Sb6CAnTIeMO6Tn6e6K+IJPM+3NDuoQ0aHddsgSOC5qRMPVe+F9DIWjYLIcxKpd3/Y34ymZPoWUfU7dKPWHJs8U6xYRgVPgEAXYVun36gkb3WgkmI/ys729iXayQ0RGOgzJ3NTKSuHOm6snlmh+5jdTvm//n+JbhisiICYklrPTcoVIofKcmUtlwtCXTMk+AjmD7sQlviJn87tSv21zIm6t4GY2zZwykyvF+n3v7sfmPQjIfhXKXgzmjG+ZYbw4EDzJ5laW5L7fNTF2XAiUAdEmqHJ3xyXTK+iPj9nS7HafyTbpL8w4Otc/nGD3CHHtQ11DDjJ8lGqMJqjipEe/4J7Q==\">\n\t<feature enabled=\"0\" name=\"guestmsg\"/>\n\t<feature enabled=\"1\" name=\"sms\"/>\n\t<feature enabled=\"1\" name=\"login2mobile\"/>\n\t<feature enabled=\"1\" name=\"imtbphoto\"/>\n\t<feature enabled=\"0\" name=\"yahoo360\"/>\n\t<feature enabled=\"1\" name=\"launchcast\"/>\n\t<feature enabled=\"0\" name=\"UserChatRooms\"/>\n\t<feature enabled=\"0\" name=\"chat\"/>\n\t<feature enabled=\"0\" name=\"pstn\"/>\n\t<feature enabled=\"0\" name=\"pstnin\"/>\n\t<feature enabled=\"1\" name=\"call_forwarding\"/>\n\t<feature enabled=\"1\" name=\"ymsgrads\"/>\n\t<feature enabled=\"1\" name=\"gallery\"/>\n\t<feature enabled=\"0\" name=\"InteropPromo\"/>\n\t<feature enabled=\"1\" name=\"cookie_token\"/>\n\t<feature enabled=\"1\" name=\"sumo\"/>\n\t<feature enabled=\"0\" name=\"vitality\"/>\n\t<feature enabled=\"0\" name=\"pingbox\"/>\n\t<feature enabled=\"0\" name=\"keywordtooltips\"/>\n\t<feature enabled=\"1\" name=\"langpacks\"/>\n\t<feature enabled=\"1\" name=\"mail_alert\"/>\n\t<feature enabled=\"0\" name=\"avatar\"/>\n\t<appdata>\n\t\t<flickr>\n\t\t\t<d1>f_Drbm3OeQq1hDzuUozZXxogIdw-</d1>\n\t\t\t<d2>DaftNW2VLF3JjhoE7cOFSc33SKSw_EeJhROFQlU5C7gJ9F06</d2>\n\t\t</flickr>\n\t</appdata>\n</system>\n"

const ymsgYcontentFilter = "<filters signature=\"gkwxLK0AFQJLQ7OOCdw2waHSj+Be+vC21j1FavJ/aiK6v2P073+nY8htit8T22Pa3jdpbSaZe/9qmEXNBhMy4Uy1fF9QxoopUsLglUTDAlgR3UkL/r9P9Zytoh+gQoABeEf3Q/Us2O/AEkXeviW541qdfAEnMd4KqQem3d6b19wj5BtXAaFD4QG7cY7SwfogDpXj9sCudnDBGg19udHvIsE62ottiILdk5+qvEF6DgL/Z54+PYIeebk8qoWXFX1njmnXTX603+FwSrnY0M6SyIIIXsZy88A6ZXJrp+pJYu5VaTj9RYCekAY2ogTlhanatdefILS0CCnIOfgGsQhYVw==\">\n\t<replace field=\"135\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*|^\\s*$\" with=\"\"/>\n\t<replace field=\"310\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*|^\\s*$\" with=\"\"/>\n\t<replace field=\"265\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*|^\\s*$\" with=\"\"/>\n\t<replace field=\"11\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*\" with=\"\"/>\n\t<replace field=\"180\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*\" with=\"\"/>\n\t<replace field=\"230\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*\" with=\"\"/>\n\t<replace field=\"231\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*\" with=\"\"/>\n\t<replace field=\"232\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*\" with=\"\"/>\n\t<replace field=\"182\" flags=\"3\" pattern=\".*[&lt;&gt;&quot;&apos;&amp;\\/].*\" with=\"\"/>\n\t<replace command=\"208\" field=\"231\" flags=\"3\" pattern=\"http.*|www..*\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"&lt;search[^&gt;]*&gt;.*&lt;search[^&gt;]*&gt;.*&lt;search[^&gt;]*&gt;.*&lt;search[^&gt;]*&gt;\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"ymsgr:-kill\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"geocities.com/a[0-9]{4,9}\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"rmarriso.blogspot.com\" with=\" \"/>\n\t<replace field=\"280\" flags=\"3\" pattern=\"&amp;#39;\" with=\"&apos;\"/>\n\t<replace field=\"280\" flags=\"3\" pattern=\"&amp;quot;\" with=\"&quot;\"/>\n\t<replace field=\"280\" flags=\"3\" pattern=\"&amp;.\" with=\" \"/>\n\t<replace field=\"254\" flags=\"3\" pattern=\"[&lt;&gt;].\" with=\" \"/>\n\t<replace field=\"216\" flags=\"3\" pattern=\"[&lt;&gt;].\" with=\" \"/>\n\t<replace field=\"19\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"63\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"117\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"57\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"58\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"105\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"231\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"27\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace command=\"220\" field=\"27\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"4\" flags=\"3\" pattern=\"msg:\" with=\"msg: \"/>\n\t<replace field=\"5\" flags=\"3\" pattern=\"&lt;\" with=\"  \"/>\n\t<replace field=\"4\" flags=\"3\" pattern=\"&lt;\" with=\"  \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"19\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"63\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"117\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"57\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"58\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"105\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"231\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"27\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"4\" flags=\"3\" pattern=\"y-source.com\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"geocities.com/a[0-9]{4,9}\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"thecoolpics.com\" with=\" \"/>\n\t<replace field=\"14\" flags=\"3\" pattern=\"^s*s:\" with=\" s;\"/>\n\t<replace command=\"233\" field=\"59\" flags=\"3\" pattern=\"[,&quot;&lt;&gt;]\" with=\" \"/>\n</filters>"

const ymsgYcontentChatcat = "<chatCategories intl=\"us\">\n</chatCategories>"

var ymsgYcontentIgnored = map[string]bool{
	"intl": true, "os": true, "ver": true,
	"imv": true, "sms": true, "getimv": true, "getwc": true, "getgp": true,
	"fn": true, "ln": true, "yid": true,
	"nn": true, "e": true, "hp": true,
	"wp": true, "mb": true, "pp": true,
	"ee": true, "ow": true, "id": true,
}

func (s *Server) handleYmsgYcontent(w http.ResponseWriter, r *http.Request) {
	epoch := time.Now().Unix()
	var documents []string
	handledAB := false
	for query := range r.URL.Query() {
		if ymsgYcontentIgnored[query] {
			continue
		}
		if strings.HasPrefix(query, "chatroom_") {
			continue
		}
		switch query {
		case "ab2", "addab2":
			if handledAB {
				continue
			}
			handledAB = true
			var records []string
			token := parseYmsgCookieToken(r.Header.Get("Cookie"), "T")
			if token != "" {
				if user, err := s.store.AuthenticateTokenIdentity(token, tokenDomainYmsgCookie); err == nil && user != nil {
					contacts, _ := s.store.Contacts(user.Email, "FL")
					for _, contact := range contacts {
						if contact.Deleted {
							continue
						}
						yahooID := yahooUsernameForEmail(contact.Email)
						if yahooID == "" {
							continue
						}
						dbid := uint32(0)
						for _, c := range []byte(strings.ToLower(contact.Email)) {
							dbid = dbid*31 + uint32(c)
						}
						record := fmt.Sprintf("<record userid=\"%s\" dbid=\"%d\"/>", xmlEscapeAttr(yahooID), dbid)
						records = append(records, record)
					}
				}
			}
			documents = append(documents, fmt.Sprintf("<addressbook time=\"%d\">\n<farm id=\"1646\"/>\n%s\n</addressbook>", epoch, strings.Join(records, "\n")))
		case "system":
			documents = append(documents, ymsgYcontentSystem)
		case "filter":
			documents = append(documents, ymsgYcontentFilter)
		case "chatcat":
			documents = append(documents, ymsgYcontentChatcat)
		}
	}
	w.Header().Set("Content-Type", "text/xml")
	fmt.Fprintf(w, "<content time=\"%d\">\n%s\n</content>", epoch, strings.Join(documents, "\n"))
}

func xmlEscapeAttr(value string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(value)
}
