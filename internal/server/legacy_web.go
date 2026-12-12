package server

import (
	"fmt"
	"net/http"
	"strings"
)

func (s *Server) handleTextAdService(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	baseURL := s.msgrConfigBaseURL(r)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8" ?><TEXTAD><adtext>msnpd</adtext><hiturl>%s/</hiturl><tab/><ct/><flag>0</flag></TEXTAD>`, xmlEscape(baseURL))
}

func (s *Server) handleLegacyTabs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	baseURL := s.msgrConfigBaseURL(r)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><msntabsettings><oemtotallimit>1</oemtotallimit><oemdisplaylimit>1</oemdisplaylimit></msntabsettings><msntabdata><tab><type>page</type><contenturl>%s/svcs/mms/portal.asp</contenturl><hiturl>%s/svcs/mms/portal.asp</hiturl><image>res:bell</image><name>msnpd</name><tooltip>msnpd</tooltip><siteid>0</siteid><notificationid>0</notificationid><hidden>false</hidden></tab></msntabdata>`, xmlEscape(baseURL), xmlEscape(baseURL))
}

func (s *Server) handleLegacyPortal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html><head><title>msnpd</title></head><body><h1>msnpd</h1><p>This local Messenger service is running.</p></body></html>`))
}

func (s *Server) handleLegacyMeenRedirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/60") {
		http.Redirect(w, r, "/svcs/mms/tabs.asp", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/svcs/mms/portal.asp", http.StatusFound)
}
