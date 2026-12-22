package server

// Cosmetic Yahoo ad/redirect endpoints. Real clients fetch these when opening
// chat or conference windows; placeholder markup keeps them functional.

import (
	"fmt"
	"net/http"
)

func (s *Server) handleYmsgChatBanad(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, "<html><body></body></html>")
}

func (s *Server) handleYmsgChatTabad(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<html><body><!-- %s --></body></html>", xmlEscapeAttr(r.URL.Query().Get("spaceid")))
}

func (s *Server) handleYmsgPlaceholder(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, "<html><body></body></html>")
}

// handleYmsgRD mirrors rd.yahoo.com: redirect to the raw query string.
func (s *Server) handleYmsgRD(w http.ResponseWriter, r *http.Request) {
	target := r.URL.RawQuery
	if target == "" {
		http.Error(w, "missing redirect target", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}
