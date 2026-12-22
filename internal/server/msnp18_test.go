package server

import (
	"encoding/base64"
	"testing"
)

func TestSignedCircleTicketValidation(t *testing.T) {
	store := openTestStore(t)
	server := &Server{store: store}
	ticket, err := server.signedCircleTicket("alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	key, err := server.circleTicketKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(ticket))
	if !validateSignedCircleTicket(encoded, "alice@example.com", &key.PublicKey) {
		t.Fatal("valid CircleTicket rejected")
	}
	if validateSignedCircleTicket(encoded, "bob@example.com", &key.PublicKey) {
		t.Fatal("CircleTicket accepted for a different user")
	}
	if validateSignedCircleTicket(base64.StdEncoding.EncodeToString([]byte("garbage")), "alice@example.com", &key.PublicKey) {
		t.Fatal("malformed CircleTicket accepted")
	}
	restarted := &Server{store: store}
	restartedKey, err := restarted.circleTicketKey()
	if err != nil {
		t.Fatal(err)
	}
	if restartedKey.PublicKey.N.Cmp(key.PublicKey.N) != 0 || restartedKey.D.Cmp(key.D) != 0 {
		t.Fatal("CircleTicket key changed after server restart")
	}
	if !validateSignedCircleTicket(encoded, "alice@example.com", &restartedKey.PublicKey) {
		t.Fatal("CircleTicket rejected after server restart")
	}
}
