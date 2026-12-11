package server

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/eli32-vlc/msnpd/internal/msnp"
)

func TestHandleMsgNaksWhenRecipientWriteFails(t *testing.T) {
	senderServer, senderClient := net.Pipe()
	defer senderServer.Close()
	defer senderClient.Close()
	recipientServer, recipientClient := net.Pipe()
	recipientClient.Close()
	defer recipientServer.Close()

	sender := &switchboardSession{
		conn: newWireConn(senderServer),
		user: &User{Email: "alice@example.com", DisplayName: "Alice"},
	}
	recipient := &switchboardSession{conn: newWireConn(recipientServer)}
	chat := &chat{participants: map[*switchboardSession]struct{}{sender: {}, recipient: {}}}
	sender.chat = chat

	done := make(chan struct{})
	go func() {
		sender.handleMsg("1", "A", []byte("hello"))
		close(done)
	}()
	if err := senderClient.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	msg, err := msnp.ReadMessage(bufio.NewReader(senderClient))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Command != "NAK" {
		t.Fatalf("expected NAK, got %s %#v", msg.Command, msg.Args)
	}
	<-done
}
