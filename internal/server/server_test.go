package server

import (
	"net"
	"testing"
	"time"
)

func TestWireConnWriteTimesOut(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	conn := newWireConn(serverConn)
	conn.writeTimeout = 20 * time.Millisecond
	started := time.Now()
	if err := conn.send("VER", "1"); err == nil {
		t.Fatal("expected write to time out")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("write blocked for %s", elapsed)
	}
}
