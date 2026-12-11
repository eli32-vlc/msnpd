package server

import (
	"net"
	"testing"
	"time"
)

func TestWireConnWriteTimesOut(t *testing.T) {
	oldTimeout := writeTimeout
	writeTimeout = 20 * time.Millisecond
	defer func() { writeTimeout = oldTimeout }()

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	conn := newWireConn(serverConn)
	started := time.Now()
	if err := conn.send("VER", "1"); err == nil {
		t.Fatal("expected write to time out")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("write blocked for %s", elapsed)
	}
}
