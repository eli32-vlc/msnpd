package server

import (
	"testing"
	"time"
)

func TestGatewayCanceledWaitPreservesOutput(t *testing.T) {
	conn := newGatewayConn()
	done := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		_, _, canceled := conn.waitOutput(time.Minute, done)
		result <- canceled
	}()
	close(done)
	select {
	case canceled := <-result:
		if !canceled {
			t.Fatal("gateway wait did not observe cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("gateway wait did not finish after cancellation")
	}
	message := []byte("NLN NLN alice@example.com Alice\r\n")
	if _, err := conn.Write(message); err != nil {
		t.Fatal(err)
	}
	out, closed, canceled := conn.waitOutput(0, done)
	if canceled || closed {
		t.Fatalf("unexpected immediate wait state canceled=%v closed=%v", canceled, closed)
	}
	if string(out) != string(message) {
		t.Fatalf("canceled wait lost output %q", out)
	}
}
