package server

import (
	"fmt"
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

func TestGatewayCapacityEvictsUnauthenticatedSessions(t *testing.T) {
	manager := newGatewayManager()
	newSession := func(id string) *gatewaySession {
		return &gatewaySession{id: id, serverType: "NS", conn: newGatewayConn(), lastActivity: time.Now()}
	}
	protected := newSession("000000000000000001")
	if !protected.conn.markAuthenticated() {
		t.Fatal("failed to authenticate protected gateway session")
	}
	if !manager.add(protected) {
		t.Fatal("failed to add protected gateway session")
	}
	for i := 2; i <= gatewayMaxSessions; i++ {
		if !manager.add(newSession(fmt.Sprintf("%018d", i))) {
			t.Fatalf("failed to add gateway session %d", i)
		}
	}
	extra := newSession(fmt.Sprintf("%018d", gatewayMaxSessions+1))
	if !manager.add(extra) {
		t.Fatal("unauthenticated session was not evicted for a new login connection")
	}
	if manager.get(protected.id) == nil {
		t.Fatal("capacity eviction removed an authenticated gateway session")
	}
	if manager.get("000000000000000002") != nil {
		t.Fatal("capacity eviction kept the oldest unauthenticated gateway session")
	}
	if manager.get(extra.id) == nil {
		t.Fatal("capacity eviction did not retain the new gateway session")
	}
}

func TestGatewayRequeuedOutputPrecedesNewOutput(t *testing.T) {
	conn := newGatewayConn()
	first := []byte("NLN NLN alice@example.com Alice\r\n")
	second := []byte("NLN NLN bob@example.com Bob\r\n")
	if _, err := conn.Write(first); err != nil {
		t.Fatal(err)
	}
	out, _, _ := conn.waitOutput(0, make(chan struct{}))
	conn.requeueOutput(out)
	if _, err := conn.Write(second); err != nil {
		t.Fatal(err)
	}
	combined, _, _ := conn.waitOutput(0, make(chan struct{}))
	if string(combined) != string(first)+string(second) {
		t.Fatalf("requeued output order %q", combined)
	}
}

func TestGatewayEvictionAndAuthenticationAreAtomic(t *testing.T) {
	conn := newGatewayConn()
	if !conn.tryEvict() {
		t.Fatal("unauthenticated gateway session was not evictable")
	}
	if conn.markAuthenticated() {
		t.Fatal("evicted gateway session became authenticated")
	}
	conn = newGatewayConn()
	if !conn.markAuthenticated() {
		t.Fatal("gateway session did not become authenticated")
	}
	if conn.tryEvict() {
		t.Fatal("authenticated gateway session was evicted")
	}
}
