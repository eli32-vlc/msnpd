package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCaptureRoundTripperLogsHTTPBodies(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream body: %v", err)
		}
		if string(body) != "request-body" {
			t.Errorf("upstream body %q", body)
		}
		w.Header().Set("X-Test", "response")
		_, _ = w.Write([]byte("response-body"))
	}))
	defer upstream.Close()

	var output bytes.Buffer
	log := &logger{enc: json.NewEncoder(&output), errOut: io.Discard}
	transport := &captureRoundTripper{base: http.DefaultTransport, log: log}
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/soap?x=1", strings.NewReader("request-body"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "response-body" {
		t.Fatalf("response body %q", body)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("captured %d events: %s", len(lines), output.String())
	}
	var requestEvent, responseEvent event
	if err := json.Unmarshal([]byte(lines[0]), &requestEvent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &responseEvent); err != nil {
		t.Fatal(err)
	}
	if requestEvent.Direction != "client-to-server" || requestEvent.PayloadText != "request-body" || !strings.Contains(requestEvent.Line, "POST /soap?x=1") {
		t.Fatalf("unexpected request event %#v", requestEvent)
	}
	if responseEvent.Direction != "server-to-client" || responseEvent.PayloadText != "response-body" || responseEvent.Headers["X-Test"] != "response" {
		t.Fatalf("unexpected response event %#v", responseEvent)
	}
}

func TestServeHTTPCaptureUsesExistingListener(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	log := &logger{enc: json.NewEncoder(&output), errOut: io.Discard}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveHTTPCapture(ctx, ln, upstream.URL, log, "capture.jsonl")
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		cancel()
		t.Fatalf("HTTP capture proxy request failed: %v", err)
	}
	resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve HTTP capture: %v", err)
	}
	if !strings.Contains(output.String(), "client-to-server") || !strings.Contains(output.String(), "server-to-client") {
		t.Fatalf("missing HTTP capture events: %s", output.String())
	}
}
