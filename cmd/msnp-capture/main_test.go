package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
