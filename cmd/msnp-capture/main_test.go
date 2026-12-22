package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		done <- serveHTTPCapture(ctx, ln, upstream.URL, log, "capture.jsonl", "", "")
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

func writeTestCertificate(t *testing.T) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("test certificate did not parse")
	}
	return certPath, keyPath, pool
}

func TestServeHTTPCaptureTLS(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure-ok"))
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
	certPath, keyPath, pool := writeTestCertificate(t)
	go func() {
		done <- serveHTTPCapture(ctx, ln, upstream.URL, log, "capture.jsonl", certPath, keyPath)
	}()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}, Timeout: 2 * time.Second}
	resp, err := client.Get("https://" + ln.Addr().String() + "/secure")
	if err != nil {
		cancel()
		t.Fatalf("TLS capture proxy request failed: %v", err)
	}

	legacyConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	if err != nil {
		cancel()
		t.Fatalf("legacy TLS 1.0 RSA handshake failed: %v", err)
	}
	if legacyConn.ConnectionState().Version != tls.VersionTLS10 {
		legacyConn.Close()
		cancel()
		t.Fatalf("unexpected legacy TLS version %x", legacyConn.ConnectionState().Version)
	}
	legacyConn.Close()

	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve TLS HTTP capture: %v", err)
	}
	if string(body) != "secure-ok" {
		t.Fatalf("response body %q", body)
	}
	if !strings.Contains(output.String(), "GET /secure") || !strings.Contains(output.String(), "secure-ok") {
		t.Fatalf("missing TLS capture events: %s", output.String())
	}
}
