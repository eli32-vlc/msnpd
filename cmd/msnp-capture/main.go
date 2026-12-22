package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/eli32-vlc/msnpd/internal/capture"
)

type event struct {
	Time          string            `json:"time"`
	ConnID        uint64            `json:"conn_id,omitempty"`
	ClientAddr    string            `json:"client_addr,omitempty"`
	Direction     string            `json:"direction"`
	Line          string            `json:"line"`
	Headers       map[string]string `json:"headers,omitempty"`
	PayloadLength int               `json:"payload_length,omitempty"`
	PayloadText   string            `json:"payload_text,omitempty"`
	PayloadBase64 string            `json:"payload_base64,omitempty"`
}

type logger struct {
	mu     sync.Mutex
	enc    *json.Encoder
	errOut io.Writer
	failed bool
	nextID atomic.Uint64
}

func (l *logger) write(direction string, frame capture.Frame, connID uint64, clientAddr string) error {
	e := event{
		Time:          time.Now().UTC().Format(time.RFC3339Nano),
		ConnID:        connID,
		ClientAddr:    clientAddr,
		Direction:     direction,
		Line:          frame.Line,
		PayloadLength: len(frame.Payload),
	}
	if len(frame.Payload) != 0 {
		if text, ok := capture.PrintablePayload(frame.Payload); ok {
			e.PayloadText = text
		} else {
			e.PayloadBase64 = base64.StdEncoding.EncodeToString(frame.Payload)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(e); err != nil {
		if !l.failed {
			fmt.Fprintf(l.errOut, "capture write failed: %v\n", err)
			l.failed = true
		}
		return err
	}
	return nil
}

func (l *logger) writeClose(direction string, connID uint64, clientAddr string) error {
	e := event{
		Time:       time.Now().UTC().Format(time.RFC3339Nano),
		ConnID:     connID,
		ClientAddr: clientAddr,
		Direction:  direction,
		Line:       "CLOSE",
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enc.Encode(e)
}

func (l *logger) writeRaw(direction, line string, headers map[string]string, payload []byte) error {
	e := event{
		Time:          time.Now().UTC().Format(time.RFC3339Nano),
		Direction:     direction,
		Line:          line,
		Headers:       headers,
		PayloadLength: len(payload),
	}
	if len(payload) != 0 {
		if text, ok := capture.PrintablePayload(payload); ok {
			e.PayloadText = text
		} else {
			e.PayloadBase64 = base64.StdEncoding.EncodeToString(payload)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(e); err != nil {
		if !l.failed {
			fmt.Fprintf(l.errOut, "capture write failed: %v\n", err)
			l.failed = true
		}
		return err
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "msnp-capture:", err)
		os.Exit(1)
	}
}

func run() error {
	listenAddr := flag.String("listen", "127.0.0.1:18630", "listen address")
	upstreamAddr := flag.String("upstream", "127.0.0.1:1863", "upstream server address")
	outPath := flag.String("out", "capture.jsonl", "capture output path")
	mode := flag.String("mode", "msnp", "capture mode: msnp or http")
	tlsCert := flag.String("tls-cert", "", "TLS certificate file for HTTP capture")
	tlsKey := flag.String("tls-key", "", "TLS private key file for HTTP capture")
	flag.Parse()

	out, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if err := out.Chmod(0o600); err != nil {
		return err
	}
	log := &logger{enc: json.NewEncoder(out), errOut: os.Stderr}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	lc := net.ListenConfig{}
	if *mode == "http" {
		ln, err := lc.Listen(ctx, "tcp", *listenAddr)
		if err != nil {
			return err
		}
		if (*tlsCert == "") != (*tlsKey == "") {
			return errors.New("-tls-cert and -tls-key must be provided together")
		}
		return serveHTTPCapture(ctx, ln, *upstreamAddr, log, *outPath, *tlsCert, *tlsKey)
	}
	if *mode != "msnp" {
		return fmt.Errorf("unsupported mode %q", *mode)
	}
	ln, err := lc.Listen(ctx, "tcp", *listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	fmt.Printf("capturing %s -> %s into %s\n", *listenAddr, *upstreamAddr, *outPath)

	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go proxy(client, *upstreamAddr, log, log.nextID.Add(1))
	}
}

func proxy(client net.Conn, upstreamAddr string, log *logger, connID uint64) {
	defer client.Close()
	upstream, err := net.DialTimeout("tcp", upstreamAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	done := make(chan struct{}, 2)
	clientAddr := client.RemoteAddr().String()
	go relay(client, upstream, "server-to-client", log, done, connID, clientAddr)
	go relay(upstream, client, "client-to-server", log, done, connID, clientAddr)
	<-done
}

func relay(dst, src net.Conn, direction string, log *logger, done chan<- struct{}, connID uint64, clientAddr string) {
	defer func() { done <- struct{}{} }()
	parser := &capture.Parser{}
	buf := make([]byte, 32*1024)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			for _, frame := range parser.Feed(chunk) {
				if err := log.write(direction, frame, connID, clientAddr); err != nil {
					return
				}
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				_ = log.writeClose(direction, connID, clientAddr)
			}
			return
		}
	}
}

func captureHeader(values http.Header) map[string]string {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, headerValues := range values {
		out[key] = strings.Join(headerValues, ", ")
	}
	return out
}

func readCapturedBody(body io.ReadCloser, limit int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("captured HTTP body exceeds %d bytes", limit)
	}
	return data, nil
}

type captureRoundTripper struct {
	base http.RoundTripper
	log  *logger
}

func (t *captureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	requestBody, err := readCapturedBody(req.Body, 1024*1024)
	if err != nil {
		return nil, err
	}
	if requestBody != nil {
		req.Body = io.NopCloser(bytes.NewReader(requestBody))
	}
	if err := t.log.writeRaw("client-to-server", req.Method+" "+req.URL.RequestURI()+" "+req.Proto, captureHeader(req.Header), requestBody); err != nil {
		return nil, err
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	responseBody, err := readCapturedBody(resp.Body, 1024*1024)
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(responseBody))
	if err := t.log.writeRaw("server-to-client", resp.Proto+" "+resp.Status, captureHeader(resp.Header), responseBody); err != nil {
		resp.Body.Close()
		return nil, err
	}
	return resp, nil
}

func legacyCompatibleCipherSuites() []uint16 {
	seen := make(map[uint16]bool)
	var suites []uint16
	for _, suite := range tls.CipherSuites() {
		if !seen[suite.ID] {
			seen[suite.ID] = true
			suites = append(suites, suite.ID)
		}
	}
	for _, suite := range tls.InsecureCipherSuites() {
		if strings.Contains(suite.Name, "RC4") || seen[suite.ID] {
			continue
		}
		seen[suite.ID] = true
		suites = append(suites, suite.ID)
	}
	return suites
}

func preserveLegacyResponseHeaderCase(headers http.Header) {
	legacy := map[string]string{
		"Passporturls":        "PassportURLs",
		"Www-Authenticate":    "WWW-Authenticate",
		"Authentication-Info": "Authentication-Info",
	}
	for canonical, original := range legacy {
		values, ok := headers[canonical]
		if !ok {
			continue
		}
		delete(headers, canonical)
		headers[original] = values
	}
}

type legacyCaseResponseWriter struct {
	http.ResponseWriter
}

func (w legacyCaseResponseWriter) WriteHeader(statusCode int) {
	preserveLegacyResponseHeaderCase(w.Header())
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w legacyCaseResponseWriter) Write(data []byte) (int, error) {
	preserveLegacyResponseHeaderCase(w.Header())
	return w.ResponseWriter.Write(data)
}

func serveHTTPCapture(ctx context.Context, ln net.Listener, upstreamAddr string, log *logger, outPath, tlsCert, tlsKey string) error {
	if !strings.Contains(upstreamAddr, "://") {
		upstreamAddr = "http://" + upstreamAddr
	}
	target, err := url.Parse(upstreamAddr)
	if err != nil || target.Host == "" {
		return fmt.Errorf("invalid HTTP upstream %q", upstreamAddr)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Host = target.Host
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		preserveLegacyResponseHeaderCase(resp.Header)
		return nil
	}
	proxy.Transport = &captureRoundTripper{base: http.DefaultTransport, log: log}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(legacyCaseResponseWriter{ResponseWriter: w}, r)
	}), ReadHeaderTimeout: 10 * time.Second}
	if tlsCert != "" {
		server.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: legacyCompatibleCipherSuites(),
		}
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	fmt.Printf("capturing HTTP %s -> %s into %s\n", ln.Addr().String(), target.String(), outPath)
	if tlsCert != "" {
		err = server.ServeTLS(ln, tlsCert, tlsKey)
	} else {
		err = server.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
