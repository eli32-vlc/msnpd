package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/eli32-vlc/msnpd/internal/capture"
)

type event struct {
	Time          string `json:"time"`
	Direction     string `json:"direction"`
	Line          string `json:"line"`
	PayloadLength int    `json:"payload_length,omitempty"`
	PayloadText   string `json:"payload_text,omitempty"`
	PayloadBase64 string `json:"payload_base64,omitempty"`
}

type logger struct {
	mu     sync.Mutex
	enc    *json.Encoder
	errOut io.Writer
	failed bool
}

func (l *logger) write(direction string, frame capture.Frame) error {
	e := event{
		Time:          time.Now().UTC().Format(time.RFC3339Nano),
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
		go proxy(client, *upstreamAddr, log)
	}
}

func proxy(client net.Conn, upstreamAddr string, log *logger) {
	defer client.Close()
	upstream, err := net.DialTimeout("tcp", upstreamAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	done := make(chan struct{}, 2)
	go relay(client, upstream, "server-to-client", log, done)
	go relay(upstream, client, "client-to-server", log, done)
	<-done
}

func relay(dst, src net.Conn, direction string, log *logger, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	parser := &capture.Parser{}
	buf := make([]byte, 32*1024)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			for _, frame := range parser.Feed(chunk) {
				if err := log.write(direction, frame); err != nil {
					return
				}
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				return
			}
			return
		}
	}
}
