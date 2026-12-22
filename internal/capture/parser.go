package capture

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/eli32-vlc/msnpd/internal/msnp"
)

type Frame struct {
	Line    string
	Payload []byte
}

type Parser struct {
	buf []byte
}

func (p *Parser) Feed(data []byte) []Frame {
	p.buf = append(p.buf, data...)
	var frames []Frame
	for {
		lineEnd := bytes.IndexByte(p.buf, '\n')
		if lineEnd < 0 {
			return frames
		}
		lineBytes := p.buf[:lineEnd+1]
		line := strings.TrimSuffix(strings.TrimSuffix(string(lineBytes), "\n"), "\r")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			p.buf = p.buf[lineEnd+1:]
			continue
		}

		payloadLength := 0
		bareResponse := (fields[0] == "VAS" && len(fields) < 6) || (fields[0] == "PNG" && len(fields) == 2)
		if msnp.HasPayload(fields[0]) && len(fields) > 1 && !bareResponse {
			last := fields[len(fields)-1]
			n, err := strconv.Atoi(last)
			if err == nil {
				maxInt := int(^uint(0) >> 1)
				if n < 0 || n > msnp.MaxPayloadBytes || n > maxInt-lineEnd-1 {
					p.buf = p.buf[lineEnd+1:]
					continue
				}
				if fields[0] != "QRY" || len(fields) >= 3 {
					payloadLength = n
				}
			} else if numericToken(last) {
				p.buf = p.buf[lineEnd+1:]
				continue
			}
		}
		total := lineEnd + 1 + payloadLength
		if len(p.buf) < total {
			return frames
		}
		payload := append([]byte(nil), p.buf[lineEnd+1:total]...)
		frames = append(frames, Frame{Line: line, Payload: payload})
		p.buf = p.buf[total:]
	}
}

func numericToken(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if i == 0 && text[i] == '-' {
			continue
		}
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func PrintablePayload(payload []byte) (string, bool) {
	if !utf8.Valid(payload) {
		return "", false
	}
	for _, r := range string(payload) {
		if r == '\r' || r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return string(payload), true
}
