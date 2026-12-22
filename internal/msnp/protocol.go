package msnp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var payloadCommands = map[string]bool{
	"CNT": true,
	"ATH": true,
	"BND": true,
	"GET": true,
	"PNG": true,
	"MSG": true,
	"QRY": true,
	"UUX": true,
	"UBX": true,
	"UBN": true,
	"UBM": true,
	"GCF": true,
	"NOT": true,
	"ADL": true,
	"FQY": true,
	"RML": true,
	"UUN": true,
	"UUM": true,
	"PUT": true,
	"DEL": true,
	"SDG": true,
	"NFY": true,
	"VAS": true,
	"SDC": true,
	"PAG": true,
	"PGD": true,
	"IPG": true,
}

const (
	MaxCommandLineBytes = 16 * 1024
	MaxPayloadBytes     = 4 * 1024 * 1024
)

type Message struct {
	Command string
	Args    []string
	Payload []byte
}

func HasPayload(command string) bool {
	return payloadCommands[command]
}

func ReadMessage(r *bufio.Reader) (*Message, error) {
	line, err := readCommandLine(r)
	if err != nil {
		return nil, err
	}
	if line == "" {
		return nil, errors.New("empty MSNP command line")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil, errors.New("empty MSNP command line")
	}

	msg := &Message{Command: fields[0], Args: append([]string(nil), fields[1:]...)}
	expectPayload := payloadCommands[msg.Command]
	switch msg.Command {
	case "CNT", "ATH", "BND", "GET":
		expectPayload = len(msg.Args) > 0 && numericArgument(msg.Args[len(msg.Args)-1])
	case "PNG":
		expectPayload = len(msg.Args) >= 3 && numericArgument(msg.Args[len(msg.Args)-1])
	case "241":
		expectPayload = len(msg.Args) >= 3 && numericArgument(msg.Args[len(msg.Args)-1])
	case "GCF":
		expectPayload = len(fields) > 3 || (len(fields) == 3 && numericArgument(fields[2]))
	case "QRY":
		expectPayload = len(fields) > 2
	case "ADL", "RML", "UUN":
		expectPayload = len(msg.Args) > 0 && numericArgument(msg.Args[len(msg.Args)-1])
	case "VAS":
		expectPayload = len(msg.Args) >= 5
	}
	if expectPayload {
		if len(msg.Args) == 0 {
			return nil, fmt.Errorf("%s missing payload length", msg.Command)
		}
		length, err := strconv.Atoi(msg.Args[len(msg.Args)-1])
		if err != nil || length < 0 {
			return nil, fmt.Errorf("%s has invalid payload length", msg.Command)
		}
		if length > MaxPayloadBytes {
			return nil, fmt.Errorf("%s payload too large", msg.Command)
		}
		msg.Args = msg.Args[:len(msg.Args)-1]
		msg.Payload = make([]byte, length)
		if _, err := io.ReadFull(r, msg.Payload); err != nil {
			return nil, err
		}
	}

	for i, arg := range msg.Args {
		decoded, err := Decode(arg)
		if err != nil {
			return nil, err
		}
		msg.Args[i] = decoded
	}
	return msg, nil
}

func numericArgument(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func readCommandLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > MaxCommandLineBytes {
			return "", errors.New("MSNP command line too large")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		break
	}
	text := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	return text, nil
}

func WriteMessage(w *bufio.Writer, command string, args ...string) error {
	return write(w, command, args, nil)
}

func WritePayload(w *bufio.Writer, command string, args []string, payload []byte) error {
	return write(w, command, args, payload)
}

func write(w *bufio.Writer, command string, args []string, payload []byte) error {
	if command == "" {
		return errors.New("empty MSNP command")
	}
	if _, err := w.WriteString(command); err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := w.WriteString(" " + Encode(arg)); err != nil {
			return err
		}
	}
	if payload != nil {
		if _, err := fmt.Fprintf(w, " %d", len(payload)); err != nil {
			return err
		}
	}
	if _, err := w.WriteString("\r\n"); err != nil {
		return err
	}
	if payload != nil {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return w.Flush()
}

func Encode(s string) string {
	if strings.HasPrefix(s, "<msnobj") {
		return EncodeMSNObject(s)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == '%' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func EncodeMSNObject(s string) string {
	const unsafe = " \"#%&+,/:;<=>?@[\\]^`{|}"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 126 || strings.IndexByte(unsafe, c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func DecodeMSNObject(s string) string {
	if strings.Contains(s, "<") || !strings.Contains(s, "%") {
		return s
	}
	decoded, err := Decode(s)
	if err != nil {
		return s
	}
	return decoded
}

func Decode(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			out = append(out, s[i])
			continue
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			out = append(out, s[i])
			continue
		}
		out = append(out, byte(v))
		i += 2
	}
	return string(out), nil
}
