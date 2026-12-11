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
	"MSG": true,
	"QRY": true,
	"UUX": true,
	"NOT": true,
	"ADL": true,
	"FQY": true,
	"RML": true,
	"UUN": true,
	"UUM": true,
	"PUT": true,
	"DEL": true,
	"SDG": true,
	"VAS": true,
	"SDC": true,
}

type Message struct {
	Command string
	Args    []string
	Payload []byte
}

func HasPayload(command string) bool {
	return payloadCommands[command]
}

func ReadMessage(r *bufio.Reader) (*Message, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return nil, errors.New("empty MSNP command line")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil, errors.New("empty MSNP command line")
	}

	msg := &Message{Command: fields[0], Args: append([]string(nil), fields[1:]...)}
	if payloadCommands[msg.Command] {
		if len(msg.Args) == 0 {
			return nil, fmt.Errorf("%s missing payload length", msg.Command)
		}
		length, err := strconv.Atoi(msg.Args[len(msg.Args)-1])
		if err != nil || length < 0 {
			return nil, fmt.Errorf("%s has invalid payload length", msg.Command)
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
			return "", errors.New("truncated percent escape")
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", errors.New("invalid percent escape")
		}
		out = append(out, byte(v))
		i += 2
	}
	return string(out), nil
}
