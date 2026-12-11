package capture

import (
	"strconv"
	"testing"
)

func TestParserFramesAcrossChunks(t *testing.T) {
	p := &Parser{}
	payload := "MIME-Version: 1.0\r\n\r\nhello"
	input := "VER 1 MSNP2\r\nMSG 2 A " + strconv.Itoa(len(payload)) + "\r\n" + payload
	frames := p.Feed([]byte(input[:12]))
	if len(frames) != 0 {
		t.Fatalf("unexpected early frames %#v", frames)
	}
	frames = p.Feed([]byte(input[12:]))
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2", len(frames))
	}
	if frames[0].Line != "VER 1 MSNP2" {
		t.Fatalf("first line %q", frames[0].Line)
	}
	if frames[1].Line != "MSG 2 A "+strconv.Itoa(len(payload)) || string(frames[1].Payload) != payload {
		t.Fatalf("bad payload frame %#v", frames[1])
	}
}

func TestPrintablePayload(t *testing.T) {
	if _, ok := PrintablePayload([]byte("hello\r\n")); !ok {
		t.Fatal("expected text payload to be printable")
	}
	if _, ok := PrintablePayload([]byte{0, 1, 2}); ok {
		t.Fatal("expected binary payload to be non-printable")
	}
}

func TestParserRejectsOversizedLengthWithoutPanic(t *testing.T) {
	p := &Parser{}
	line := "MSG 1 A " + strconv.FormatInt(int64(^uint(0)>>1), 10) + "\r\n"
	frames := p.Feed([]byte(line))
	if len(frames) != 0 {
		t.Fatalf("unexpected frames %#v", frames)
	}
}
