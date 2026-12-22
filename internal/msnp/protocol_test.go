package msnp

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func TestEncodeDecode(t *testing.T) {
	input := "A user%name\r\nwith unicode é"
	encoded := Encode(input)
	if encoded == input {
		t.Fatalf("expected input to be encoded")
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != input {
		t.Fatalf("decoded %q, want %q", decoded, input)
	}
}

func TestReadPayloadMessage(t *testing.T) {
	payload := []byte("MIME-Version: 1.0\r\n\r\nhello")
	raw := append([]byte("MSG 4 A "+strconv.Itoa(len(payload))+"\r\n"), payload...)
	msg, err := ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Command != "MSG" {
		t.Fatalf("command %q", msg.Command)
	}
	if len(msg.Args) != 2 || msg.Args[0] != "4" || msg.Args[1] != "A" {
		t.Fatalf("args %#v", msg.Args)
	}
	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("payload %q, want %q", msg.Payload, payload)
	}
}

func TestWritePayloadMessage(t *testing.T) {
	var out bytes.Buffer
	payload := []byte("hello")
	if err := WritePayload(bufio.NewWriter(&out), "MSG", []string{"user@example.com", "User Name"}, payload); err != nil {
		t.Fatal(err)
	}
	want := "MSG user@example.com User%20Name 5\r\nhello"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestReadMessageRejectsOversizedPayload(t *testing.T) {
	raw := "MSG 1 A 4194305\r\n"
	if _, err := ReadMessage(bufio.NewReader(strings.NewReader(raw))); err == nil {
		t.Fatal("expected oversized payload to fail")
	}
}

func TestReadMessageRejectsOversizedCommandLine(t *testing.T) {
	raw := "VER " + strings.Repeat("A", MaxCommandLineBytes) + "\r\n"
	if _, err := ReadMessage(bufio.NewReader(strings.NewReader(raw))); err == nil {
		t.Fatal("expected oversized command line to fail")
	}
}

func TestReadGCFRequestWithoutPayload(t *testing.T) {
	msg, err := ReadMessage(bufio.NewReader(strings.NewReader("GCF 4 Shields.xml\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 2 || len(msg.Payload) != 0 {
		t.Fatalf("unexpected GCF request %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestReadGCFResponseWithPayload(t *testing.T) {
	payload := []byte("<config/>")
	raw := append([]byte("GCF 4 Shields.xml 9\r\n"), payload...)
	msg, err := ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 2 || string(msg.Payload) != string(payload) {
		t.Fatalf("unexpected GCF response %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestReadMSNP13GCFWithPayload(t *testing.T) {
	payload := []byte("<Policies/>")
	raw := append([]byte("GCF 0 11\r\n"), payload...)
	msg, err := ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 1 || msg.Args[0] != "0" || string(msg.Payload) != string(payload) {
		t.Fatalf("unexpected MSNP13 GCF %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestReadADLResponseWithoutPayload(t *testing.T) {
	msg, err := ReadMessage(bufio.NewReader(strings.NewReader("ADL 4 OK\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 2 || len(msg.Payload) != 0 {
		t.Fatalf("unexpected ADL response %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestReadUUNResponseWithoutPayload(t *testing.T) {
	msg, err := ReadMessage(bufio.NewReader(strings.NewReader("UUN 4 OK\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 2 || len(msg.Payload) != 0 {
		t.Fatalf("unexpected UUN response %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestQRYPayloadOnlyWhenLengthPresent(t *testing.T) {
	response, err := ReadMessage(bufio.NewReader(strings.NewReader("QRY 6\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Payload) != 0 || len(response.Args) != 1 {
		t.Fatalf("unexpected QRY response %#v", response)
	}

	challengeResponse := strings.Repeat("a", 32)
	request, err := ReadMessage(bufio.NewReader(strings.NewReader("QRY 6 PROD01065C%ZFN6F 32\r\n" + challengeResponse)))
	if err != nil {
		t.Fatal(err)
	}
	if len(request.Args) != 2 || request.Args[1] != "PROD01065C%ZFN6F" || string(request.Payload) != challengeResponse {
		t.Fatalf("unexpected QRY request %#v payload %q", request.Args, request.Payload)
	}
}

func TestReadVASResponseWithoutPayload(t *testing.T) {
	msg, err := ReadMessage(bufio.NewReader(strings.NewReader("VAS 4\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 1 || len(msg.Payload) != 0 {
		t.Fatalf("unexpected VAS response %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestReadVASRequestWithPayload(t *testing.T) {
	payload := []byte("<x></x>")
	raw := append([]byte("VAS 4 user@example.com 1 0 7\r\n"), payload...)
	msg, err := ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 4 || string(msg.Payload) != string(payload) {
		t.Fatalf("unexpected VAS request %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestMSNObjectCanonicalWireEncoding(t *testing.T) {
	object := `<msnobj Creator="bob@example.com" Size="4" Type="3" Location="usertile.dat" Friendly="AAA=" SHA1D="abc+/=" />`
	encoded := Encode(object)
	for _, disallowed := range []string{"<", " ", "\"", "@", "/", "=", "+", "?"} {
		if strings.Contains(encoded, disallowed) {
			t.Fatalf("MSNObject wire encoding contains %q: %s", disallowed, encoded)
		}
	}
	if !strings.HasPrefix(encoded, "%3Cmsnobj%20Creator%3D%22bob%40example.com%22") {
		t.Fatalf("unexpected MSNObject wire encoding %s", encoded)
	}
	decoded, err := Decode(encoded)
	if err != nil || decoded != object {
		t.Fatalf("MSNObject round trip failed %q %v", decoded, err)
	}
	if DecodeMSNObject(encoded) != object {
		t.Fatalf("DecodeMSNObject did not decode wire object")
	}
}

func TestReadBarePNGWithTransactionID(t *testing.T) {
	msg, err := ReadMessage(bufio.NewReader(strings.NewReader("PNG 7\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 1 || msg.Args[0] != "7" || len(msg.Payload) != 0 {
		t.Fatalf("unexpected bare PNG %#v payload %q", msg.Args, msg.Payload)
	}
}

func TestReadMSNP24ThreadErrorPayload(t *testing.T) {
	payload := []byte("\r\n<thread><id>19:test@thread.skype</id></thread>")
	raw := append([]byte("241 4 MSGR "+strconv.Itoa(len(payload))+"\r\n"), payload...)
	msg, err := ReadMessage(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Args) != 2 || msg.Args[0] != "4" || msg.Args[1] != "MSGR" || !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("unexpected MSNP24 error frame %#v payload %q", msg.Args, msg.Payload)
	}
}
