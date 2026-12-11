package server

import (
	"encoding/base64"
	"strings"
	"testing"
)

func testOIMMIME(t *testing.T, content string) (string, bool) {
	t.Helper()
	headers, body, ok := splitMIMEHeaders([]byte(content))
	if !ok {
		t.Fatal("test MIME did not parse")
	}
	runID, valid := validOIMMIME(headers, "1")
	if !valid {
		return "", false
	}
	if _, validBody := decodeOfflineBase64(body); !validBody {
		return "", false
	}
	return runID, true
}

func TestOIMWSChallengesAreIndependentPerDevice(t *testing.T) {
	server := New(DefaultConfig(), openTestStore(t))
	appid := "PROD0112J1LW7%NB"
	firstChallenge, err := server.oimLockKeyChallenge("bob@example.com", appid)
	if err != nil {
		t.Fatal(err)
	}
	secondChallenge, err := server.oimLockKeyChallenge("bob@example.com", appid)
	if err != nil {
		t.Fatal(err)
	}
	firstResponse := solveMSNP11Challenge(appid, msnp6ChallengeKeys[appid], firstChallenge)
	secondResponse := solveMSNP11Challenge(appid, msnp6ChallengeKeys[appid], secondChallenge)
	if !server.validateOIMLockKey("bob@example.com", appid, firstResponse) {
		t.Fatal("first ticket challenge did not validate")
	}
	if !server.validateOIMLockKey("bob@example.com", appid, secondResponse) {
		t.Fatal("second ticket challenge was invalidated by the first ticket")
	}
}

func TestOIMWSMIMEValidation(t *testing.T) {
	valid := "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\nX-OIM-Message-Type: OfflineMessage\nX-OIM-Run-Id: {62554900-7F16-489B-8484-B2C49DA78FD6}\nX-OIM-Sequence-Num: 1\n\n" + base64.StdEncoding.EncodeToString([]byte("hello"))
	if runID, ok := testOIMMIME(t, valid); !ok || runID != "{62554900-7f16-489b-8484-b2c49da78fd6}" {
		t.Fatalf("valid OIM MIME rejected as %q, %v", runID, ok)
	}
	for name, mutate := range map[string]func(string) string{
		"forbidden sender header": func(value string) string {
			return strings.Replace(value, "\n\n", "\nFrom: attacker@example.com\n\n", 1)
		},
		"sequence mismatch": func(value string) string {
			return strings.Replace(value, "X-OIM-Sequence-Num: 1", "X-OIM-Sequence-Num: 2", 1)
		},
		"missing run id": func(value string) string {
			return strings.Replace(value, "X-OIM-Run-Id: {62554900-7F16-489B-8484-B2C49DA78FD6}\n", "", 1)
		},
		"wrong encoding": func(value string) string { return strings.Replace(value, "base64", "8bit", 1) },
		"invalid body":   func(value string) string { return value + "!!!" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := testOIMMIME(t, mutate(valid)); ok {
				t.Fatal("invalid OIM MIME accepted")
			}
		})
	}
}
