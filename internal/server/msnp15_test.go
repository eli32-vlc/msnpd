package server

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func testRPSResponse(nonce, secret string, iv []byte) (string, error) {
	key1, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", err
	}
	key2 := generateRPSKey(key1, []byte("WS-SecureConversationSESSION KEY HASH"))
	key3 := generateRPSKey(key1, []byte("WS-SecureConversationSESSION KEY ENCRYPTION"))
	hash := hmacSHA1(key2, []byte(nonce))
	ciphertext, err := encryptTripleDESCBC(key3, iv, []byte(nonce))
	if err != nil {
		return "", err
	}
	response := make([]byte, 28)
	for i, value := range []uint32{28, 1, 0x6603, 0x8004, 8, 20, uint32(len(ciphertext))} {
		binary.LittleEndian.PutUint32(response[i*4:(i+1)*4], value)
	}
	response = append(response, iv...)
	response = append(response, hash...)
	response = append(response, ciphertext...)
	return base64.StdEncoding.EncodeToString(response), nil
}

func TestValidateRPSResponseKnownVector(t *testing.T) {
	nonce := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	secret := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	encoded, err := testRPSResponse(nonce, secret, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	want := "HAAAAAEAAAADZgAABIAAAAgAAAAUAAAASAAAAAAAAAAAAAAA7XgT5ohvaZdoXdrWUUcMF2G8OK2JohyYcK5l5MJSitab33scxJeK/RQXcUr0L+R2ZA9CEAzn0izmUzSMp2LZdxSbHtnuxCmptgtoScHp9E26HjQVkA9YJxgK/HM="
	if encoded != want {
		t.Fatalf("RPS response %q, want %q", encoded, want)
	}
	if !validateRPSResponse(nonce, secret, encoded) {
		t.Fatal("valid RPS response rejected")
	}
	if validateRPSResponse(nonce, secret, encoded[:len(encoded)-4]+"AAAA") {
		t.Fatal("tampered RPS response accepted")
	}
}
