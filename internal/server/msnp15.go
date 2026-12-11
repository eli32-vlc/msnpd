package server

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

func newRPSChallenge() (string, error) {
	nonce := make([]byte, 48)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(nonce), nil
}

func hmacSHA1(key, data []byte) []byte {
	h := hmac.New(sha1.New, key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func generateRPSKey(key, msg []byte) []byte {
	hash1 := hmacSHA1(key, msg)
	hash2Input := append(append([]byte(nil), hash1...), msg...)
	hash2 := hmacSHA1(key, hash2Input)
	hash3 := hmacSHA1(key, hash1)
	hash4Input := append(append([]byte(nil), hash3...), msg...)
	hash4 := hmacSHA1(key, hash4Input)
	out := append([]byte(nil), hash2...)
	return append(out, hash4[:4]...)
}

func encryptTripleDESCBC(key, iv, msg []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != block.BlockSize() {
		return nil, errors.New("invalid triple-DES IV length")
	}
	padding := block.BlockSize() - len(msg)%block.BlockSize()
	padded := make([]byte, len(msg)+padding)
	copy(padded, msg)
	for i := len(msg); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func validateRPSResponse(challenge, binarySecretValue, responseValue string) bool {
	secret, err := base64.StdEncoding.DecodeString(binarySecretValue)
	if err != nil || len(secret) == 0 {
		return false
	}
	response, err := base64.StdEncoding.DecodeString(responseValue)
	if err != nil || len(response) < 28 {
		return false
	}
	header := make([]uint32, 7)
	for i := range header {
		header[i] = binary.LittleEndian.Uint32(response[i*4 : (i+1)*4])
	}
	if header[0] != 28 || header[1] != 1 || header[2] != 0x6603 || header[3] != 0x8004 || header[4] != 8 || header[5] != 20 {
		return false
	}
	cipherLength := uint64(header[6])
	if uint64(len(response)-28) != 8+20+cipherLength {
		return false
	}
	payload := response[28:]
	iv := payload[:8]
	responseHash := payload[8:28]
	responseCipher := payload[28:]

	key2 := generateRPSKey(secret, []byte("WS-SecureConversationSESSION KEY HASH"))
	key3 := generateRPSKey(secret, []byte("WS-SecureConversationSESSION KEY ENCRYPTION"))
	expectedHash := hmacSHA1(key2, []byte(challenge))
	expectedCipher, err := encryptTripleDESCBC(key3, iv, []byte(challenge))
	if err != nil {
		return false
	}
	return hmac.Equal(responseHash, expectedHash) && hmac.Equal(responseCipher, expectedCipher)
}
