package server

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

const msnp11Modulus = 0x7fffffff

func solveMSNP11Challenge(publicKey, privateKey, challenge string) string {
	initial := md5.Sum([]byte(challenge + privateKey))
	privateSeed := make([]uint64, 4)
	for i := range privateSeed {
		privateSeed[i] = uint64(binary.LittleEndian.Uint32(initial[i*4:]) & msnp11Modulus)
	}

	publicText := challenge + publicKey
	publicText += strings.Repeat("0", 8-len(publicText)%8)
	publicSeed := make([]uint64, len(publicText)/4)
	for i := range publicSeed {
		publicSeed[i] = uint64(binary.LittleEndian.Uint32([]byte(publicText[i*4:])) & msnp11Modulus)
	}

	var temp, high, low uint64
	for i := 0; i < len(publicSeed); i += 2 {
		temp = publicSeed[i]
		temp = (temp*0x0e79a9c1)%msnp11Modulus + high
		temp = (temp*privateSeed[0] + privateSeed[1]) % msnp11Modulus

		high = (publicSeed[i+1] + temp) % msnp11Modulus
		high = (high*privateSeed[2] + privateSeed[3]) % msnp11Modulus

		low += high + temp
	}
	high = swapEndian32((high + privateSeed[1]) % msnp11Modulus)
	low = swapEndian32((low + privateSeed[3]) % msnp11Modulus)
	key := swapEndian64((high << 32) + low)

	resultHigh := binary.LittleEndian.Uint64(initial[:8]) ^ key
	resultLow := binary.LittleEndian.Uint64(initial[8:]) ^ key
	out := make([]byte, 16)
	binary.LittleEndian.PutUint64(out[:8], resultHigh)
	binary.LittleEndian.PutUint64(out[8:], resultLow)
	return hex.EncodeToString(out)
}

func swapEndian32(value uint64) uint64 {
	return ((value & 0xff) << 24) | ((value & 0xff00) << 8) | ((value & 0xff0000) >> 8) | ((value & 0xff000000) >> 24)
}

func swapEndian64(value uint64) uint64 {
	return value>>56 |
		((value >> 40) & 0xff00) |
		((value >> 24) & 0xff0000) |
		((value >> 8) & 0xff000000) |
		((value << 8) & 0xff00000000) |
		((value << 24) & 0xff0000000000) |
		((value << 40) & 0xff000000000000) |
		(value << 56)
}
