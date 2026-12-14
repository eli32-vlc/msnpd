package server

import (
	"crypto/md5"
	"strings"
)

// unixMD5Crypt implements the classic $1$ MD5-crypt password hashing scheme,
// required by the YMSG v1 challenge-response algorithm (which uses the
// well-known fixed salt "_2S43d5f").

const md5cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func md5cryptTo64(value, length int) string {
	var out strings.Builder
	for length > 0 {
		out.WriteByte(md5cryptAlphabet[value&0x3f])
		value >>= 6
		length--
	}
	return out.String()
}

func unixMD5Crypt(password, salt string) string {
	if strings.HasPrefix(salt, "$1$") {
		salt = salt[3:]
	}
	if idx := strings.IndexByte(salt, '$'); idx >= 0 {
		salt = salt[:idx]
	}
	if len(salt) > 8 {
		salt = salt[:8]
	}

	pw := []byte(password)
	primary := md5.New()
	primary.Write(pw)
	primary.Write([]byte("$1$"))
	primary.Write([]byte(salt))

	alternate := md5.New()
	alternate.Write(pw)
	alternate.Write([]byte(salt))
	alternate.Write(pw)
	altSum := alternate.Sum(nil)

	for i := len(pw); i > 0; i -= 16 {
		n := 16
		if i < 16 {
			n = i
		}
		primary.Write(altSum[:n])
	}
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 == 1 {
			primary.Write([]byte{0})
		} else {
			primary.Write(pw[:1])
		}
	}
	sum := primary.Sum(nil)

	for i := 0; i < 1000; i++ {
		round := md5.New()
		if i&1 == 1 {
			round.Write(pw)
		} else {
			round.Write(sum)
		}
		if i%3 != 0 {
			round.Write([]byte(salt))
		}
		if i%7 != 0 {
			round.Write(pw)
		}
		if i&1 == 1 {
			round.Write(sum)
		} else {
			round.Write(pw)
		}
		sum = round.Sum(nil)
	}

	var out strings.Builder
	out.WriteString("$1$")
	out.WriteString(salt)
	out.WriteString("$")
	out.WriteString(md5cryptTo64((int(sum[0])<<16)|(int(sum[6])<<8)|int(sum[12]), 4))
	out.WriteString(md5cryptTo64((int(sum[1])<<16)|(int(sum[7])<<8)|int(sum[13]), 4))
	out.WriteString(md5cryptTo64((int(sum[2])<<16)|(int(sum[8])<<8)|int(sum[14]), 4))
	out.WriteString(md5cryptTo64((int(sum[3])<<16)|(int(sum[9])<<8)|int(sum[15]), 4))
	out.WriteString(md5cryptTo64((int(sum[4])<<16)|(int(sum[10])<<8)|int(sum[5]), 4))
	out.WriteString(md5cryptTo64(int(sum[11]), 2))
	return out.String()
}
