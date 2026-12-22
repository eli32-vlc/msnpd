package server

// Yahoo's Y64 base64 variant, used throughout the YMSG protocol for
// challenge strings, authentication responses, and cookie tokens.

const y64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._"

func y64Encode(data []byte) string {
	out := make([]byte, 0, len(data)*4/3+4)
	limit := len(data) - len(data)%3
	for i := 0; i < limit; i += 3 {
		b0, b1, b2 := data[i], data[i+1], data[i+2]
		out = append(out,
			y64Alphabet[b0>>2],
			y64Alphabet[((b0<<4)&0x30)|(b1>>4)],
			y64Alphabet[((b1<<2)&0x3c)|(b2>>6)],
			y64Alphabet[b2&0x3f],
		)
	}
	switch len(data) - limit {
	case 1:
		b0 := data[limit]
		out = append(out, y64Alphabet[b0>>2], y64Alphabet[(b0<<4)&0x30], '-', '-')
	case 2:
		b0, b1 := data[limit], data[limit+1]
		out = append(out, y64Alphabet[b0>>2], y64Alphabet[((b0<<4)&0x30)|(b1>>4)], y64Alphabet[(b1<<2)&0x3c], '-')
	}
	return string(out)
}
