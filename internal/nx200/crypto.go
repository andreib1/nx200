package nx200

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
)

// ---------------------------------------------------------------------------
// Textbook RSA — mirrors the Tom Wu JS bn library used by the router UI.
//
// For the sign blob the UI calls $.rsa.encrypt(val, nn, ee, 512, 0), i.e.
// flag=0 -> "nopadding": the string is UTF-8-packed into a block of
// n.bitLength()/8 bytes (written from index 0 upward, remainder zero-filled),
// the block is interpreted as a big-endian integer and raised to e mod n.
// The result is emitted as hex, left-padded with '0' to 2*block chars
// (128 chars for the 512-bit key).
// ---------------------------------------------------------------------------

// RSAKey holds the router's public key parameters (hex strings).
type RSAKey struct {
	N string // modulus, hex
	E string // exponent, hex ("010001")
}

// blockSize returns the RSA block size in bytes (64 for the 512-bit key).
func (k RSAKey) blockSize() (int, error) {
	n, ok := new(big.Int).SetString(k.N, 16)
	if !ok {
		return 0, fmt.Errorf("nx200: bad RSA modulus")
	}
	return (n.BitLen() + 7) / 8, nil
}

// rsaEncryptHex performs TP-Link's "nopadding" RSA on one block-sized
// chunk of msg and returns the zero-padded hex string.
func (k RSAKey) rsaEncryptHex(chunk []byte) (string, error) {
	n, ok := new(big.Int).SetString(k.N, 16)
	if !ok {
		return "", fmt.Errorf("nx200: bad RSA modulus")
	}
	e, ok := new(big.Int).SetString(k.E, 16)
	if !ok {
		return "", fmt.Errorf("nx200: bad RSA exponent")
	}
	block := (n.BitLen() + 7) / 8
	if len(chunk) > block {
		return "", fmt.Errorf("nx200: RSA chunk %d exceeds block %d", len(chunk), block)
	}

	ba := make([]byte, block)
	j := 0
	for _, r := range string(chunk) {
		if j >= block {
			return "", fmt.Errorf("nx200: message too long for RSA block")
		}
		c := r
		switch {
		case c < 128:
			ba[j] = byte(c)
			j++
		case c < 2048:
			ba[j] = byte(c&63) | 128
			j++
			if j >= block {
				return "", fmt.Errorf("nx200: message too long for RSA block")
			}
			ba[j] = byte(c>>6) | 192
			j++
		default:
			ba[j] = byte(c&63) | 128
			j++
			if j >= block {
				return "", fmt.Errorf("nx200: message too long for RSA block")
			}
			ba[j] = byte((c>>6)&63) | 128
			j++
			if j >= block {
				return "", fmt.Errorf("nx200: message too long for RSA block")
			}
			ba[j] = byte(c>>12) | 224
			j++
		}
	}
	// remaining bytes stay zero, as the JS polyfill fills the tail with 0

	m := new(big.Int).SetBytes(ba)
	ct := new(big.Int).Exp(m, e, n)

	h := ct.Text(16)
	for len(h) < 2*block {
		h = "0" + h
	}
	return h, nil
}

// rsaEncryptChunked splits msg into block-size byte chunks and encrypts
// each, concatenating the hex output. The sign payloads used here fit in
// a single 64-byte chunk.
func (k RSAKey) rsaEncryptChunked(msg string) (string, error) {
	step, err := k.blockSize()
	if err != nil {
		return "", err
	}
	b := []byte(msg)
	var out string
	for start := 0; start < len(b); start += step {
		end := start + step
		if end > len(b) {
			end = len(b)
		}
		s, err := k.rsaEncryptHex(b[start:end])
		if err != nil {
			return "", err
		}
		out += s
	}
	if out == "" {
		return "", fmt.Errorf("nx200: empty RSA message")
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// AES-128-CBC with PKCS7 padding, base64 output — matches $.encrypt.AES.
// Key and IV are plain UTF-8 strings (16 chars each).
// ---------------------------------------------------------------------------

type aesCipher struct {
	key []byte
	iv  []byte
}

func newAESCipher(key, iv string) (*aesCipher, error) {
	if len(key) != 16 || len(iv) != 16 {
		return nil, fmt.Errorf("nx200: AES key/iv must be 16 chars, got %d/%d", len(key), len(iv))
	}
	return &aesCipher{key: []byte(key), iv: []byte(iv)}, nil
}

func (a *aesCipher) encrypt(plain string) (string, error) {
	block, err := aes.NewCipher(a.key)
	if err != nil {
		return "", err
	}
	data := []byte(plain)
	pad := 16 - len(data)%16
	for i := 0; i < pad; i++ {
		data = append(data, byte(pad))
	}
	enc := cipher.NewCBCEncrypter(block, a.iv)
	out := make([]byte, len(data))
	enc.CryptBlocks(out, data)
	return base64.StdEncoding.EncodeToString(out), nil
}

func (a *aesCipher) decrypt(b64 string) (string, error) {
	block, err := aes.NewCipher(a.key)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("nx200: bad base64 response: %w", err)
	}
	if len(raw) == 0 || len(raw)%16 != 0 {
		return "", fmt.Errorf("nx200: response not AES-block aligned (%d bytes)", len(raw))
	}
	dec := cipher.NewCBCDecrypter(block, a.iv)
	out := make([]byte, len(raw))
	dec.CryptBlocks(out, raw)
	if n := len(out); n > 0 {
		pad := int(out[n-1])
		if pad > 0 && pad <= 16 && int(out[n-pad]) == pad {
			out = out[:n-pad]
		}
	}
	return string(out), nil
}

// genAESKey reproduces the JS encryptor: (Date.now() + Math.random()*1e9)
// truncated to 16 chars, for both key and iv. The router only sees them
// inside the RSA-signed blob, so the format just needs to be consistent;
// mirroring the JS keeps the ciphertext lengths familiar to the router.
func genAESKey() (key, iv string) {
	now := fmt.Sprintf("%d", nowMillis())
	key = truncate16(now + fmt.Sprintf("%.0f", rand01()*1e9))
	iv = truncate16(now + fmt.Sprintf("%.0f", rand01()*1e9))
	return key, iv
}

func truncate16(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// MD5Hex returns the lowercase hex MD5 of s.
func MD5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Base64UTF8 encodes a string to base64 (used for UserName field).
func Base64UTF8(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}
