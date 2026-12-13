package zfscrypt

import (
	stdhmac "crypto/hmac"
	"crypto/sha512"
	"testing"
)

// VerifyHMAC accepts exactly the HMAC-SHA512-256 of the data and refuses a
// flipped bit, a truncated or extended tag, an empty one, a wrong key and
// wrong data (audit L6). The expected tag comes from crypto/hmac directly,
// not from this package's HMAC.
func TestVerifyHMAC(t *testing.T) {
	key := makePattern(HMACKeyLen, 0x11)
	data := []byte("per-block salt")
	m := stdhmac.New(sha512.New, key)
	m.Write(data)
	good := m.Sum(nil)[:32]

	if !VerifyHMAC(key, data, good) {
		t.Fatal("the correct tag was refused")
	}
	for i := range good {
		bad := append([]byte(nil), good...)
		bad[i] ^= 1
		if VerifyHMAC(key, data, bad) {
			t.Fatalf("a tag with byte %d flipped was accepted", i)
		}
	}
	for name, want := range map[string][]byte{
		"truncated": good[:31],
		"extended":  append(append([]byte(nil), good...), 0),
		"empty":     {},
		"nil":       nil,
	} {
		if VerifyHMAC(key, data, want) {
			t.Errorf("%s tag accepted", name)
		}
	}
	if VerifyHMAC(makePattern(HMACKeyLen, 0x12), data, good) {
		t.Error("a tag under another key was accepted")
	}
	if VerifyHMAC(key, []byte("other"), good) {
		t.Error("a tag over other data was accepted")
	}
	for _, k := range [][]byte{nil, {}, key[:HMACKeyLen-1], append(append([]byte{}, key...), 0)} {
		if VerifyHMAC(k, data, HMAC(k, data)) {
			t.Errorf("a key of %d bytes was accepted", len(k))
		}
	}
}
