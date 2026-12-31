package egress

import (
	"crypto/hmac"
	"crypto/sha1" // RFC 6238's default, and the only one authenticator apps agree on
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

const totpStep = 30 * time.Second

func totpKey(secret string) ([]byte, error) {
	s := strings.NewReplacer(" ", "", "-", "", "=", "").Replace(strings.ToUpper(secret))
	k, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(k) == 0 {
		return nil, errors.New("totp_secret isn't base32") // without the input base32's error quotes
	}
	return k, nil
}

// totp is the code of RFC 6238 (SHA-1, 6 digits, 30 seconds) for a time step.
func totp(key []byte, step int64) string {
	m := hmac.New(sha1.New, key)
	_ = binary.Write(m, binary.BigEndian, step)
	h := m.Sum(nil)
	o := h[len(h)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1_000_000)
}
