package dast

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/secretbox"
)

func TestSealCredential(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	keys, err := secretbox.Parse("k1:"+base64.StdEncoding.EncodeToString(key[:]), "")
	if err != nil {
		t.Fatal(err)
	}
	org, id, other := uuid.New(), uuid.New(), uuid.New()
	in := CredentialSecret{Username: "robot", Password: uuid.NewString()}
	enc, keyID, err := SealCredential(keys, org, id, in)
	if err != nil || strings.Contains(string(enc), in.Password) {
		t.Fatal(err)
	}
	if out, err := OpenCredential(keys, org, id, keyID, enc); err != nil || out != in {
		t.Fatal(err)
	}
	// Copied to another row or org, it doesn't open.
	for _, x := range [][2]uuid.UUID{{org, other}, {other, id}, {id, org}} {
		if _, err := OpenCredential(keys, x[0], x[1], keyID, enc); !errors.Is(err, secretbox.ErrOpen) {
			t.Error(err)
		}
	}
	bad, keyID, _ := keys.Seal([]byte(`{"value": `+in.Password), credentialData(org, id))
	if _, err := OpenCredential(keys, org, id, keyID, bad); err == nil || strings.Contains(err.Error(), in.Password[:8]) {
		t.Error(err)
	}
}
