package dast

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/secretbox"
)

// credentialData binds a sealed secret to its org, row and column, so a
// ciphertext copied elsewhere doesn't open; uuids have a fixed length, so the
// encoding is unambiguous.
func credentialData(org, id uuid.UUID) []byte {
	return []byte("dast_credential\x00" + org.String() + "\x00" + id.String() + "\x00secret_enc")
}

// SealCredential encrypts a credential's secret under the active key and
// returns the ciphertext and the key id to store beside it.
func SealCredential(keys *secretbox.Keyring, org, id uuid.UUID, s CredentialSecret) ([]byte, string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, "", errors.New("dast: encode credential")
	}
	return keys.Seal(raw, credentialData(org, id))
}

// OpenCredential decrypts dast_credential.secret_enc (secretbox.ErrKeyUnavailable
// or ErrOpen when it can't).
func OpenCredential(keys *secretbox.Keyring, org, id uuid.UUID, keyID string, enc []byte) (CredentialSecret, error) {
	raw, err := keys.Open(keyID, enc, credentialData(org, id))
	if err != nil {
		return CredentialSecret{}, err
	}
	var s CredentialSecret
	if err := json.Unmarshal(raw, &s); err != nil {
		// json's errors quote their input.
		return CredentialSecret{}, errors.New("dast: malformed credential")
	}
	return s, nil
}
