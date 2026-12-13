package mesh

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/gofrs/uuid/v5"
)

func PairUUID(private, public, sender, receiver string) (uuid.UUID, error) {
	var id uuid.UUID
	if !strings.HasPrefix(private, EncryptionPrefix+".600s.") || !strings.HasPrefix(public, ClientEncryption("")) || sender == "" || receiver == "" || sender == receiver {
		return id, errors.New("mesh: invalid device pair")
	}
	decode := func(value string) []byte {
		b, e := base64.RawURLEncoding.Strict().DecodeString(value[strings.LastIndexByte(value, '.')+1:])
		if e != nil {
			return nil
		}
		return b
	}
	secret, err := ecdh.X25519().NewPrivateKey(decode(private))
	if err != nil {
		return id, err
	}
	peer, err := ecdh.X25519().NewPublicKey(decode(public))
	if err != nil {
		return id, err
	}
	shared, err := secret.ECDH(peer)
	if err != nil {
		return id, err
	}
	mac := hmac.New(sha256.New, shared)
	mac.Write([]byte("mesh-v2/vless\x00" + sender + "\x00" + receiver))
	copy(id[:], mac.Sum(nil))
	return id, nil
}
