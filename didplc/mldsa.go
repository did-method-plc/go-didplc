package didplc

// Rotation key types for did:plc.
//
// Key parsing, signing and verification come from indigo's atcrypto, which
// accepts ML-DSA keys only through its opt-in WithMLDSA parsers. did:plc
// narrows that set: a rotation key must be secp256k1, P-256, ML-DSA-44 or
// ML-DSA-65. atcrypto also parses ML-DSA-87, which did:plc rejects.

import (
	"crypto/mldsa"
	"fmt"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// MLDSAAvailable returns an error if the Go cryptographic module in this
// build cannot do ML-DSA. The CMVP-certified FIPS 140-3 module v1.0.0
// (GOFIPS140=v1.0.0) has no ML-DSA, and under it every ML-DSA key fails to
// parse, so valid ML-DSA operations would be reported as invalid. Programs
// that verify PLC operations should call this at startup.
func MLDSAAvailable() error {
	if _, err := mldsa.GenerateKey(mldsa.MLDSA44()); err != nil {
		return fmt.Errorf("ML-DSA is unavailable in this build (use the default Go crypto module, or FIPS 140-3 module v1.26.0 or later): %w", err)
	}
	return nil
}

// CheckRotationKeyType returns an error unless pub is a key type that did:plc
// accepts as a rotation key: secp256k1, P-256, ML-DSA-44 or ML-DSA-65.
func CheckRotationKeyType(pub atcrypto.PublicKey) error {
	switch k := pub.(type) {
	case *atcrypto.PublicKeyK256, *atcrypto.PublicKeyP256:
		return nil
	case *atcrypto.PublicKeyMLDSA:
		if p := k.Parameters(); p != mldsa.MLDSA44() && p != mldsa.MLDSA65() {
			return fmt.Errorf("unsupported atproto key type for a did:plc rotation key: %s", p)
		}
		return nil
	default:
		return fmt.Errorf("unsupported atproto key type for a did:plc rotation key: %T", pub)
	}
}

// ParseRotationKey loads a rotation key from its did:key string, accepting
// only the key types allowed by CheckRotationKeyType.
func ParseRotationKey(didKey string) (atcrypto.PublicKey, error) {
	pub, err := atcrypto.ParsePublicDIDKeyWithMLDSA(didKey)
	if err != nil {
		return nil, err
	}
	if err := CheckRotationKeyType(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ParsePrivateRotationKey loads a rotation private key from its multibase
// string, accepting only the key types allowed by CheckRotationKeyType.
func ParsePrivateRotationKey(encoded string) (atcrypto.PrivateKeyExportable, error) {
	priv, err := atcrypto.ParsePrivateMultibaseWithMLDSA(encoded)
	if err != nil {
		return nil, err
	}
	pub, err := priv.PublicKey()
	if err != nil {
		return nil, err
	}
	if err := CheckRotationKeyType(pub); err != nil {
		return nil, err
	}
	return priv, nil
}
