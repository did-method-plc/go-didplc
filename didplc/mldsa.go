package didplc

// ML-DSA (FIPS 204) key support for PLC rotation keys.
//
// The types here satisfy indigo's atcrypto.PublicKey and atcrypto.PrivateKey
// interfaces, and the parsers fall back to atcrypto for every other key type.
// This file depends only on the standard library, atcrypto and base58, so it
// can move into atcrypto unchanged.
//
// Unlike the ECDSA key types, ML-DSA keys sign and verify the message bytes
// directly: "pure" ML-DSA with an empty context string, and no SHA-256
// pre-hash. The HashAndSign / HashAndVerify method names come from the
// atcrypto interfaces.

import (
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/mr-tron/base58"
)

// Unsigned-varint encodings of the multicodec codes for ML-DSA keys.
var (
	// mldsa-44-pub, code 0x1210
	mcMLDSA44Pub = []byte{0x90, 0x24}
	// mldsa-65-pub, code 0x1211
	mcMLDSA65Pub = []byte{0x91, 0x24}
	// mldsa-44-priv-seed, code 0x131a
	mcMLDSA44PrivSeed = []byte{0x9a, 0x26}
	// mldsa-65-priv-seed, code 0x131b
	mcMLDSA65PrivSeed = []byte{0x9b, 0x26}
)

// ML-DSA public key, for the ML-DSA-44 or ML-DSA-65 parameter set.
type PublicKeyMLDSA struct {
	pub *mldsa.PublicKey
}

// ML-DSA private key, for the ML-DSA-44 or ML-DSA-65 parameter set. The key
// is held as its 32-byte FIPS 204 seed.
type PrivateKeyMLDSA struct {
	priv *mldsa.PrivateKey
}

var _ atcrypto.PublicKey = (*PublicKeyMLDSA)(nil)
var _ atcrypto.PrivateKey = (*PrivateKeyMLDSA)(nil)
var _ atcrypto.PrivateKeyExportable = (*PrivateKeyMLDSA)(nil)

func checkMLDSAParams(params mldsa.Parameters) error {
	if params != mldsa.MLDSA44() && params != mldsa.MLDSA65() {
		return fmt.Errorf("crypto: unsupported ML-DSA parameter set: %s", params)
	}
	return nil
}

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

// Generates a new random ML-DSA private key. Only ML-DSA-44 and ML-DSA-65 are supported.
func GeneratePrivateKeyMLDSA(params mldsa.Parameters) (*PrivateKeyMLDSA, error) {
	if err := checkMLDSAParams(params); err != nil {
		return nil, err
	}
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	return &PrivateKeyMLDSA{priv: sk}, nil
}

// Loads an ML-DSA private key from its 32-byte FIPS 204 seed. Only ML-DSA-44 and ML-DSA-65 are supported.
func ParsePrivateSeedMLDSA(params mldsa.Parameters, seed []byte) (*PrivateKeyMLDSA, error) {
	if err := checkMLDSAParams(params); err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s private key seed: %w", params, err)
	}
	return &PrivateKeyMLDSA{priv: sk}, nil
}

// Loads an ML-DSA public key from its raw FIPS 204 encoding. Only ML-DSA-44 and ML-DSA-65 are supported.
func ParsePublicBytesMLDSA(params mldsa.Parameters, data []byte) (*PublicKeyMLDSA, error) {
	if err := checkMLDSAParams(params); err != nil {
		return nil, err
	}
	if len(data) != params.PublicKeySize() {
		return nil, fmt.Errorf("crypto: %s public key must be %d bytes, got %d", params, params.PublicKeySize(), len(data))
	}
	pk, err := mldsa.NewPublicKey(params, data)
	if err != nil {
		return nil, fmt.Errorf("invalid %s public key: %w", params, err)
	}
	return &PublicKeyMLDSA{pub: pk}, nil
}

// Parameter set of this key (ML-DSA-44 or ML-DSA-65).
func (k *PrivateKeyMLDSA) Parameters() mldsa.Parameters {
	return k.priv.PublicKey().Parameters()
}

func (k *PrivateKeyMLDSA) Equal(other atcrypto.PrivateKey) bool {
	o, ok := other.(*PrivateKeyMLDSA)
	if !ok {
		return false
	}
	return k.priv.Equal(o.priv)
}

func (k *PrivateKeyMLDSA) PublicKey() (atcrypto.PublicKey, error) {
	return &PublicKeyMLDSA{pub: k.priv.PublicKey()}, nil
}

// Signs the content directly with pure ML-DSA and an empty context string,
// using hedged (randomized) signing. Despite the interface method name, the
// content is not pre-hashed.
func (k *PrivateKeyMLDSA) HashAndSign(content []byte) ([]byte, error) {
	return k.priv.Sign(rand.Reader, content, nil)
}

// Like HashAndSign, but the signature is deterministic. Verification is the
// same for both.
func (k *PrivateKeyMLDSA) SignDeterministic(content []byte) ([]byte, error) {
	return k.priv.SignDeterministic(content, nil)
}

// The 32-byte FIPS 204 private key seed.
func (k *PrivateKeyMLDSA) Bytes() []byte {
	return k.priv.Bytes()
}

// Multibase (base58btc) encoding of the seed, with the mldsa-44-priv-seed or
// mldsa-65-priv-seed multicodec prefix.
func (k *PrivateKeyMLDSA) Multibase() string {
	prefix := mcMLDSA44PrivSeed
	if k.Parameters() == mldsa.MLDSA65() {
		prefix = mcMLDSA65PrivSeed
	}
	b := append(append([]byte{}, prefix...), k.priv.Bytes()...)
	return "z" + base58.Encode(b)
}

// Parameter set of this key (ML-DSA-44 or ML-DSA-65).
func (k *PublicKeyMLDSA) Parameters() mldsa.Parameters {
	return k.pub.Parameters()
}

func (k *PublicKeyMLDSA) Equal(other atcrypto.PublicKey) bool {
	o, ok := other.(*PublicKeyMLDSA)
	if !ok {
		return false
	}
	return k.pub.Equal(o.pub)
}

// Raw FIPS 204 public key encoding.
func (k *PublicKeyMLDSA) Bytes() []byte {
	return k.pub.Bytes()
}

// Verifies a pure ML-DSA signature (empty context string) over the content
// itself; the content is not pre-hashed. Any failure, including a signature
// of the wrong length, returns atcrypto.ErrInvalidSignature.
func (k *PublicKeyMLDSA) HashAndVerify(content, sig []byte) error {
	if len(sig) != k.pub.Parameters().SignatureSize() {
		return atcrypto.ErrInvalidSignature
	}
	if err := mldsa.Verify(k.pub, content, sig, nil); err != nil {
		return atcrypto.ErrInvalidSignature
	}
	return nil
}

// Same as HashAndVerify: ML-DSA has no low-S style malleability to relax.
func (k *PublicKeyMLDSA) HashAndVerifyLenient(content, sig []byte) error {
	return k.HashAndVerify(content, sig)
}

// Multibase (base58btc) encoding of the raw public key, with the mldsa-44-pub
// or mldsa-65-pub multicodec prefix.
func (k *PublicKeyMLDSA) Multibase() string {
	prefix := mcMLDSA44Pub
	if k.Parameters() == mldsa.MLDSA65() {
		prefix = mcMLDSA65Pub
	}
	b := append(append([]byte{}, prefix...), k.pub.Bytes()...)
	return "z" + base58.Encode(b)
}

func (k *PublicKeyMLDSA) DIDKey() string {
	return "did:key:" + k.Multibase()
}

// ML-DSA has no compressed form; returns the same bytes as Bytes().
func (k *PublicKeyMLDSA) UncompressedBytes() []byte {
	return k.Bytes()
}

// JWK serialization is not supported for ML-DSA keys.
func (k *PublicKeyMLDSA) JWK() (*atcrypto.JWK, error) {
	return nil, errors.New("crypto: JWK serialization is not supported for ML-DSA keys")
}

// decodes a base58btc multibase string, returning nil if the string is not one
func decodeMultibase58(encoded string) []byte {
	if len(encoded) < 2 || encoded[0] != 'z' {
		return nil
	}
	data, err := base58.Decode(encoded[1:])
	if err != nil {
		return nil
	}
	return data
}

func hasPrefix2(data, prefix []byte) bool {
	return len(data) >= 2 && data[0] == prefix[0] && data[1] == prefix[1]
}

// Loads a public key from multibase string encoding. Handles ML-DSA-44 and
// ML-DSA-65 keys, and passes every other key type to
// atcrypto.ParsePublicMultibase.
func ParsePublicMultibase(encoded string) (atcrypto.PublicKey, error) {
	data := decodeMultibase58(encoded)
	switch {
	case hasPrefix2(data, mcMLDSA44Pub):
		return ParsePublicBytesMLDSA(mldsa.MLDSA44(), data[2:])
	case hasPrefix2(data, mcMLDSA65Pub):
		return ParsePublicBytesMLDSA(mldsa.MLDSA65(), data[2:])
	}
	return atcrypto.ParsePublicMultibase(encoded)
}

// Loads a public key from did:key string serialization. Handles ML-DSA-44 and
// ML-DSA-65 keys, and passes every other key type to
// atcrypto.ParsePublicDIDKey.
func ParsePublicDIDKey(didKey string) (atcrypto.PublicKey, error) {
	if !strings.HasPrefix(didKey, "did:key:z") {
		return nil, fmt.Errorf("string is not a DID key: %s", didKey)
	}
	return ParsePublicMultibase(strings.TrimPrefix(didKey, "did:key:"))
}

// Loads a private key from multibase string encoding. Handles ML-DSA-44 and
// ML-DSA-65 seeds, and passes every other key type to
// atcrypto.ParsePrivateMultibase.
func ParsePrivateMultibase(encoded string) (atcrypto.PrivateKeyExportable, error) {
	data := decodeMultibase58(encoded)
	switch {
	case hasPrefix2(data, mcMLDSA44PrivSeed):
		return ParsePrivateSeedMLDSA(mldsa.MLDSA44(), data[2:])
	case hasPrefix2(data, mcMLDSA65PrivSeed):
		return ParsePrivateSeedMLDSA(mldsa.MLDSA65(), data[2:])
	}
	return atcrypto.ParsePrivateMultibase(encoded)
}
