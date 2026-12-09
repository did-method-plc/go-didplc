package didplc

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/mr-tron/base58"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixed 32-byte seed derived from a label, so tests are deterministic
func testSeed(label string) []byte {
	h := sha256.Sum256([]byte("go-didplc test seed: " + label))
	return h[:]
}

func testMLDSAKey(t testing.TB, params mldsa.Parameters, label string) *atcrypto.PrivateKeyMLDSA {
	priv, err := atcrypto.ParsePrivateBytesMLDSA(params, testSeed(label))
	require.NoError(t, err)
	return priv
}

func testK256Key(t testing.TB, label string) *atcrypto.PrivateKeyK256 {
	priv, err := atcrypto.ParsePrivateBytesK256(testSeed(label))
	require.NoError(t, err)
	return priv
}

func didKeyOf(t testing.TB, priv atcrypto.PrivateKey) string {
	pub, err := priv.PublicKey()
	require.NoError(t, err)
	return pub.DIDKey()
}

func testOp(rotationKeys ...string) *RegularOp {
	op := NewRegularOp()
	op.RotationKeys = rotationKeys
	op.AlsoKnownAs = []string{"at://pq.example.com"}
	op.Services["atproto_pds"] = OpService{Type: "AtprotoPersonalDataServer", Endpoint: "https://pds.example.com"}
	return &op
}

// multibase (base58btc) string with an arbitrary multicodec prefix and key bytes
func rawMultibase(prefix, key []byte) string {
	return "z" + base58.Encode(append(append([]byte{}, prefix...), key...))
}

// did:key with an arbitrary multicodec prefix and key bytes
func rawDIDKey(prefix, key []byte) string {
	return "did:key:" + rawMultibase(prefix, key)
}

func TestMLDSASignVerifyRoundTrip(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65()} {
		t.Run(params.String(), func(t *testing.T) {
			priv := testMLDSAKey(t, params, params.String())
			didKey := didKeyOf(t, priv)

			// the did:key parses back to an equal ML-DSA key
			pub, err := ParseRotationKey(didKey)
			require.NoError(t, err)
			privPub, _ := priv.PublicKey()
			assert.True(t, pub.Equal(privPub))
			assert.Equal(t, didKey, pub.DIDKey())

			// the private key multibase round-trips (used by plcli)
			privParsed, err := ParsePrivateRotationKey(priv.Multibase())
			require.NoError(t, err)
			assert.True(t, priv.Equal(privParsed))

			// a genesis op signed by the key validates as a log entry, with a
			// K-256 key listed ahead of it
			op := testOp(didKeyOf(t, testK256Key(t, "other")), didKey)
			require.NoError(t, op.Sign(priv))
			sigBytes, err := base64.RawURLEncoding.DecodeString(*op.Sig)
			require.NoError(t, err)
			assert.Len(t, sigBytes, params.SignatureSize())
			idx, err := VerifySignatureAny(op, op.RotationKeys)
			require.NoError(t, err)
			assert.Equal(t, 1, idx)

			did, err := op.DID()
			require.NoError(t, err)
			le := LogEntry{DID: did, Operation: OpEnum{Regular: op}, CID: op.CID().String(), CreatedAt: "2026-01-01T00:00:00.000Z"}
			assert.NoError(t, le.Validate())

			// deterministic signatures verify the same way
			detSig, err := priv.SignDeterministic(op.UnsignedCBORBytes())
			require.NoError(t, err)
			assert.NoError(t, pub.HashAndVerify(op.UnsignedCBORBytes(), detSig))
		})
	}
}

func TestMLDSARejectsWrongLengthKeys(t *testing.T) {
	cases := []struct {
		params mldsa.Parameters
		prefix []byte
	}{
		{mldsa.MLDSA44(), []byte{0x90, 0x24}}, // mldsa-44-pub, 0x1210
		{mldsa.MLDSA65(), []byte{0x91, 0x24}}, // mldsa-65-pub, 0x1211
	}
	for _, c := range cases {
		pub, err := testMLDSAKey(t, c.params, c.params.String()).PublicKey()
		require.NoError(t, err)
		key := pub.Bytes()
		_, err = ParseRotationKey(rawDIDKey(c.prefix, key[:len(key)-1]))
		assert.Error(t, err, "short %s key", c.params)
		_, err = ParseRotationKey(rawDIDKey(c.prefix, append(key, 0)))
		assert.Error(t, err, "long %s key", c.params)
	}

	// ML-DSA-87 (mldsa-87-pub, 0x1212) is not an allowed rotation key type
	priv87, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), testSeed("mldsa87"))
	require.NoError(t, err)
	_, err = ParseRotationKey(rawDIDKey([]byte{0x92, 0x24}, priv87.PublicKey().Bytes()))
	assert.ErrorContains(t, err, "did:plc rotation key")
	_, err = ParsePrivateRotationKey(rawMultibase([]byte{0x9c, 0x26}, testSeed("mldsa87")))
	assert.ErrorContains(t, err, "did:plc rotation key")
}

func TestMLDSARejectsBadSignatures(t *testing.T) {
	priv44 := testMLDSAKey(t, mldsa.MLDSA44(), "ML-DSA-44")
	priv65 := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65")
	pub44, _ := priv44.PublicKey()
	pub65, _ := priv65.PublicKey()

	for _, tc := range []struct {
		name string
		priv *atcrypto.PrivateKeyMLDSA
		pub  atcrypto.PublicKey
	}{
		{"ML-DSA-44", priv44, pub44},
		{"ML-DSA-65", priv65, pub65},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := testOp(tc.pub.DIDKey())
			require.NoError(t, op.Sign(tc.priv))
			good := *op.Sig
			sigBytes, _ := base64.RawURLEncoding.DecodeString(good)

			withSig := func(b []byte) *RegularOp {
				s := base64.RawURLEncoding.EncodeToString(b)
				o := *op
				o.Sig = &s
				return &o
			}
			tampered := append([]byte{}, sigBytes...)
			tampered[len(tampered)/2] ^= 0x01

			for name, bad := range map[string][]byte{
				"short":    sigBytes[:len(sigBytes)-1],
				"long":     append(append([]byte{}, sigBytes...), 0),
				"tampered": tampered,
			} {
				assert.ErrorIs(t, withSig(bad).VerifySignature(tc.pub), atcrypto.ErrInvalidSignature, name)
			}
			// tampering with the signed content also fails
			o := withSig(sigBytes)
			o.AlsoKnownAs = []string{"at://other.example.com"}
			assert.ErrorIs(t, o.VerifySignature(tc.pub), atcrypto.ErrInvalidSignature)
		})
	}

	// a signature from one parameter set does not verify against the other
	op := testOp(pub44.DIDKey(), pub65.DIDKey())
	require.NoError(t, op.Sign(priv44))
	assert.ErrorIs(t, op.VerifySignature(pub65), atcrypto.ErrInvalidSignature)
	require.NoError(t, op.Sign(priv65))
	assert.ErrorIs(t, op.VerifySignature(pub44), atcrypto.ErrInvalidSignature)
}

// ML-DSA signatures are checked against ECDSA keys (and the reverse) when a
// rotation key set mixes them; a mismatch must move on to the next key.
func TestVerifySignatureAnyMixedKeyTypes(t *testing.T) {
	privP256, err := atcrypto.ParsePrivateBytesP256(testSeed("p256"))
	require.NoError(t, err)
	privML := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65")
	keys := []string{didKeyOf(t, privP256), didKeyOf(t, privML)}

	op := testOp(keys...)
	require.NoError(t, op.Sign(privML))
	idx, err := VerifySignatureAny(op, keys)
	require.NoError(t, err)
	assert.Equal(t, 1, idx)

	// an ECDSA signature checked against an ML-DSA key fails cleanly
	require.NoError(t, op.Sign(privP256))
	idx, err = VerifySignatureAny(op, []string{keys[1], keys[0]})
	require.NoError(t, err)
	assert.Equal(t, 1, idx)
}

// signs op with its alsoKnownAs padded so the signed op is exactly size bytes
func padOpToSize(t *testing.T, op *RegularOp, priv atcrypto.PrivateKey, size int) {
	base := append([]string{}, op.AlsoKnownAs...)
	pad := 0
	for range 3 {
		op.AlsoKnownAs = append(append([]string{}, base...), "at://"+strings.Repeat("a", pad))
		require.NoError(t, op.Sign(priv))
		diff := size - len(op.SignedCBORBytes())
		if diff == 0 {
			return
		}
		pad += diff
		require.GreaterOrEqual(t, pad, 0)
	}
	t.Fatalf("could not pad op to %d bytes", size)
}

func TestCheckOperationSize(t *testing.T) {
	priv65a := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65")
	priv65b := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65 b")
	k256 := testK256Key(t, "k256")
	keys := []string{didKeyOf(t, priv65a), didKeyOf(t, priv65b), didKeyOf(t, k256)}

	op := testOp(keys...)
	padOpToSize(t, op, priv65a, MaxOperationSize)
	assert.NoError(t, CheckOperationSize(op))

	op = testOp(keys...)
	padOpToSize(t, op, priv65a, MaxOperationSize+1)
	err := CheckOperationSize(op)
	assert.ErrorIs(t, err, ErrInvalidOperation)
	assert.ErrorContains(t, err, "14001 bytes")
}

// The size limit applies to new submissions only. VerifyOperation also checks
// history that a directory has already accepted, so it must not apply it.
func TestVerifyOperationIgnoresSizeLimit(t *testing.T) {
	priv := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65")
	op := testOp(didKeyOf(t, priv))
	padOpToSize(t, op, priv, MaxOperationSize+1)
	did, err := op.DID()
	require.NoError(t, err)
	_, err = VerifyOperation(context.Background(), NewMemOpStore(), did, op, time.Unix(0, 0))
	assert.NoError(t, err)
}

// Verification methods may hold any did:key, including types this package
// cannot parse (x25519, ML-KEM-1024). Doc renders those as their raw multibase.
func TestDocRendersUnparsedVerificationMethods(t *testing.T) {
	priv65a := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65")
	priv65b := testMLDSAKey(t, mldsa.MLDSA65(), "ML-DSA-65 b")
	k256 := testK256Key(t, "k256")
	op := testOp(didKeyOf(t, priv65a), didKeyOf(t, priv65b), didKeyOf(t, k256))
	x25519 := rawDIDKey([]byte{0xec, 0x01}, bytes.Repeat([]byte{7}, 32))
	mlkem1024 := rawDIDKey([]byte{0x8d, 0x24}, bytes.Repeat([]byte{9}, 1568))
	op.VerificationMethods["atproto"] = didKeyOf(t, k256)
	op.VerificationMethods["wrap"] = x25519
	op.VerificationMethods["wrap-pq"] = mlkem1024
	require.NoError(t, op.Sign(priv65a))
	require.NoError(t, CheckOperationSize(op))
	did, err := op.DID()
	require.NoError(t, err)

	doc, err := op.Doc(did)
	require.NoError(t, err)
	got := map[string]string{}
	for _, vm := range doc.VerificationMethod {
		assert.Equal(t, "Multikey", vm.Type)
		got[vm.ID] = vm.PublicKeyMultibase
	}
	assert.Equal(t, x25519[len("did:key:"):], got[did+"#wrap"])
	assert.Equal(t, mlkem1024[len("did:key:"):], got[did+"#wrap-pq"])
	assert.Equal(t, didKeyOf(t, k256)[len("did:key:"):], got[did+"#atproto"])

	op.VerificationMethods["bad"] = "did:key:z0OIl"
	_, err = op.Doc(did)
	assert.Error(t, err)
}

func TestAuditLogInvalidMLDSA(t *testing.T) {
	entries := loadTestLogEntries(t, "../testdata/log_invalid_mldsa_sig.json")
	assert.ErrorContains(t, VerifyOpLog(entries), "cryptographic signature invalid")

	// malleated encodings of a valid signature must not verify
	for _, p := range []string{"../testdata/log_invalid_mldsa_sig_hint.json", "../testdata/log_invalid_mldsa_sig_trailing.json"} {
		entries = loadTestLogEntries(t, p)
		assert.ErrorContains(t, VerifyOpLog(entries), "cryptographic signature invalid", p)
	}

	entries = loadTestLogEntries(t, "../testdata/log_invalid_mldsa87_key.json")
	assert.ErrorContains(t, VerifyOpLog(entries), "unsupported atproto key type")
}
