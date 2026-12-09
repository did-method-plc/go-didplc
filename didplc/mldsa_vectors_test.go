package didplc

// Generator for the ML-DSA audit-log test vectors in ../testdata/log_*mldsa*.json.
//
// The vectors are committed; this only needs to run when they change:
//
//	go test ./didplc -run TestGenerateMLDSAVectors -gen-mldsa-vectors
//
// All keys come from fixed seeds and ML-DSA signatures are deterministic, so
// the ML-DSA parts of the output are reproducible. K-256 signatures are
// randomized by atcrypto, so ops signed by K-256 keys change on each run.

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/stretchr/testify/require"
)

var genMLDSAVectors = flag.Bool("gen-mldsa-vectors", false, "regenerate the ML-DSA test vectors in ../testdata")

// signs with deterministic ML-DSA, so generated vectors are reproducible
type detMLDSA struct{ *atcrypto.PrivateKeyMLDSA }

func (k detMLDSA) HashAndSign(content []byte) ([]byte, error) {
	return k.SignDeterministic(content)
}

// RegularOp with fields in the order the TypeScript reference implementation
// emits them, matching the existing testdata files
type vecRegularOp struct {
	Sig                 *string              `json:"sig"`
	Prev                *string              `json:"prev"`
	Type                string               `json:"type"`
	Services            map[string]OpService `json:"services"`
	AlsoKnownAs         []string             `json:"alsoKnownAs"`
	RotationKeys        []string             `json:"rotationKeys"`
	VerificationMethods map[string]string    `json:"verificationMethods"`
}

type vecLogEntry struct {
	DID       string       `json:"did"`
	Operation vecRegularOp `json:"operation"`
	CID       string       `json:"cid"`
	Nullified bool         `json:"nullified"`
	CreatedAt string       `json:"createdAt"`
}

type vecLog struct {
	t       *testing.T
	did     string
	start   time.Time
	entries []vecLogEntry
}

// signs op and appends it; offset is the createdAt time relative to the log start
func (l *vecLog) add(op *RegularOp, priv atcrypto.PrivateKey, offset time.Duration) *RegularOp {
	require.NoError(l.t, op.Sign(priv))
	l.addSigned(op, offset)
	return op
}

func (l *vecLog) addSigned(op *RegularOp, offset time.Duration) {
	if op.IsGenesis() {
		did, err := op.DID()
		require.NoError(l.t, err)
		l.did = did
	}
	l.entries = append(l.entries, vecLogEntry{
		DID: l.did,
		Operation: vecRegularOp{
			Sig:                 op.Sig,
			Prev:                op.Prev,
			Type:                op.Type,
			Services:            op.Services,
			AlsoKnownAs:         op.AlsoKnownAs,
			RotationKeys:        op.RotationKeys,
			VerificationMethods: op.VerificationMethods,
		},
		CID:       op.CID().String(),
		CreatedAt: l.start.Add(offset).UTC().Format("2006-01-02T15:04:05.000Z"),
	})
}

func (l *vecLog) nullify(cid string) {
	for i := range l.entries {
		if l.entries[i].CID == cid {
			l.entries[i].Nullified = true
		}
	}
}

func (l *vecLog) write(name string) {
	b, err := json.MarshalIndent(l.entries, "", "  ")
	require.NoError(l.t, err)
	require.NoError(l.t, os.WriteFile(filepath.Join("..", "testdata", name), append(b, '\n'), 0o644))
}

func newVecLog(t *testing.T) *vecLog {
	return &vecLog{t: t, start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func vecOp(prev *RegularOp, handle string, rotationKeys ...string) *RegularOp {
	op := NewRegularOp()
	op.RotationKeys = rotationKeys
	op.AlsoKnownAs = []string{"at://" + handle}
	op.Services["atproto_pds"] = OpService{Type: "AtprotoPersonalDataServer", Endpoint: "https://pds.example.com"}
	if prev != nil {
		cid := prev.CID().String()
		op.Prev = &cid
	}
	return &op
}

func TestGenerateMLDSAVectors(t *testing.T) {
	if !*genMLDSAVectors {
		t.Skip("set -gen-mldsa-vectors to regenerate")
	}

	k256 := testK256Key(t, "vector k256")
	ml44 := detMLDSA{testMLDSAKey(t, mldsa.MLDSA44(), "vector ML-DSA-44")}
	ml65a := detMLDSA{testMLDSAKey(t, mldsa.MLDSA65(), "vector ML-DSA-65 a")}
	ml65b := detMLDSA{testMLDSAKey(t, mldsa.MLDSA65(), "vector ML-DSA-65 b")}
	p256, err := atcrypto.ParsePrivateBytesP256(testSeed("vector p256"))
	require.NoError(t, err)
	p256Key := didKeyOf(t, p256)
	k256Key := didKeyOf(t, k256)
	ml44Key := didKeyOf(t, ml44)
	ml65aKey := didKeyOf(t, ml65a)
	ml65bKey := didKeyOf(t, ml65b)

	// genesis with an ML-DSA-44 rotation key, then an update signed by it
	{
		l := newVecLog(t)
		g := vecOp(nil, "mldsa44-op0", ml44Key)
		g.VerificationMethods["atproto"] = k256Key
		l.add(g, ml44, 0)
		u := vecOp(g, "mldsa44-op1", ml44Key)
		u.VerificationMethods["atproto"] = k256Key
		l.add(u, ml44, time.Second)
		l.write("log_mldsa44.json")
	}

	// genesis with a K-256 key, rotate to two ML-DSA-65 keys (keeping K-256
	// last), then an update signed by ML-DSA-65
	{
		l := newVecLog(t)
		g := vecOp(nil, "mldsa65-op0", k256Key)
		l.add(g, k256, 0)
		r := vecOp(g, "mldsa65-op1", ml65aKey, ml65bKey, k256Key)
		l.add(r, k256, time.Second)
		u := vecOp(r, "mldsa65-op2", ml65aKey, ml65bKey, k256Key)
		l.add(u, ml65a, 2*time.Second)
		t.Logf("ML-DSA-65 update: %d bytes of DAG-CBOR", len(u.SignedCBORBytes()))
		l.write("log_mldsa65.json")
	}

	// the higher-authority ML-DSA-65 key nullifies an op signed by the
	// lower-authority ML-DSA-44 key within 72h
	{
		l := newVecLog(t)
		g := vecOp(nil, "mldsa-null-op0", ml65aKey, ml44Key)
		l.add(g, ml65a, 0)
		low := vecOp(g, "mldsa-null-op1", ml44Key)
		l.add(low, ml44, time.Second)
		high := vecOp(g, "mldsa-null-op2", ml65aKey, ml44Key)
		l.add(high, ml65a, time.Hour)
		l.nullify(low.CID().String())
		l.write("log_mldsa_nullification.json")
	}

	// a P-256 key listed ahead of the ML-DSA-44 key that signs every op, so a
	// verifier must reject the ML-DSA signature cleanly at the P-256 key and
	// move on
	{
		l := newVecLog(t)
		g := vecOp(nil, "mldsa-mixed-op0", p256Key, ml44Key)
		l.add(g, ml44, 0)
		u := vecOp(g, "mldsa-mixed-op1", p256Key, ml44Key)
		l.add(u, ml44, time.Second)
		l.write("log_mldsa_mixed_p256.json")
	}

	// genesis whose valid ML-DSA-44 signature is modified with fn
	invalidSig := func(handle, name string, fn func(sig []byte) []byte) {
		l := newVecLog(t)
		g := vecOp(nil, handle, ml44Key)
		require.NoError(t, g.Sign(ml44))
		sig, err := base64.RawURLEncoding.DecodeString(*g.Sig)
		require.NoError(t, err)
		s := base64.RawURLEncoding.EncodeToString(fn(sig))
		g.Sig = &s
		l.addSigned(g, 0)
		l.write(name)
	}

	// Non-canonical hint encoding (FIPS 204 HintBitUnpack): the hint is the
	// last omega+k bytes, omega index bytes then k cumulative counts. Index
	// slots past the total count must be zero; set the last one to 1.
	invalidSig("invalid-mldsa-sig-hint", "log_invalid_mldsa_sig_hint.json", func(sig []byte) []byte {
		const omega, k = 80, 4 // ML-DSA-44
		require.Less(t, int(sig[len(sig)-1]), omega, "no unused hint slot")
		slot := len(sig) - (omega + k) + omega - 1
		require.Zero(t, sig[slot])
		sig[slot] = 0x01
		return sig
	})

	// one trailing byte after a valid signature
	invalidSig("invalid-mldsa-sig-trailing", "log_invalid_mldsa_sig_trailing.json", func(sig []byte) []byte {
		return append(sig, 0x00)
	})

	// genesis whose ML-DSA-44 signature has one byte flipped
	{
		l := newVecLog(t)
		g := vecOp(nil, "invalid-mldsa-sig", ml44Key)
		require.NoError(t, g.Sign(ml44))
		sig, err := base64.RawURLEncoding.DecodeString(*g.Sig)
		require.NoError(t, err)
		sig[len(sig)/2] ^= 0x01
		tampered := base64.RawURLEncoding.EncodeToString(sig)
		g.Sig = &tampered
		l.addSigned(g, 0)
		l.write("log_invalid_mldsa_sig.json")
	}

	// genesis with an ML-DSA-87 rotation key, signed by that key
	{
		l := newVecLog(t)
		sk87, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), testSeed("vector ML-DSA-87"))
		require.NoError(t, err)
		g := vecOp(nil, "invalid-mldsa87", rawDIDKey([]byte{0x92, 0x24}, sk87.PublicKey().Bytes()))
		sig, err := sk87.SignDeterministic(g.UnsignedCBORBytes(), nil)
		require.NoError(t, err)
		s := base64.RawURLEncoding.EncodeToString(sig)
		g.Sig = &s
		l.addSigned(g, 0)
		l.write("log_invalid_mldsa87_key.json")
	}
}
