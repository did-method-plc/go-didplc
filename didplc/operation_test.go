package didplc

import (
	"encoding/json/v2"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"

	"github.com/stretchr/testify/assert"
)

var VALID_LOG_PATHS = [...]string{
	"../testdata/log_bskyapp.json",
	"../testdata/log_legacy_dholms.json",
	"../testdata/log_bnewbold_robocracy.json",
	"../testdata/log_empty_rotation_keys.json",
	"../testdata/log_duplicate_rotation_keys.json", // XXX: invalid according to spec, valid according to TS reference impl
	"../testdata/log_nullification.json",
	"../testdata/log_nullification_nontrivial.json",
	"../testdata/log_nullification_at_exactly_72h.json",
	"../testdata/log_nullified_tombstone.json",
	"../testdata/log_tombstone.json",
}

var INVALID_LOG_PATHS = [...]string{
	"../testdata/log_invalid_sig_b64_padding_chars.json",
	"../testdata/log_invalid_sig_b64_padding_bits.json",
	"../testdata/log_invalid_sig_b64_newline.json",
	"../testdata/log_invalid_sig_der.json",
	"../testdata/log_invalid_sig_p256_high_s.json",
	"../testdata/log_invalid_sig_k256_high_s.json",
	"../testdata/log_invalid_nullification_reused_key.json",
	"../testdata/log_invalid_nullification_too_slow.json",
	"../testdata/log_invalid_update_nullified.json",
	"../testdata/log_invalid_update_tombstoned.json",
}

func loadTestLogEntries(t *testing.T, p string) []LogEntry {
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	fileBytes, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}

	var entries []LogEntry
	if err := json.Unmarshal(fileBytes, &entries); err != nil {
		t.Fatal(err)
	}

	return entries
}

func TestLogEntryValidate(t *testing.T) {
	assert := assert.New(t)

	for _, p := range VALID_LOG_PATHS {
		entries := loadTestLogEntries(t, p)
		for _, le := range entries {
			assert.NoError(le.Validate(), p)
		}
	}
}

// similar to the above test, but audits the log as a whole rather than inspecting individual ops
func TestAuditLogValidate(t *testing.T) {
	assert := assert.New(t)

	for _, p := range VALID_LOG_PATHS {
		entries := loadTestLogEntries(t, p)
		assert.NoError(VerifyOpLog(entries), p)
	}
}

func TestLogEntryInvalid(t *testing.T) {
	assert := assert.New(t)

	for _, p := range INVALID_LOG_PATHS {
		if strings.Contains(p, "nullif") {
			continue // nullification-related negative tests cannot apply to individual ops
		}
		if strings.Contains(p, "tombstone") {
			continue // likewise for tombstoning-related tests
		}
		entries := loadTestLogEntries(t, p)
		for _, le := range entries {
			assert.Error(le.Validate(), p)
		}
	}
}

func TestAuditLogInvalidSigEncoding(t *testing.T) {
	assert := assert.New(t)

	entries := loadTestLogEntries(t, "../testdata/log_invalid_sig_b64_padding_chars.json")
	assert.ErrorContains(VerifyOpLog(entries), "illegal base64")

	entries = loadTestLogEntries(t, "../testdata/log_invalid_sig_b64_padding_bits.json")
	assert.ErrorContains(VerifyOpLog(entries), "illegal base64")

	entries = loadTestLogEntries(t, "../testdata/log_invalid_sig_b64_newline.json")
	assert.ErrorContains(VerifyOpLog(entries), "CRLF")

	entries = loadTestLogEntries(t, "../testdata/log_invalid_sig_der.json")
	assert.ErrorContains(VerifyOpLog(entries), "cryptographic signature invalid") // Note: there is no reliable way to detect DER-encoded signatures syntactically, so a generic invalid signature error is expected

	entries = loadTestLogEntries(t, "../testdata/log_invalid_sig_p256_high_s.json")
	assert.ErrorContains(VerifyOpLog(entries), "cryptographic signature invalid")

	entries = loadTestLogEntries(t, "../testdata/log_invalid_sig_k256_high_s.json")
	assert.ErrorContains(VerifyOpLog(entries), "cryptographic signature invalid")

}

func TestAuditLogInvalidNullification(t *testing.T) {
	assert := assert.New(t)

	entries := loadTestLogEntries(t, "../testdata/log_invalid_nullification_reused_key.json")
	assert.ErrorContains(VerifyOpLog(entries), "cryptographic signature invalid") // TODO: This is the expected error message for the current impl logic. This could be improved.

	entries = loadTestLogEntries(t, "../testdata/log_invalid_nullification_too_slow.json")
	assert.ErrorContains(VerifyOpLog(entries), "cannot nullify op after 72h")

	entries = loadTestLogEntries(t, "../testdata/log_invalid_update_nullified.json")
	assert.ErrorContains(VerifyOpLog(entries), "prev CID is nullified")
}

func TestAuditLogInvalidTombstoneUpdate(t *testing.T) {
	assert := assert.New(t)

	entries := loadTestLogEntries(t, "../testdata/log_invalid_update_tombstoned.json")
	assert.ErrorContains(VerifyOpLog(entries), "no keys to verify against") // TODO: This is the expected error message for the current impl logic. This could be improved.
}

func TestCreatePLC(t *testing.T) {
	assert := assert.New(t)

	priv, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pubDIDKey := pub.DIDKey()
	handleURI := "at://handle.example.com"
	endpoint := "https://pds.example.com"
	op := RegularOp{
		Type:         "plc_operation",
		RotationKeys: []string{pubDIDKey},
		VerificationMethods: map[string]string{
			"atproto": pubDIDKey,
		},
		AlsoKnownAs: []string{handleURI},
		Services: map[string]OpService{
			"atproto_pds": OpService{
				Type:     "AtprotoPersonalDataServer",
				Endpoint: endpoint,
			},
		},
		Prev: nil,
		Sig:  nil,
	}
	assert.NoError(op.Sign(priv))
	assert.NoError(op.VerifySignature(pub))
	did, err := op.DID()
	if err != nil {
		t.Fatal(err)
	}
	_, err = syntax.ParseDID(did)
	assert.NoError(err)

	le := LogEntry{
		DID:       did,
		Operation: OpEnum{Regular: &op},
		CID:       op.CID().String(),
		Nullified: false,
		CreatedAt: syntax.DatetimeNow().String(),
	}
	assert.NoError(le.Validate())

	_, err = op.Doc(did)
	assert.NoError(err)
}

// Apps add verification methods of their own next to "atproto", some with key
// types atcrypto can't parse, such as Ed25519. The DID document keeps them
// as they are, the way the reference implementation (plc.directory) does,
// instead of failing for the whole DID.
func TestDocKeepsUnparsableVerificationMethods(t *testing.T) {
	assert := assert.New(t)

	priv, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	// The Ed25519 example key from the did:key spec.
	ed25519Key := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	op := RegularOp{
		Type:         "plc_operation",
		RotationKeys: []string{pub.DIDKey()},
		VerificationMethods: map[string]string{
			"atproto":                   pub.DIDKey(),
			"pbk-ed:handle.example.com": ed25519Key,
			"custom":                    "not-a-did-key",
		},
		AlsoKnownAs: []string{"at://handle.example.com"},
		Services: map[string]OpService{
			"atproto_pds": OpService{
				Type:     "AtprotoPersonalDataServer",
				Endpoint: "https://pds.example.com",
			},
		},
	}
	assert.NoError(op.Sign(priv))
	did, err := op.DID()
	if err != nil {
		t.Fatal(err)
	}

	doc, err := op.Doc(did)
	if err != nil {
		t.Fatalf("Doc failed on a key type it can't parse: %v", err)
	}
	methods := map[string]DocVerificationMethod{}
	for _, vm := range doc.VerificationMethod {
		methods[vm.ID] = vm
	}
	assert.Len(methods, 3)
	assert.Equal(DocVerificationMethod{
		ID:                 did + "#atproto",
		Type:               "Multikey",
		Controller:         did,
		PublicKeyMultibase: pub.Multibase(),
	}, methods[did+"#atproto"])
	assert.Equal(DocVerificationMethod{
		ID:                 did + "#pbk-ed:handle.example.com",
		Type:               "Multikey",
		Controller:         did,
		PublicKeyMultibase: "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
	}, methods[did+"#pbk-ed:handle.example.com"])
	assert.Equal("not-a-did-key", methods[did+"#custom"].PublicKeyMultibase)
}
