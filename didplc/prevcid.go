package didplc

import (
	"encoding/base32"
	"strings"

	"github.com/mr-tron/base58"
)

// canonicalCIDStr re-encodes a base58btc CIDv1 string as base32, the form used
// for CIDs everywhere else. Other strings are returned unchanged.
//
// `prev` is a string covered by the operation's signature and CID, so the
// operation itself must keep the original encoding.
func canonicalCIDStr(s string) string {
	if !strings.HasPrefix(s, "z") {
		return s
	}
	raw, err := base58.Decode(s[1:])
	if err != nil {
		return s
	}
	return "b" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
}
