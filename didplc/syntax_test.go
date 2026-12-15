package didplc

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDatetimeNow(t *testing.T) {
	assert := assert.New(t)

	dt := datetimeNow()
	_, err := parseDatetimeTime(dt)
	assert.NoError(err)
}

func TestParseDID(t *testing.T) {
	assert := assert.New(t)
	_, err := ParseDID("did:example:123456789abcDEFghi")
	assert.NoError(err)
}
