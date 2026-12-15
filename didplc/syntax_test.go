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
