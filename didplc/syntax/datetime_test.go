package syntax

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDatetimeNow(t *testing.T) {
	assert := assert.New(t)

	dt := DatetimeNow()
	_, err := ParseDatetimeTime(dt.String())
	assert.NoError(err)
}
