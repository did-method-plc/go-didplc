package syntax

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	// Preferred atproto Datetime string syntax, for use with [time.Format].
	//
	// Note that *parsing* syntax is more flexible.
	datetimeLayout = "2006-01-02T15:04:05.999Z"
)

// Represents the a Datetime in string format, as would pass Lexicon syntax validation: the intersection of RFC-3339 and ISO-8601 syntax.
//
// Always use [ParseDatetime] instead of wrapping strings directly, especially when working with network input.
//
// Syntax is specified at: https://atproto.com/specs/lexicon#datetime
type Datetime string

var datetimeRegex = regexp.MustCompile(`^[0-9]{4}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-6][0-9]:[0-6][0-9](\.[0-9]{1,20})?(Z|([+-][0-2][0-9]:[0-5][0-9]))$`)
var astroZero = time.Date(0000, 1, 1, 0, 0, 0, 0, time.UTC)

func ParseDatetime(raw string) (Datetime, error) {
	if raw == "" {
		return "", errors.New("expected datetime, got empty string")
	}
	if len(raw) > 64 {
		return "", errors.New("Datetime too long (max 64 chars)")
	}

	if !datetimeRegex.MatchString(raw) {
		return "", errors.New("Datetime syntax didn't validate via regex")
	}
	if strings.HasSuffix(raw, "-00:00") {
		return "", errors.New("Datetime can't use '-00:00' for UTC timezone, must use '+00:00', per ISO-8601")
	}
	// ensure that the datetime actually parses using golang time lib
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return "", err
	}
	// times before astronomical zero are disallowed
	if t.Before(astroZero) {
		return "", errors.New("Datetime can not be before year zero")
	}
	return Datetime(raw), nil
}

// Validates and converts a string to a golang [time.Time] in a single step.
func ParseDatetimeTime(raw string) (time.Time, error) {
	d, err := ParseDatetime(raw)
	if err != nil {
		var zero time.Time
		return zero, err
	}
	return d.Time(), nil
}

// Parses the Datetime string in to a golang [time.Time].
//
// This method assumes that [ParseDatetime] was used to create the Datetime, which already verified parsing, and thus that [time.Parse] will always succeed. In the event of an error, zero/nil will be returned.
func (d Datetime) Time() time.Time {
	var zero time.Time
	ret, err := time.Parse(time.RFC3339Nano, d.String())
	if err != nil {
		return zero
	}
	return ret
}

// Creates a new valid Datetime string matching the current time, in preferred syntax.
func DatetimeNow() Datetime {
	t := time.Now().UTC()
	return Datetime(t.Format(datetimeLayout))
}

func (d Datetime) String() string {
	return string(d)
}
