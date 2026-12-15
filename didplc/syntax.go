package didplc

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	// Preferred atproto datetime string syntax, for use with [time.Format].
	//
	// Note that *parsing* syntax is more flexible.
	datetimeLayout = "2006-01-02T15:04:05.999Z"
)

var datetimeRegex = regexp.MustCompile(`^[0-9]{4}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-6][0-9]:[0-6][0-9](\.[0-9]{1,20})?(Z|([+-][0-2][0-9]:[0-5][0-9]))$`)
var astroZero = time.Date(0000, 1, 1, 0, 0, 0, 0, time.UTC)

func parseDatetime(raw string) (string, error) {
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
	return raw, nil
}

// Validates and converts a string to a golang [time.Time] in a single step.
func parseDatetimeTime(raw string) (time.Time, error) {
	var zero time.Time
	_, err := parseDatetime(raw)
	if err != nil {
		return zero, err
	}
	ret, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return zero, err
	}
	return ret, nil
}

// Creates a new valid Datetime string matching the current time, in preferred syntax.
func datetimeNow() string {
	t := time.Now().UTC()
	return t.Format(datetimeLayout)
}
