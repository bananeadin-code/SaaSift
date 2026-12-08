package findings

import (
	"fmt"
	"strings"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var names = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return names[s]
}

func (s Severity) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

func (s *Severity) UnmarshalText(text []byte) error {
	parsed, err := Parse(string(text))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

func Parse(text string) (Severity, error) {
	for i, n := range names {
		if strings.EqualFold(text, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (use: %s)", text, strings.Join(names[:], ", "))
}
