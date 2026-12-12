package scanner

import (
	"regexp"

	"github.com/bananeadin-code/saasift/internal/findings"
)

var dirListingRe = regexp.MustCompile(`(?i)<title>\s*(?:index of /|directory listing for |listing directory )`)

var stackTraceRe = regexp.MustCompile(`(?m)` +
	`\bat (?:[\w.$<>\[\] ]+ \()?(?:/|[A-Za-z]:\\)[^\s)<]+:\d+:\d+` +
	`|Traceback \(most recent call last\)` +
	`|\bat (?:java|javax|org\.springframework)\.[\w.$]+\(` +
	`|(?:Fatal error|Warning)</b>: .+ in <b>/[^<]+</b> on line` +
	`|^goroutine \d+ \[running\]:`)

func disclosures(status int, body []byte) (findings.Severity, []string) {
	sev := findings.Info
	var details []string
	if status >= 200 && status < 300 && dirListingRe.Match(body) {
		sev = findings.Medium
		details = append(details, "Directory listing enabled: anyone can browse these files")
	}
	if stackTraceRe.Match(body) {
		sev = max(sev, findings.Low)
		details = append(details, "Error page discloses a stack trace (internal paths and libraries)")
	}
	return sev, details
}
