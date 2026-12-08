package secrets

import (
	"regexp"
	"strings"

	"github.com/bananeadin-code/saasift/internal/findings"
)


type rule struct {
	id       string
	title    string
	severity findings.Severity
	re       *regexp.Regexp
	group    int
}


var rules = []rule{
	{"aws-access-key", "AWS Access Key ID", findings.Critical,
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), 0},
		{"aws-secret-key", "AWS Secret Access Key", findings.Critical,
			regexp.MustCompile(`(?i)aws.{0,20}(?:secret|private).{0,20}?['"=:\s]+([A-Za-z0-9/+=]{40})\b`), 1},
			{"private-key", "Private key", findings.Critical,
				regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`), 0},
				{"database-url", "Database URL with password", findings.Critical,
					regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:'"@/]+:([^\s'"@/]+)@[^\s'"]+`), 0},
					{"stripe-secret", "Stripe live secret key", findings.Critical,
						regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b`), 0},
						{"github-token", "GitHub token", findings.Critical,
							regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), 0},
							{"slack-token", "Slack token", findings.High,
								regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}\b`), 0},
								{"sendgrid-key", "SendGrid API key", findings.High,
									regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`), 0},
									{"env-secret", "Secret in KEY=value format", findings.High,
										regexp.MustCompile(`(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*['"]?([^\s'"#]{6,})`), 1},
										{"jwt", "JSON Web Token", findings.Medium,
											regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), 0},
											{"google-api-key", "Google API key (check its restrictions)", findings.Low,
												regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), 0},
}


type Match struct {
	ID       string            `json:"id"`
	Title    string            `json:"title"`
	Severity findings.Severity `json:"severity"`
	Value    string            `json:"value"`
}

func Scan(body []byte) []Match {
	var out []Match
	seen := map[string]bool{}
	for _, r := range rules {

		for _, m := range r.re.FindAllSubmatch(body, -1) {
			value := string(m[r.group])
			key := r.id + "|" + value
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Match{
				ID:       r.id,
				Title:    r.title,
				Severity: r.severity,
				Value:    Mask(value),
			})
		}
	}
	return out
}

func Mask(s string) string {
	const keep = 4
	r := []rune(s)
	if len(r) <= 2*keep+2 {
		return strings.Repeat("*", len(r))
	}
	hidden := min(len(r)-2*keep, 12)
	return string(r[:keep]) + strings.Repeat("*", hidden) + string(r[len(r)-keep:])
}
