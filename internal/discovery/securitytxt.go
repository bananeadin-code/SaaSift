package discovery

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/scanner"
)

var SecurityTxtPaths = []string{".well-known/security.txt", "security.txt"}

type SecurityTxt struct {
	Contacts []string
	Expires  time.Time
	Policy   string
}

func ParseSecurityTxt(body []byte) SecurityTxt {
	var st SecurityTxt
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "contact":
			st.Contacts = append(st.Contacts, value)
		case "expires":
			if t, err := time.Parse(time.RFC3339, value); err == nil {
				st.Expires = t
			}
		case "policy":
			st.Policy = value
		}
	}
	return st
}

func (st SecurityTxt) Evaluate(path string, now time.Time) scanner.Result {
	res := scanner.Result{Path: path, Status: http.StatusOK, Source: "discovery"}

	switch {
	case len(st.Contacts) == 0:
		res.Severity = findings.Low
		res.Details = append(res.Details, "security.txt is invalid: it has no Contact field (required by RFC 9116)")
	case st.Expires.IsZero():
		res.Severity = findings.Low
		res.Details = append(res.Details, "security.txt is invalid: it has no valid Expires field (required by RFC 9116)")
	case now.After(st.Expires):
		res.Severity = findings.Low
		res.Details = append(res.Details, "security.txt EXPIRED on "+st.Expires.Format("2006-01-02")+": researchers may consider it stale")
	case st.Expires.Sub(now) < 30*24*time.Hour:
		res.Details = append(res.Details, "security.txt expires soon, on "+st.Expires.Format("2006-01-02"))
	default:
		res.Details = append(res.Details, "security.txt is valid until "+st.Expires.Format("2006-01-02"))
	}
	if len(st.Contacts) > 0 {
		res.Details = append(res.Details, "Contact: "+strings.Join(st.Contacts, ", "))
	}
	return res
}

func CheckSecurityTxt(ctx context.Context, client *http.Client, baseURL, userAgent string) scanner.Result {
	c := *client
	c.CheckRedirect = nil
	base := strings.TrimRight(baseURL, "/")

	for _, p := range SecurityTxtPaths {
		body, err := fetch(ctx, &c, base+"/"+p, userAgent)

		if err != nil || looksLikeHTML(body) {
			continue
		}
		st := ParseSecurityTxt(body)
		if len(st.Contacts) == 0 && st.Expires.IsZero() {
			continue
		}
		return st.Evaluate(p, time.Now())
	}
	return scanner.Result{
		Path:    SecurityTxtPaths[0],
		Status:  http.StatusNotFound,
		Source:  "discovery",
		Details: []string{"No security.txt found: there is no published channel to report vulnerabilities (RFC 9116)"},
	}
}
