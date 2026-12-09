package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/scanner"
)

const (
	S3       = "aws-s3"
	GCS      = "gcs"
	Firebase = "firebase-rtdb"
)

const (
	maxAssets = 20
	maxBody   = 1 << 20
	sampleMax = 5
)

type Asset struct {
	Provider string
	Name     string
	Host     string
}

func (a Asset) String() string {
	switch a.Provider {
	case S3:
		return "s3://" + a.Name
	case GCS:
		return "gs://" + a.Name
	default:
		return a.Host
	}
}

var (
	s3HostRe       = regexp.MustCompile(`^(.+?)\.s3(?:-website)?(?:[.-][a-z0-9-]+)*\.amazonaws\.com$`)
	gcsHostRe      = regexp.MustCompile(`^(.+)\.storage\.googleapis\.com$`)
	firebaseHostRe = regexp.MustCompile(`^([a-z0-9-]+)\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)$`)
)

func ParseHost(host string) (Asset, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if m := s3HostRe.FindStringSubmatch(host); m != nil {
		return Asset{Provider: S3, Name: m[1], Host: host}, true
	}
	if m := gcsHostRe.FindStringSubmatch(host); m != nil {
		return Asset{Provider: GCS, Name: m[1], Host: host}, true
	}
	if m := firebaseHostRe.FindStringSubmatch(host); m != nil {
		return Asset{Provider: Firebase, Name: m[1], Host: host}, true
	}
	return Asset{}, false
}

func ParseName(name string) (Asset, bool) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return Asset{}, false
	case strings.HasPrefix(name, "gs://"):
		n := strings.TrimPrefix(name, "gs://")
		return Asset{Provider: GCS, Name: n, Host: "storage.googleapis.com"}, n != ""
	default:
		n := strings.TrimPrefix(name, "s3://")
		return Asset{Provider: S3, Name: n, Host: n + ".s3.amazonaws.com"}, n != ""
	}
}

func Collect(hosts, names []string) []Asset {
	var out []Asset
	add := func(a Asset) {
		if len(out) < maxAssets && !slices.ContainsFunc(out, func(b Asset) bool {
			return b.Provider == a.Provider && b.Name == a.Name
		}) {
			out = append(out, a)
		}
	}
	for _, n := range names {
		if a, ok := ParseName(n); ok {
			add(a)
		}
	}
	for _, h := range hosts {
		if a, ok := ParseHost(h); ok {
			add(a)
		}
	}
	return out
}

type Checker struct {
	Client    *http.Client
	UserAgent string
	URLFor    func(Asset) string
}

func NewChecker(client *http.Client, userAgent string) *Checker {
	return &Checker{Client: client, UserAgent: userAgent, URLFor: defaultURL}
}

func defaultURL(a Asset) string {
	switch a.Provider {
	case S3:
		if strings.Contains(a.Name, ".") {
			return "https://s3.amazonaws.com/" + a.Name + "/?list-type=2&max-keys=5"
		}
		return "https://" + a.Name + ".s3.amazonaws.com/?list-type=2&max-keys=5"
	case GCS:
		return "https://storage.googleapis.com/" + a.Name + "?max-keys=5"
	default:
		return "https://" + a.Host + "/.json?shallow=true"
	}
}

func (c *Checker) CheckAll(ctx context.Context, assets []Asset) []scanner.Result {
	var out []scanner.Result
	for _, a := range assets {
		if ctx.Err() != nil {
			break
		}
		out = append(out, c.Check(ctx, a))
	}
	return out
}

func (c *Checker) Check(ctx context.Context, a Asset) scanner.Result {
	target := c.URLFor(a)
	res := scanner.Result{Path: target, Source: "cloud"}

	status, body, err := c.get(ctx, target)
	if err != nil {
		res.Details = []string{fmt.Sprintf("%s: could not check (%v)", a, err)}
		return res
	}
	res.Status = status
	res.Size = len(body)

	if a.Provider == Firebase {
		return firebaseVerdict(res, a, status, body)
	}
	return bucketVerdict(res, a, body)
}

type listResult struct {
	Keys        []string `xml:"Contents>Key"`
	IsTruncated bool     `xml:"IsTruncated"`
}

type apiError struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

func bucketVerdict(res scanner.Result, a Asset, body []byte) scanner.Result {
	if bytes.Contains(body, []byte("<ListBucketResult")) {
		var list listResult
		_ = xml.Unmarshal(body, &list)
		res.Severity = findings.High
		res.Details = []string{fmt.Sprintf("%s: PUBLIC LISTING enabled, anyone can see every file name", a)}
		if len(list.Keys) > 0 {
			sample := list.Keys[:min(len(list.Keys), sampleMax)]
			more := ""
			if list.IsTruncated || len(list.Keys) > sampleMax {
				more = " ..."
			}
			res.Details = append(res.Details, "Sample: "+strings.Join(sample, ", ")+more)
		} else {
			res.Details = append(res.Details, "The bucket is currently empty")
		}
		return res
	}

	var e apiError
	_ = xml.Unmarshal(body, &e)
	switch e.Code {
	case "NoSuchBucket":
		res.Severity = findings.High
		res.Details = []string{
			fmt.Sprintf("%s: bucket DOES NOT EXIST but your app references it", a),
			"Possible takeover: anyone could create a bucket with this name and serve content to your users",
		}
	case "AccessDenied", "AllAccessDisabled":
		res.Details = []string{fmt.Sprintf("%s: exists and listing is private (good)", a)}
	case "PermanentRedirect":
		res.Details = []string{fmt.Sprintf("%s: exists in another region; listing not verified", a)}
	case "":
		res.Details = []string{fmt.Sprintf("%s: unexpected response (status %d)", a, res.Status)}
	default:
		res.Details = []string{fmt.Sprintf("%s: %s", a, e.Code)}
	}
	return res
}

func firebaseVerdict(res scanner.Result, a Asset, status int, body []byte) scanner.Result {
	switch status {
	case http.StatusOK:
		trimmed := bytes.TrimSpace(body)
		if string(trimmed) == "null" {
			res.Severity = findings.Medium
			res.Details = []string{fmt.Sprintf("%s: rules allow PUBLIC READ (database is empty right now)", a)}
			return res
		}
		res.Severity = findings.High
		res.Details = []string{fmt.Sprintf("%s: PUBLIC READ enabled, anyone can download the database", a)}
		var top map[string]any
		if json.Unmarshal(trimmed, &top) == nil && len(top) > 0 {
			keys := make([]string, 0, len(top))
			for k := range top {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			res.Details = append(res.Details, "Top-level keys: "+strings.Join(keys[:min(len(keys), sampleMax)], ", "))
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		res.Details = []string{fmt.Sprintf("%s: exists and rules deny public read (good)", a)}
	case http.StatusNotFound:
		res.Details = []string{fmt.Sprintf("%s: database not found", a)}
	default:
		res.Details = []string{fmt.Sprintf("%s: unexpected status %d", a, status)}
	}
	return res
}

func (c *Checker) get(ctx context.Context, rawURL string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.Client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, body, err
}
