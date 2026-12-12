package jsrecon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/scanner"
	"github.com/bananeadin-code/saasift/internal/secrets"
)

const (
	maxHTML    = 2 << 20
	maxJS      = 8 << 20
	maxMap     = 32 << 20
	maxScripts = 40
	maxListed  = 15
)

type Report struct {
	InlineScripts int
	Scripts       int
	Results       []scanner.Result
	Paths         []string
	Hosts         []string
	Analyzed      []string
	APIEndpoints  []string
}

func Analyze(ctx context.Context, client *http.Client, baseURL, userAgent string) (Report, error) {
	base, err := url.Parse(strings.TrimRight(baseURL, "/") + "/")
	if err != nil {
		return Report{}, err
	}

	c := *client
	c.CheckRedirect = nil

	page, err := get(ctx, &c, base.String(), userAgent, maxHTML)
	if err != nil {
		return Report{}, fmt.Errorf("fetching main page: %w", err)
	}

	var rep Report
	seenPath := map[string]bool{}

	addPaths := func(endpoints []string) {
		for _, e := range endpoints {
			if !seenPath[e] {
				seenPath[e] = true
				rep.Paths = append(rep.Paths, strings.TrimLeft(e, "/"))
			}
		}
	}

	seenAPI := map[string]bool{}
	addAPI := func(endpoints []string) {
		for _, e := range endpoints {
			if !seenAPI[e] {
				seenAPI[e] = true
				rep.APIEndpoints = append(rep.APIEndpoints, e)
			}
		}
	}

	seenHost := map[string]bool{}
	addHosts := func(hosts []string) {
		for _, h := range hosts {
			if !seenHost[h] {
				seenHost[h] = true
				rep.Hosts = append(rep.Hosts, h)
			}
		}
	}

	rep.InlineScripts = countInlineScripts(page.body)
	pageResult, endpoints, hosts := inspect(base, page, "", "html")
	addPaths(endpoints)
	addHosts(hosts)
	addAPI(pageResult.Endpoints)
	if pageResult.Severity > findings.Info || len(pageResult.Details) > 0 {
		rep.Results = append(rep.Results, pageResult)
	}

	for _, script := range ScriptURLs(base, page.body) {
		js, err := get(ctx, &c, script.String(), userAgent, maxJS)
		if err != nil || js.status != http.StatusOK {
			continue
		}
		rep.Scripts++
		rep.Analyzed = append(rep.Analyzed, relPath(script))

		res, endpoints, hosts := inspect(base, js, relPath(script), "javascript")
		addPaths(endpoints)
		addHosts(hosts)
		addAPI(res.Endpoints)

		if len(res.Secrets) > 0 || len(res.Details) > 0 {
			rep.Results = append(rep.Results, res)
		}

		if sm, ok := probeSourceMap(ctx, &c, base, script, js.body, userAgent); ok {
			rep.Results = append(rep.Results, sm)
		}
	}
	return rep, nil
}

func inspect(base *url.URL, doc response, path, source string) (scanner.Result, []string, []string) {
	res := scanner.Result{
		Path:        path,
		Status:      doc.status,
		Size:        len(doc.body),
		Words:       len(bytes.Fields(doc.body)),
		Lines:       bytes.Count(doc.body, []byte("\n")) + 1,
		ContentType: doc.contentType,
		Source:      source,
		Secrets:     secrets.Scan(doc.body),
	}

	endpoints := Endpoints(doc.body)
	var api []string
	for _, e := range endpoints {
		if looksLikeAPI(e) {
			api = append(api, e)
		}
	}
	if len(api) > 0 {
		res.Endpoints = api
		res.Details = append(res.Details, "API endpoints: "+joinCapped(api))
	}
	for _, m := range res.Secrets {
		res.Severity = max(res.Severity, m.Severity)
	}
	hosts := InterestingHosts(base.Hostname(), doc.body)
	if len(hosts) > 0 {
		res.Details = append(res.Details, "Hosts: "+joinCapped(hosts))
	}
	for _, m := range res.Secrets {
		res.Severity = max(res.Severity, m.Severity)
	}
	return res, endpoints, hosts

}

var scriptTagRe = regexp.MustCompile(`(?is)<script\b([^>]*)>`)

func countInlineScripts(html []byte) int {
	n := 0
	for _, m := range scriptTagRe.FindAllSubmatch(html, -1) {
		if !bytes.Contains(bytes.ToLower(m[1]), []byte("src=")) {
			n++
		}
	}
	return n
}

var (
	scriptSrcRe = regexp.MustCompile(`(?is)<script\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)`)
	linkTagRe   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	relPreload  = regexp.MustCompile(`(?i)\brel\s*=\s*["']?modulepreload`)
	hrefRe      = regexp.MustCompile(`(?i)\bhref\s*=\s*["']?([^"'\s>]+)`)
)

func ScriptURLs(base *url.URL, html []byte) []*url.URL {
	var raw []string
	for _, m := range scriptSrcRe.FindAllSubmatch(html, -1) {
		raw = append(raw, string(m[1]))
	}
	for _, tag := range linkTagRe.FindAll(html, -1) {
		if relPreload.Match(tag) {
			if m := hrefRe.FindSubmatch(tag); m != nil {
				raw = append(raw, string(m[1]))
			}
		}
	}

	var out []*url.URL
	seen := map[string]bool{}
	for _, r := range raw {
		ref, err := url.Parse(r)
		if err != nil {
			continue
		}
		u := base.ResolveReference(ref)
		if !sameHost(u, base) || seen[u.String()] || len(out) >= maxScripts {
			continue
		}
		seen[u.String()] = true
		out = append(out, u)
	}
	return out
}

var endpointRe = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-./]{1,100})[\"'`]")

var assetExts = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".webp": true, ".ico": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".mp4": true, ".webm": true,
}

func Endpoints(js []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range endpointRe.FindAllSubmatch(js, -1) {
		p := string(m[1])
		if seen[p] || strings.HasPrefix(p, "//") || strings.Contains(p, "..") ||
			!strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") ||
			assetExts[strings.ToLower(path.Ext(p))] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

var versionRe = regexp.MustCompile(`/v[0-9]+(/|$)`)

func looksLikeAPI(p string) bool {
	l := strings.ToLower(p)
	return strings.Contains(l, "/api") || strings.Contains(l, "graphql") ||
		strings.Contains(l, "/auth") || strings.Contains(l, "/admin") || versionRe.MatchString(l)
}

var hostRe = regexp.MustCompile(`https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})`)

var cloudSuffixes = []string{
	"amazonaws.com", "cloudfront.net", "firebaseio.com", "firebaseapp.com",
	"storage.googleapis.com", "firebasestorage.googleapis.com", "appspot.com",
	"supabase.co", "herokuapp.com", "vercel.app",
	"netlify.app", "azurewebsites.net", "blob.core.windows.net",
	"digitaloceanspaces.com", "r2.dev",
}

func InterestingHosts(baseHost string, js []byte) []string {
	root := rootDomain(baseHost)
	seen := map[string]bool{}
	var out []string
	for _, m := range hostRe.FindAllSubmatch(js, -1) {
		h := strings.ToLower(string(m[1]))
		if seen[h] || h == baseHost {
			continue
		}
		seen[h] = true
		related := root != "" && strings.HasSuffix(h, "."+root)
		cloud := slices.ContainsFunc(cloudSuffixes, func(s string) bool {
			return h == s || strings.HasSuffix(h, "."+s)
		})
		if related || cloud {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}

func rootDomain(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

var sourceMapCommentRe = regexp.MustCompile(`//[#@]\s*sourceMappingURL=(\S+)`)

type sourceMap struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

func probeSourceMap(ctx context.Context, c *http.Client, base, script *url.URL, js []byte, ua string) (scanner.Result, bool) {
	mapURL := script.String() + ".map"
	if m := sourceMapCommentRe.FindSubmatch(js); m != nil {
		ref := string(m[1])
		if strings.HasPrefix(ref, "data:") {

			return scanner.Result{
				Path: relPath(script), Status: http.StatusOK, Source: "sourcemap",
				Severity: findings.Medium,
				Details:  []string{"Inline source map embedded in the script"},
			}, true
		}
		if u, err := script.Parse(ref); err == nil {
			mapURL = u.String()
		}
	}

	u, err := url.Parse(mapURL)
	if err != nil || !sameHost(u, base) {
		return scanner.Result{}, false
	}
	resp, err := get(ctx, c, mapURL, ua, maxMap)
	if err != nil || resp.status != http.StatusOK {
		return scanner.Result{}, false
	}

	var sm sourceMap
	if json.Unmarshal(resp.body, &sm) != nil || sm.Version != 3 || len(sm.Sources) == 0 {
		return scanner.Result{}, false
	}

	res := scanner.Result{
		Path:        relPath(u),
		Status:      resp.status,
		Size:        len(resp.body),
		Words:       len(bytes.Fields(resp.body)),
		Lines:       bytes.Count(resp.body, []byte("\n")) + 1,
		ContentType: resp.contentType,
		Source:      "sourcemap",
		Severity:    findings.Medium,
		Details: []string{
			fmt.Sprintf("Exposes %d original source files", len(sm.Sources)),
			"Sample: " + joinCapped(sampleSources(sm.Sources)),
		},
	}

	if hasContent(sm.SourcesContent) {
		res.Severity = findings.High
		res.Details[0] += " (with full original code)"
		res.Secrets = secrets.Scan([]byte(strings.Join(sm.SourcesContent, "\n")))
		for _, m := range res.Secrets {
			res.Severity = max(res.Severity, m.Severity)
		}
	}
	return res, true
}

func sampleSources(sources []string) []string {
	var own []string
	for _, s := range sources {
		if !strings.Contains(s, "node_modules") {
			own = append(own, strings.TrimPrefix(s, "webpack://"))
		}
	}
	if len(own) == 0 {
		return sources
	}
	return own
}

func hasContent(contents []string) bool {
	for _, c := range contents {
		if c != "" {
			return true
		}
	}
	return false
}

type response struct {
	status      int
	contentType string
	body        []byte
}

func get(ctx context.Context, c *http.Client, rawURL, ua string, limit int64) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return response{}, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := c.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return response{}, err
	}
	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return response{status: resp.StatusCode, contentType: strings.TrimSpace(ct), body: body}, nil
}

func sameHost(a, b *url.URL) bool {
	return strings.EqualFold(a.Host, b.Host)
}

func relPath(u *url.URL) string {
	return strings.TrimPrefix(u.EscapedPath(), "/")
}

func joinCapped(items []string) string {
	if len(items) <= maxListed {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:maxListed], ", ") + fmt.Sprintf(" ... (+%d more)", len(items)-maxListed)
}
