package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxBody     = 10 << 20
	maxSitemaps = 10
	MaxDirs     = 200
)

type Result struct {
	Robots      []string
	SitemapDirs []string
	SitemapURLs int
}

func ParseRobots(body []byte) (paths, sitemaps []string) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)

		switch key {
		case "allow", "disallow":
			value = strings.TrimRight(value, "*$")
			value, _, _ = strings.Cut(value, "?")
			if strings.Contains(value, "*") {
				continue // no es una ruta concreta
			}
			if p := strings.Trim(value, "/"); p != "" {
				paths = append(paths, p)
			}
		case "sitemap":
			sitemaps = append(sitemaps, value)
		}
	}
	return paths, sitemaps
}

type urlSet struct {
	Locs []string `xml:"url>loc"`
}

type sitemapIndex struct {
	Locs []string `xml:"sitemap>loc"`
}

func ParseSitemap(body []byte) (urls, children []string, err error) {
	var set urlSet
	if err := xml.Unmarshal(body, &set); err != nil {
		return nil, nil, fmt.Errorf("invalid sitemap XML: %w", err)
	}
	var index sitemapIndex
	_ = xml.Unmarshal(body, &index)
	return set.Locs, index.Locs, nil
}

func Discover(ctx context.Context, client *http.Client, baseURL, userAgent string) (Result, error) {
	base, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return Result{}, err
	}

	c := *client
	c.CheckRedirect = nil

	var res Result
	sitemapQueue := []string{base.String() + "/sitemap.xml"}

	if body, err := fetch(ctx, &c, base.String()+"/robots.txt", userAgent); err == nil && !looksLikeHTML(body) {
		var declared []string
		res.Robots, declared = ParseRobots(body)
		sitemapQueue = append(declared, sitemapQueue...)
	}

	seen := map[string]bool{}
	pages := map[string]bool{}
	dirSeen := map[string]bool{}
	var candidates []string
	for i := 0; i < len(sitemapQueue) && len(seen) < maxSitemaps; i++ {
		sm := sitemapQueue[i]
		if seen[sm] {
			continue
		}
		seen[sm] = true

		body, err := fetch(ctx, &c, sm, userAgent)
		if err != nil {
			continue
		}
		urls, children, err := ParseSitemap(body)
		if err != nil {
			continue
		}
		sitemapQueue = append(sitemapQueue, children...)

		res.SitemapURLs += len(urls)
		for _, raw := range urls {
			p, ok := samePath(base, raw)
			if !ok {
				continue
			}
			pages[p] = true
			for _, d := range parentDirs(p) {
				if !dirSeen[d] {
					dirSeen[d] = true
					candidates = append(candidates, d)
				}
			}
		}

		for _, d := range candidates {
			if !pages[d] && len(res.SitemapDirs) < MaxDirs {
				res.SitemapDirs = append(res.SitemapDirs, d)
			}
		}

	}
	return res, nil
}

func parentDirs(p string) []string {
	parts := strings.Split(p, "/")
	dirs := make([]string, 0, len(parts)-1)
	for i := 1; i < len(parts); i++ {
		dirs = append(dirs, strings.Join(parts[:i], "/"))
	}
	return dirs
}

func samePath(base *url.URL, rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Hostname(), base.Hostname()) {
		return "", false
	}
	p := strings.Trim(u.EscapedPath(), "/")
	return p, p != ""
}

func looksLikeHTML(body []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(body), []byte("<"))
}

func fetch(ctx context.Context, client *http.Client, rawURL, userAgent string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: status %d", rawURL, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}
