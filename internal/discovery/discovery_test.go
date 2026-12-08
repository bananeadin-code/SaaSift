package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestParseRobots(t *testing.T) {
	robots := `User-agent: *
Disallow: /admin/
Disallow: /internal/*
Disallow: /*.pdf$
Allow: /public # comentario
Disallow: /search?q=
Disallow: /
Sitemap: https://example.com/sitemap-main.xml
`
	paths, sitemaps := ParseRobots([]byte(robots))

	wantPaths := []string{"admin", "internal", "public", "search"}
	if !slices.Equal(paths, wantPaths) {
		t.Errorf("paths = %v, esperaba %v", paths, wantPaths)
	}
	wantSitemaps := []string{"https://example.com/sitemap-main.xml"}
	if !slices.Equal(sitemaps, wantSitemaps) {
		t.Errorf("sitemaps = %v, esperaba %v", sitemaps, wantSitemaps)
	}
}

func TestParseSitemap(t *testing.T) {
	t.Run("urlset", func(t *testing.T) {
		xml := `<?xml version="1.0"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/pricing</loc></url>
  <url><loc>https://example.com/blog/post-1</loc></url>
</urlset>`
		urls, children, err := ParseSitemap([]byte(xml))
		if err != nil {
			t.Fatal(err)
		}
		if len(urls) != 2 || len(children) != 0 {
			t.Errorf("urls=%v children=%v", urls, children)
		}
	})

	t.Run("sitemapindex", func(t *testing.T) {
		xml := `<sitemapindex><sitemap><loc>https://example.com/s1.xml</loc></sitemap></sitemapindex>`
		urls, children, err := ParseSitemap([]byte(xml))
		if err != nil {
			t.Fatal(err)
		}
		if len(urls) != 0 || !slices.Equal(children, []string{"https://example.com/s1.xml"}) {
			t.Errorf("urls=%v children=%v", urls, children)
		}
	})

	t.Run("no es XML", func(t *testing.T) {
		if _, _, err := ParseSitemap([]byte("hola, no soy XML <<<")); err == nil {
			t.Error("esperaba un error")
		}
	})
}

func TestDiscover(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nDisallow: /backoffice/\nSitemap: %s/sitemap-index.xml\n", srv.URL)
		case "/sitemap-index.xml":
			fmt.Fprintf(w, "<sitemapindex><sitemap><loc>%s/pages.xml</loc></sitemap></sitemapindex>", srv.URL)
		case "/pages.xml":
			fmt.Fprintf(w, `<urlset>
<url><loc>%[1]s/</loc></url>
<url><loc>%[1]s/pricing</loc></url>
<url><loc>%[1]s/blog/post-1</loc></url>
<url><loc>%[1]s/blog/post-2</loc></url>
<url><loc>%[1]s/docs/api/v1</loc></url>
<url><loc>https://otro-dominio.com/privado/no-es-nuestro</loc></url>
</urlset>`, srv.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	res, err := Discover(context.Background(), client, srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Robots, []string{"backoffice"}) {
		t.Errorf("Robots = %v", res.Robots)
	}

	wantDirs := []string{"blog", "docs", "docs/api"}
	if !slices.Equal(res.SitemapDirs, wantDirs) {
		t.Errorf("SitemapDirs = %v, esperaba %v", res.SitemapDirs, wantDirs)
	}
	if res.SitemapURLs != 6 {
		t.Errorf("SitemapURLs = %d, esperaba 6", res.SitemapURLs)
	}
}

func TestDiscover_SPARobotsIsHTML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><html><body>Disallow: /trampa</body></html>")
	}))
	defer srv.Close()

	res, err := Discover(context.Background(), srv.Client(), srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Robots) != 0 || len(res.SitemapDirs) != 0 {
		t.Errorf("una SPA no debería aportar rutas: %+v", res)
	}
}

func TestParentDirs(t *testing.T) {
	tests := map[string][]string{
		"precios":           {},
		"blog/mi-post":      {"blog"},
		"docs/api/v1/users": {"docs", "docs/api", "docs/api/v1"},
	}
	for in, want := range tests {
		if got := parentDirs(in); !slices.Equal(got, want) {
			t.Errorf("parentDirs(%q) = %v, esperaba %v", in, got, want)
		}
	}
}

func TestDiscover_DirsThatArePages(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sitemap.xml" {
			fmt.Fprintf(w, `<urlset>
			<url><loc>%[1]s/soluciones/gimnasios</loc></url>
			<url><loc>%[1]s/soluciones/gimnasios/precios</loc></url>
			<url><loc>%[1]s/soluciones/inmobiliarias/faq</loc></url>
			</urlset>`, srv.URL)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, err := Discover(context.Background(), srv.Client(), srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"soluciones", "soluciones/inmobiliarias"}
	if !slices.Equal(res.SitemapDirs, want) {
		t.Errorf("SitemapDirs = %v, esperaba %v", res.SitemapDirs, want)
	}
}
