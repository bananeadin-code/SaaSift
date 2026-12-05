package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync/atomic"
	"testing"
)

func spaServer(t *testing.T) *httptest.Server {
	t.Helper()
	var n atomic.Int64

	indexHTML := func() string {
		return fmt.Sprintf("<!doctype html>\n<html>\n<body>\n<div id=\"root\"></div>\n<!-- req %d -->\n</body>\n</html>\n", n.Add(7))
	}
	const s3Denied = "<?xml version=\"1.0\"?>\n<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "User-agent: *\nDisallow: /private\n")
		case p == "/login":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<!doctype html>\n<html>\n<body>\n<h1>Iniciar sesión</h1>\n<form>usuario y contraseña</form>\n</body>\n</html>\n")
		case p == "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "console.log('app')\n")
		case p == "/backup.zip":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>Oops, no encontramos eso</body></html>")
		case strings.HasPrefix(p, "/api/"):
			http.Redirect(w, r, "https://api.example.com"+p, http.StatusFound)
		case path.Ext(p) == "":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, indexHTML())
		default:
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, s3Denied)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func scanAll(t *testing.T, s *Scanner, wordlist string) map[string]Result {
	t.Helper()
	got := map[string]Result{}
	for r := range s.Run(context.Background(), strings.NewReader(wordlist)) {
		if r.Err != nil {
			t.Fatalf("error inesperado en %q: %v", r.Path, r.Err)
		}
		got[r.Path] = r
	}
	return got
}

const spaWordlist = `robots.txt
login
app.js
backup.zip
admin
dashboard
.git/HEAD
.env
config.json
api/v1
api/admin
`

func TestCalibration_SPA(t *testing.T) {
	srv := spaServer(t)
	s := newTestScanner(srv.URL, 0)
	s.cfg.Calibrate = true

	got := scanAll(t, s, spaWordlist)

	want := map[string]string{
		"robots.txt":  "",
		"login":       "",
		"app.js":      "",
		"backup.zip":  "content-type",
		"admin":       "calibration",
		"dashboard":   "calibration",
		".git/HEAD":   "calibration",
		".env":        "calibration",
		"config.json": "calibration",
		"api/v1":      "calibration",
		"api/admin":   "calibration",
	}

	for p, reason := range want {
		r, ok := got[p]
		if !ok {
			t.Errorf("falta el resultado de %q", p)
			continue
		}
		if r.Filtered != reason {
			t.Errorf("%s: Filtered = %q, esperaba %q (status %d, size %d, type %s)",
				p, r.Filtered, reason, r.Status, r.Size, r.ContentType)
		}
	}
}

func TestCalibration_Disabled(t *testing.T) {
	srv := spaServer(t)
	s := newTestScanner(srv.URL, 0)
	s.cfg.Calibrate = false

	got := scanAll(t, s, spaWordlist)

	for p, r := range got {
		want := ""
		if p == "backup.zip" {
			want = "content-type"
		}
		if r.Filtered != want {
			t.Errorf("%s: Filtered = %q, esperaba %q", p, r.Filtered, want)
		}
	}
}

func TestShapeOf(t *testing.T) {
	tests := []struct {
		path string
		want shape
	}{
		{"admin", shape{dir: ".", ext: ""}},
		{"/admin/", shape{dir: ".", ext: ""}},
		{"config.JSON", shape{dir: ".", ext: ".json"}},
		{".git/HEAD", shape{dir: ".git", ext: ""}},
		{"Dockerfile", shape{dir: ".", ext: ""}},
		{"static/js/main.js.map", shape{dir: "static/js", ext: ".map"}},
		{"api/v1", shape{dir: "api", ext: ""}},
		{".env", shape{dir: ".", ext: "", hidden: true}},
		{".env.production", shape{dir: ".", ext: ".production", hidden: true}},
		{".aws/credentials", shape{dir: ".aws", ext: ""}},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := shapeOf(tt.path); got != tt.want {
				t.Errorf("shapeOf(%q) = %+v, esperaba %+v", tt.path, got, tt.want)
			}
		})
	}
}

func TestShapeProbe(t *testing.T) {
	tests := []struct {
		path   string
		prefix string
		suffix string
	}{
		{".env", ".", ""},
		{".env.production", ".", ".production"},
		{"config.json", "", ".json"},
		{".aws/credentials", ".aws/", ""},
	}
	for _, tt := range tests {
		probe := shapeOf(tt.path).probe()
		if !strings.HasPrefix(probe, tt.prefix) || !strings.HasSuffix(probe, tt.suffix) {
			t.Errorf("probe de %q = %q: esperaba empezar con %q y terminar con %q",
				tt.path, probe, tt.prefix, tt.suffix)
		}
		if got := shapeOf(probe); got != shapeOf(tt.path) {
			t.Errorf("la sonda %q tiene otra forma (%+v) que %q (%+v)", probe, got, tt.path, shapeOf(tt.path))
		}
	}
}

// TestCalibration_HiddenFiles imita un servidor (nginx, WAF) que bloquea
// con 403 CUALQUIER archivo o carpeta oculta, exista o no.
func TestCalibration_HiddenFiles(t *testing.T) {
	const forbidden = "<html><body><h1>403 Forbidden</h1><hr>nginx</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/security.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "Contact: mailto:security@example.com\n")
		case strings.Contains(r.URL.Path, "/."): // regla típica: deny all a /.algo
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, forbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	s := newTestScanner(srv.URL, 0)
	s.cfg.Calibrate = true
	got := scanAll(t, s, ".env\n.env.production\n.htpasswd\n.aws/credentials\n.well-known/security.txt\n")

	want := map[string]string{
		".env":                     "calibration",
		".env.production":          "calibration",
		".htpasswd":                "calibration",
		".aws/credentials":         "calibration",
		".well-known/security.txt": "", // real
	}
	for p, reason := range want {
		if r := got[p]; r.Filtered != reason {
			t.Errorf("%s: Filtered = %q, esperaba %q (status %d)", p, r.Filtered, reason, r.Status)
		}
	}
}

func TestMediaType(t *testing.T) {
	tests := map[string]string{
		"text/html; charset=utf-8":        "text/html",
		"application/json; charset=UTF-8": "application/json",
		"TEXT/PLAIN":                      "text/plain",
		"":                                "",
	}
	for in, want := range tests {
		if got := mediaType(in); got != want {
			t.Errorf("mediaType(%q) = %q, esperaba %q", in, got, want)
		}
	}
}
