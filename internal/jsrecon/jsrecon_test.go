package jsrecon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/bananeadin-code/saasift/internal/findings"
)

var (
	fakeGoogleKey = "AIza" + "SyD" + strings.Repeat("x7", 16)
	fakeAWSKey    = "AKIA" + "IOSFODNN7EXAMPLE"
)

func viteServer(t *testing.T) *httptest.Server {
	t.Helper()
	index := `<!doctype html><html><head>
	<script type="module" crossorigin src="/assets/index-abc123.js"></script>
	<link rel="modulepreload" crossorigin href="/assets/vendor-def456.js">
	<script async src="https://www.googletagmanager.com/gtag/js?id=G-XYZ"></script>
	</head><body><div id="root"></div></body></html>`

	appJS := `const API="/api/v1/bots";fetch("/api/v1/users/me");` +
		`const routes=["/dashboard","/settings/billing"];` +
		`const logo="/logo.png";const ns="http://www.w3.org/2000/svg";` +
		`const bucket="https://mi-bucket.s3.amazonaws.com/uploads/";` +
		`const firebase={apiKey:"` + fakeGoogleKey + `"};` +
		"\n//# sourceMappingURL=index-abc123.js.map"

	mapJSON, _ := json.Marshal(map[string]any{
		"version": 3,
		"sources": []string{"webpack://app/./src/App.tsx", "webpack://app/./src/pages/Admin.tsx", "node_modules/react/index.js"},
		"sourcesContent": []string{
			"// TODO: quitar esto antes de producción\nconst key = \"" + fakeAWSKey + "\"",
			"export default function Admin() {}",
			"",
		},
		"mappings": "AAAA",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/assets/index-abc123.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, appJS)
		case "/assets/index-abc123.js.map":
			w.Header().Set("Content-Type", "application/json")
			w.Write(mapJSON)
		case "/assets/vendor-def456.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "console.log('vendor')")
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, index)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAnalyze(t *testing.T) {
	srv := viteServer(t)
	rep, err := Analyze(context.Background(), srv.Client(), srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}

	if rep.Scripts != 2 {
		t.Errorf("Scripts = %d, esperaba 2 (el de Google Tag Manager está fuera de alcance)", rep.Scripts)
	}

	byPath := map[string]int{}
	for i, r := range rep.Results {
		byPath[r.Path] = i
	}

	i, ok := byPath["assets/index-abc123.js"]
	if !ok {
		t.Fatalf("falta el script principal en %+v", rep.Results)
	}
	js := rep.Results[i]
	details := strings.Join(js.Details, " | ")
	for _, want := range []string{"/api/v1/bots", "/api/v1/users/me", "mi-bucket.s3.amazonaws.com"} {
		if !strings.Contains(details, want) {
			t.Errorf("los detalles del script no mencionan %q: %s", want, details)
		}
	}
	if strings.Contains(details, "w3.org") {
		t.Errorf("w3.org es ruido y no debería aparecer: %s", details)
	}
	if n := strings.Count(details, "Hosts:"); n != 1 {
		t.Errorf("la línea Hosts: aparece %d veces, esperaba 1: %s", n, details)
	}
	if js.Severity != findings.Low || len(js.Secrets) != 1 {
		t.Errorf("script: severidad %v con %d secretos, esperaba low con 1", js.Severity, len(js.Secrets))
	}

	i, ok = byPath["assets/index-abc123.js.map"]
	if !ok {
		t.Fatalf("falta el source map en %+v", rep.Results)
	}
	sm := rep.Results[i]
	if sm.Severity != findings.Critical {
		t.Errorf("source map: severidad %v, esperaba critical", sm.Severity)
	}
	if !strings.Contains(strings.Join(sm.Details, " "), "Exposes 3 original source files (with full original code)") {
		t.Errorf("detalles del source map: %v", sm.Details)
	}
	if !strings.Contains(strings.Join(sm.Details, " "), "src/pages/Admin.tsx") {
		t.Errorf("la muestra debería incluir archivos propios: %v", sm.Details)
	}

	if _, ok := byPath["assets/vendor-def456.js.map"]; ok {
		t.Error("vendor-def456.js.map es el index.html de la SPA: no debería reportarse")
	}

	for _, want := range []string{"api/v1/bots", "dashboard", "settings/billing"} {
		if !slices.Contains(rep.Paths, want) {
			t.Errorf("Paths no incluye %q: %v", want, rep.Paths)
		}
	}
	if !slices.Equal(js.Endpoints, []string{"/api/v1/bots", "/api/v1/users/me"}) {
		t.Errorf("Endpoints del script = %v", js.Endpoints)
	}
	if !slices.Equal(rep.APIEndpoints, []string{"/api/v1/bots", "/api/v1/users/me"}) {
		t.Errorf("APIEndpoints = %v", rep.APIEndpoints)
	}
	if slices.Contains(rep.Paths, "logo.png") {
		t.Errorf("logo.png es un archivo estático: %v", rep.Paths)
	}
	if !slices.Contains(rep.Hosts, "mi-bucket.s3.amazonaws.com") {
		t.Errorf("Hosts debería incluir el bucket: %v", rep.Hosts)
	}
}

func TestEndpoints(t *testing.T) {
	js := []byte("a('/api/users');b(\"/login\");c(`/v2/items`);d('/img/x.svg');e('//cdn.x.com/a');f('/');g('/a/../b')")
	got := Endpoints(js)
	want := []string{"/api/users", "/login", "/v2/items"}
	if !slices.Equal(got, want) {
		t.Errorf("Endpoints = %v, esperaba %v", got, want)
	}
}

func TestInterestingHosts(t *testing.T) {
	js := []byte(`"https://api.renbotia.com/v1" "https://app.renbotia.com" "https://reactjs.org/docs"
"https://proyecto.firebaseio.com" "http://www.w3.org/2000/svg" "https://datos.s3.us-east-1.amazonaws.com/x"
"https://fonts.googleapis.com/css2" "https://archivos.storage.googleapis.com/a"`)
	got := InterestingHosts("app.renbotia.com", js)
	want := []string{"api.renbotia.com", "archivos.storage.googleapis.com", "datos.s3.us-east-1.amazonaws.com", "proyecto.firebaseio.com"}
	if !slices.Equal(got, want) {
		t.Errorf("InterestingHosts = %v, esperaba %v", got, want)
	}
}

func TestRootDomain(t *testing.T) {
	tests := map[string]string{
		"app.renbotia.com": "renbotia.com",
		"renbotia.com":     "renbotia.com",
		"127.0.0.1":        "",
		"localhost":        "",
	}
	for in, want := range tests {
		if got := rootDomain(in); got != want {
			t.Errorf("rootDomain(%q) = %q, esperaba %q", in, got, want)
		}
	}
}

func TestAnalyze_InlineScripts(t *testing.T) {
	fakeStripe := "sk_" + "live_" + strings.Repeat("Z9", 12)
	page := `<!doctype html><html><head><link rel="stylesheet" href="styles-KP7IZZOJ.css"></head><body>
<script>window.dataLayer = window.dataLayer || [];</script>
<script>window.__CONFIG__ = {
  api: "/api/v2/orders",
  storage: "https://proyecto.firebaseio.com",
  stripe: "` + fakeStripe + `"
};</script>
<script type="module">import("/assets/chunk.js")</script>
</body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, page)
	}))
	t.Cleanup(srv.Close)

	rep, err := Analyze(context.Background(), srv.Client(), srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	if rep.InlineScripts != 3 || rep.Scripts != 0 {
		t.Errorf("inline = %d, externos = %d; esperaba 3 y 0", rep.InlineScripts, rep.Scripts)
	}
	if len(rep.Results) != 1 {
		t.Fatalf("esperaba 1 hallazgo (la portada), obtuve %+v", rep.Results)
	}

	home := rep.Results[0]
	if home.Source != "html" || home.Path != "" {
		t.Errorf("el hallazgo debería ser la portada: source=%q path=%q", home.Source, home.Path)
	}
	if home.Severity != findings.Critical {
		t.Errorf("severidad = %v, esperaba critical (clave de Stripe live)", home.Severity)
	}
	details := strings.Join(home.Details, " | ")
	for _, want := range []string{"/api/v2/orders", "proyecto.firebaseio.com"} {
		if !strings.Contains(details, want) {
			t.Errorf("los detalles no mencionan %q: %s", want, details)
		}
	}
	if !slices.Contains(rep.Paths, "api/v2/orders") {
		t.Errorf("la ruta del HTML debería ir a la cola: %v", rep.Paths)
	}
}

func TestAnalyze_CleanPageIsNotAFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Hola</h1><script>console.log("hola")</script></body></html>`)
	}))
	t.Cleanup(srv.Close)

	rep, err := Analyze(context.Background(), srv.Client(), srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 0 {
		t.Errorf("una portada sin nada interesante no es un hallazgo: %+v", rep.Results)
	}
}
