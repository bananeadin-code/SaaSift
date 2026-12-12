package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func leakyServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			fmt.Fprint(w, "DATABASE_URL=postgres"+"://app:"+"Pa55word"+"@db:5432/app\n")
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runSaaSift(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func baseArgs(target string) []string {
	return []string{"-u", target, "-w", "-", "-discover=false", "-js=false"}
}

func TestRun_ExitCodes(t *testing.T) {
	srv := leakyServer(t)
	tests := []struct {
		name     string
		wordlist string
		extra    []string
		want     int
	}{
		{"sin -fail-on nunca falla", ".env\n", nil, exitOK},
		{"hallazgo critical con -fail-on high", ".env\n", []string{"-fail-on", "high"}, exitFindings},
		{"hallazgo critical con -fail-on critical", ".env\n", []string{"-fail-on", "critical"}, exitFindings},
		{"solo info con -fail-on low", "robots.txt\n", []string{"-fail-on", "low"}, exitOK},
		{"severidad inválida", ".env\n", []string{"-fail-on", "urgente"}, exitError},
		{"info no es un umbral válido", ".env\n", []string{"-fail-on", "info"}, exitError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append(baseArgs(srv.URL), tt.extra...)
			code, _, stderr := runSaaSift(t, tt.wordlist, args...)
			if code != tt.want {
				t.Errorf("código de salida = %d, esperaba %d\nstderr:\n%s", code, tt.want, stderr)
			}
		})
	}
}

func TestRun_OutputGoesToTheRightPlace(t *testing.T) {
	srv := leakyServer(t)
	code, stdout, stderr := runSaaSift(t, ".env\nrobots.txt\n", baseArgs(srv.URL)...)
	if code != exitOK {
		t.Fatalf("código = %d", code)
	}

	if !strings.Contains(stdout, "/.env") || !strings.Contains(stdout, "CRITICAL") {
		t.Errorf("stdout debería tener el hallazgo:\n%s", stdout)
	}
	if strings.Contains(stdout, "Done:") {
		t.Errorf("el resumen no debería ir a stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, "Done: 2 requests") || !strings.Contains(stderr, "Findings: 1 critical") {
		t.Errorf("stderr debería tener el resumen:\n%s", stderr)
	}
	if strings.Contains(stdout+stderr, "Pa55word") {
		t.Error("¡el secreto apareció sin enmascarar!")
	}
}

func TestRun_SARIF(t *testing.T) {
	srv := leakyServer(t)
	file := filepath.Join(t.TempDir(), "results.sarif")
	args := append(baseArgs(srv.URL), "-o", file)
	if code, _, stderr := runSaaSift(t, ".env\n", args...); code != exitOK {
		t.Fatalf("código = %d\n%s", code, stderr)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("SARIF inválido: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].RuleID != "secret/critical" {
		t.Errorf("SARIF inesperado:\n%s", data)
	}
	if bytes.Contains(data, []byte("Pa55word")) {
		t.Error("¡el secreto quedó sin enmascarar en el SARIF!")
	}
}

func TestRun_UsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"sin -u", nil, exitError},
		{"flag desconocido", []string{"-no-existe"}, exitError},
		{"-o con extensión inválida", []string{"-u", "http://127.0.0.1:1", "-o", "x.txt", "-discover=false", "-js=false"}, exitError},
		{"-h no es un error", []string{"-h"}, exitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _, _ := runSaaSift(t, "", tt.args...); code != tt.want {
				t.Errorf("código = %d, esperaba %d", code, tt.want)
			}
		})
	}
}

func TestRun_Version(t *testing.T) {
	code, stdout, _ := runSaaSift(t, "", "-version")
	if code != exitOK || strings.TrimSpace(stdout) != "saasift dev" {
		t.Errorf("código %d, salida %q", code, stdout)
	}
}

func TestRun_ScriptsAreNotReportedTwice(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><script src="/main.js"></script></html>`)
		case "/main.js":
			fmt.Fprint(w, `fetch("/api/v1/items")`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	code, stdout, stderr := runSaaSift(t, "main.js\n", "-u", srv.URL, "-w", "-", "-discover=false")
	if code != exitOK {
		t.Fatalf("código = %d\n%s", code, stderr)
	}
	if n := strings.Count(stdout, "/main.js "); n != 1 {
		t.Errorf("/main.js aparece %d veces, esperaba 1:\n%s", n, stdout)
	}
}

func TestRun_APIFlag(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/items":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"id":1}]`)
		case "/api/v1/admin":
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><script src="/app.js"></script></html>`)
		case "/app.js":
			fmt.Fprint(w, `fetch("/api/v1/items");fetch("/api/v1/admin");fetch("/api/v1/gone")`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(front.Close)

	code, stdout, stderr := runSaaSift(t, "", "-u", front.URL, "-w", "-", "-discover=false", "-api", api.URL)
	if code != exitOK {
		t.Fatalf("código = %d\n%s", code, stderr)
	}
	for _, want := range []string{api.URL + "/api/v1/items", api.URL + "/api/v1/admin"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout debería incluir %s:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, api.URL+"/api/v1/gone") {
		t.Errorf("un 404 de la API no es un hallazgo:\n%s", stdout)
	}
	if !strings.Contains(stderr, "Scanning 3 API endpoints") {
		t.Errorf("stderr debería anunciar el escaneo de la API:\n%s", stderr)
	}
}

func TestRun_APIRequiresJS(t *testing.T) {
	code, _, stderr := runSaaSift(t, "", "-u", "http://127.0.0.1:1", "-js=false", "-api", "http://127.0.0.1:2")
	if code != exitError || !strings.Contains(stderr, "-api needs -js") {
		t.Errorf("código %d, stderr %q", code, stderr)
	}
}

func TestRun_SecurityTxtOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/security.txt" {
			fmt.Fprint(w, "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	code, stdout, stderr := runSaaSift(t, ".well-known/security.txt\nsecurity.txt\n", "-u", srv.URL, "-w", "-", "-js=false")
	if code != exitOK {
		t.Fatalf("código = %d\n%s", code, stderr)
	}
	if n := strings.Count(stdout, "/.well-known/security.txt "); n != 1 {
		t.Errorf("security.txt aparece %d veces, esperaba 1:\n%s", n, stdout)
	}
	if !strings.Contains(stdout, "valid until 2099-01-01") || !strings.Contains(stdout, "mailto:security@example.com") {
		t.Errorf("faltan los detalles de security.txt:\n%s", stdout)
	}
}
