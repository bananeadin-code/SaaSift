package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/scanner"
	"github.com/bananeadin-code/saasift/internal/secrets"
)

var sample = scanner.Result{
	Path: "robots.txt", Status: 200, Size: 293, Words: 34, Lines: 12,
	ContentType: "text/plain",
}

func TestConsole_DetailsAndSource(t *testing.T) {
	var buf bytes.Buffer
	r := scanner.Result{
		Path: "assets/index-abc.js.map", Status: 200, Source: "sourcemap",
		Severity: findings.High,
		Details:  []string{"Exposes 42 original source files", "Sample: src/App.tsx"},
	}
	NewConsole(&buf, false).Report(r)
	got := buf.String()
	for _, want := range []string{"(sourcemap)", "HIGH", "· Exposes 42 original source files", "· Sample: src/App.tsx"} {
		if !strings.Contains(got, want) {
			t.Errorf("la salida no contiene %q:\n%s", want, got)
		}
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	j := NewJSON(&buf, "https://example.com")
	j.Report(sample)
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	var got jsonReport
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido: %v\n%s", err, buf.String())
	}
	if got.Target != "https://example.com" || len(got.Results) != 1 {
		t.Fatalf("reporte inesperado: %+v", got)
	}
	r := got.Results[0]
	if r.Path != "/robots.txt" || r.URL != "https://example.com/robots.txt" || r.Status != 200 {
		t.Errorf("resultado inesperado: %+v", r)
	}
	if strings.Contains(buf.String(), `"location"`) {
		t.Error("omitempty: location vacío no debería aparecer")
	}
}

func TestJSON_Empty(t *testing.T) {
	var buf bytes.Buffer
	NewJSON(&buf, "https://example.com").Close()
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("sin resultados debería ser [] y no null:\n%s", buf.String())
	}
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	c, err := NewCSV(&buf)
	if err != nil {
		t.Fatal(err)
	}
	c.Report(sample)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("CSV inválido: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("esperaba encabezado + 1 fila, obtuve %d filas", len(rows))
	}
	if rows[1][0] != "/robots.txt" || rows[1][1] != "200" {
		t.Errorf("fila inesperada: %v", rows[1])
	}
}

type fakeReporter struct {
	got  int
	fail bool
}

func (f *fakeReporter) Report(r scanner.Result) error {
	f.got++
	if f.fail {
		return errors.New("disco lleno")
	}
	return nil
}
func (f *fakeReporter) Close() error { return nil }

func TestMulti(t *testing.T) {
	a, b := &fakeReporter{}, &fakeReporter{fail: true}
	m := Multi{a, b}

	err := m.Report(sample)
	if a.got != 1 || b.got != 1 {
		t.Errorf("ambos reporters deberían recibir el resultado: a=%d b=%d", a.got, b.got)
	}
	if err == nil {
		t.Error("el error de b debería propagarse")
	}
}

func TestStatsSummary(t *testing.T) {
	s := Stats{Processed: 209, Found: 4, Filtered: 205, Start: time.Now().Add(-2 * time.Second)}
	got := s.Summary()
	if !strings.Contains(got, "209 requests | 4 found | 205 filtered | 0 errors") {
		t.Errorf("resumen inesperado: %q", got)
	}
	if strings.Contains(got, "throttled") {
		t.Errorf("sin 429 no debería mencionar throttled: %q", got)
	}

	s.Throttled = 3
	if got := s.Summary(); !strings.Contains(got, "3 throttled (429)") {
		t.Errorf("resumen con 429 inesperado: %q", got)
	}
}

var critical = scanner.Result{
	Path: ".env", Status: 200, Size: 80, Words: 2, Lines: 2, ContentType: "text/plain",
	Severity: findings.Critical,
	Secrets: []secrets.Match{{ID: "database-url", Title: "Database URL with password",
		Severity: findings.Critical, Value: "post************/app"}},
}

func TestConsole_SeverityAndSecrets(t *testing.T) {
	var buf bytes.Buffer
	NewConsole(&buf, false).Report(critical)
	got := buf.String()
	for _, want := range []string{"/.env", "CRITICAL", "└─ [critical] Database URL with password: post************/app"} {
		if !strings.Contains(got, want) {
			t.Errorf("la salida no contiene %q:\n%s", want, got)
		}
	}
	// Un hallazgo info no muestra etiqueta de severidad.
	buf.Reset()
	NewConsole(&buf, false).Report(sample)
	if strings.Contains(buf.String(), "INFO") {
		t.Errorf("info no debería mostrarse: %q", buf.String())
	}
}

func TestJSON_SeverityAndSecrets(t *testing.T) {
	var buf bytes.Buffer
	j := NewJSON(&buf, "https://example.com")
	j.Report(critical)
	j.Close()
	for _, want := range []string{`"severity": "critical"`, `"id": "database-url"`, `"value": "post************/app"`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("el JSON no contiene %s:\n%s", want, buf.String())
		}
	}
}

func TestStatsSummary_Severities(t *testing.T) {
	s := Stats{Start: time.Now()}
	s.BySeverity[findings.Critical] = 1
	s.BySeverity[findings.Medium] = 2
	got := s.Summary()
	if !strings.Contains(got, "Findings: 1 critical, 2 medium") {
		t.Errorf("resumen inesperado:\n%s", got)
	}
}

func TestDisplayPath(t *testing.T) {
	if got := displayPath(scanner.Result{Path: "robots.txt"}); got != "/robots.txt" {
		t.Errorf("ruta normal: %q", got)
	}
	cloudURL := "https://mi-bucket.s3.amazonaws.com/?list-type=2&max-keys=5"
	if got := displayPath(scanner.Result{Path: cloudURL}); got != cloudURL {
		t.Errorf("recurso de la nube: %q", got)
	}
}
