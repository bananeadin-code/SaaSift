package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bananeadin-code/saasift/internal/findings"
)

const validSecurityTxt = `# Security contact for Example
Contact: mailto:security@example.com
Contact: https://example.com/security
Expires: 2027-12-01T00:00:00.000Z
Policy: https://example.com/disclosure
`

func TestParseSecurityTxt(t *testing.T) {
	st := ParseSecurityTxt([]byte(validSecurityTxt))
	if len(st.Contacts) != 2 || st.Policy != "https://example.com/disclosure" {
		t.Errorf("campos inesperados: %+v", st)
	}
	if st.Expires.Format("2006-01-02") != "2027-12-01" {
		t.Errorf("Expires = %v", st.Expires)
	}
}

func TestSecurityTxtEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		body   string
		sev    findings.Severity
		detail string
	}{
		{"válido", validSecurityTxt, findings.Info, "valid until 2027-12-01"},
		{"vence pronto", "Contact: mailto:a@b.c\nExpires: 2026-12-20T00:00:00Z", findings.Info, "expires soon"},
		{"vencido", "Contact: mailto:a@b.c\nExpires: 2025-01-01T00:00:00Z", findings.Low, "EXPIRED on 2025-01-01"},
		{"sin Expires", "Contact: mailto:a@b.c", findings.Low, "no valid Expires"},
		{"sin Contact", "Expires: 2027-01-01T00:00:00Z", findings.Low, "no Contact"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := ParseSecurityTxt([]byte(tt.body)).Evaluate(".well-known/security.txt", now)
			if r.Severity != tt.sev || !strings.Contains(strings.Join(r.Details, " | "), tt.detail) {
				t.Errorf("severidad %v, detalles %v; esperaba %v con %q", r.Severity, r.Details, tt.sev, tt.detail)
			}
		})
	}
}

func TestCheckSecurityTxt(t *testing.T) {
	t.Run("en .well-known", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/security.txt" {
				fmt.Fprint(w, validSecurityTxt)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		r := CheckSecurityTxt(context.Background(), srv.Client(), srv.URL, "test")
		if r.Status != 200 || !strings.Contains(strings.Join(r.Details, " "), "mailto:security@example.com") {
			t.Errorf("resultado inesperado: %+v", r)
		}
	})

	t.Run("una SPA no cuenta como security.txt", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<!doctype html><html><body>Contact: nosotros</body></html>`)
		}))
		defer srv.Close()
		r := CheckSecurityTxt(context.Background(), srv.Client(), srv.URL, "test")
		if r.Status != 404 || !strings.Contains(r.Details[0], "No security.txt") {
			t.Errorf("una SPA no debería contar como security.txt: %+v", r)
		}
	})
}
