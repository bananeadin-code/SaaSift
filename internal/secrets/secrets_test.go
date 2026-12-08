package secrets

import (
	"strings"
	"testing"

	"github.com/bananeadin-code/saasift/internal/findings"
)


var (
	fakeAWSKey    = "AKIA" + "IOSFODNN7EXAMPLE"
	fakeAWSSecret = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
	fakeStripe    = "sk_" + "live_" + strings.Repeat("a1B2", 7)
	fakeGitHub    = "ghp" + "_" + strings.Repeat("x9", 18)
	fakeJWT       = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".abcDEF123456ghiJKL"
	fakeDBURL     = "postgres" + "://admin:" + "SuperSecreta123" + "@db.internal:5432/app"
)

func TestScan_Finds(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		wantID string
		sev    findings.Severity
	}{
		{"aws key en JS", `const k="` + fakeAWSKey + `";`, "aws-access-key", findings.Critical},
		{"aws secret con contexto", "aws_secret_access_key = " + fakeAWSSecret, "aws-secret-key", findings.Critical},
		{"stripe live", "STRIPE=" + fakeStripe, "stripe-secret", findings.Critical},
		{"github token", "token: " + fakeGitHub, "github-token", findings.Critical},
		{"url de base de datos", "DATABASE_URL=" + fakeDBURL, "database-url", findings.Critical},
		{"llave privada", "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIE...", "private-key", findings.Critical},
		{"jwt", "Authorization: Bearer " + fakeJWT, "jwt", findings.Medium},
		{"formato .env", "APP_NAME=demo\nJWT_SECRET=" + "abcdef123456\n", "env-secret", findings.High},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Scan([]byte(tt.body))
			for _, m := range got {
				if m.ID == tt.wantID {
					if m.Severity != tt.sev {
						t.Errorf("severidad = %v, esperaba %v", m.Severity, tt.sev)
					}
					return
				}
			}
			t.Errorf("no encontró %q en %q (encontró: %+v)", tt.wantID, tt.body, got)
		})
	}
}

func TestScan_NoFalsePositives(t *testing.T) {
	clean := []string{
		"<html><body>Bienvenido a nuestra plataforma</body></html>",
		"pk_live_" + strings.Repeat("a", 24),
		"sk_test_" + strings.Repeat("a", 24),
		"const password = document.getElementById('p')",
	}
	for _, body := range clean {
		if got := Scan([]byte(body)); len(got) > 0 {
			t.Errorf("falso positivo en %q: %+v", body, got)
		}
	}
}

func TestScan_NeverLeaksTheSecret(t *testing.T) {
	body := "AWS_KEY=" + fakeAWSKey + "\nDATABASE_URL=" + fakeDBURL
	for _, m := range Scan([]byte(body)) {
		if strings.Contains(m.Value, fakeAWSKey) || strings.Contains(m.Value, "SuperSecreta123") {
			t.Errorf("%s: el valor no está enmascarado: %q", m.ID, m.Value)
		}
	}
}

func TestScan_Dedupes(t *testing.T) {
	body := fakeAWSKey + " " + fakeAWSKey + " " + fakeAWSKey
	if got := Scan([]byte(body)); len(got) != 1 {
		t.Errorf("esperaba 1 coincidencia, obtuve %d", len(got))
	}
}

func TestMask(t *testing.T) {
	tests := map[string]string{
		fakeAWSKey:           "AKIA************MPLE",
		"corto":              "*****",
		"1234567890":         "**********",
		"contraseña-ñandú-ü": "cont**********dú-ü",
	}
	for in, want := range tests {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, esperaba %q", in, got, want)
		}
	}
}
