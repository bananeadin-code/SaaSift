package cloud

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bananeadin-code/saasift/internal/findings"
)

func TestParseHost(t *testing.T) {
	tests := []struct {
		host     string
		provider string
		name     string
	}{
		{"mi-bucket.s3.amazonaws.com", S3, "mi-bucket"},
		{"mi-bucket.s3.us-east-1.amazonaws.com", S3, "mi-bucket"},
		{"mi-bucket.s3-website-us-east-1.amazonaws.com", S3, "mi-bucket"},
		{"assets.mi-app.com.s3.amazonaws.com", S3, "assets.mi-app.com"},
		{"fotos.storage.googleapis.com", GCS, "fotos"},
		{"mi-proyecto.firebaseio.com", Firebase, "mi-proyecto"},
		{"mi-proyecto-default-rtdb.us-central1.firebasedatabase.app", Firebase, "mi-proyecto-default-rtdb"},
	}
	for _, tt := range tests {
		a, ok := ParseHost(tt.host)
		if !ok || a.Provider != tt.provider || a.Name != tt.name {
			t.Errorf("ParseHost(%q) = %+v, %v; esperaba %s %q", tt.host, a, ok, tt.provider, tt.name)
		}
	}

	for _, h := range []string{"s3.amazonaws.com", "s3.us-east-1.amazonaws.com",
		"cognito-idp.us-east-1.amazonaws.com", "api.renbotia.com", "www.googleapis.com"} {
		if a, ok := ParseHost(h); ok {
			t.Errorf("ParseHost(%q) no debería reconocerse: %+v", h, a)
		}
	}
}

func TestCollect(t *testing.T) {
	got := Collect(
		[]string{"mi-bucket.s3.amazonaws.com", "api.renbotia.com", "mi-bucket.s3.us-east-1.amazonaws.com"},
		[]string{"s3://mi-bucket", "gs://fotos", "otro"},
	)
	want := []string{"s3://mi-bucket", "gs://fotos", "s3://otro"}
	if len(got) != len(want) {
		t.Fatalf("Collect = %v, esperaba %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("Collect[%d] = %s, esperaba %s", i, got[i], want[i])
		}
	}
}

// fakeCloud imita las respuestas reales de S3 y de Firebase

func fakeCloud(t *testing.T) *Checker {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		xmlError := func(code string, status int) {
			w.WriteHeader(status)
			fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>%s</Code><Message>x</Message></Error>`, code)
		}
		switch r.URL.Path {
		case "/s3/abierto":
			fmt.Fprint(w, `<?xml version="1.0"?><ListBucketResult><Name>abierto</Name>
<IsTruncated>true</IsTruncated>
<Contents><Key>backups/db-2026.sql.gz</Key></Contents>
<Contents><Key>invoices/cliente-001.pdf</Key></Contents></ListBucketResult>`)
		case "/s3/privado":
			xmlError("AccessDenied", 403)
		case "/s3/borrado":
			xmlError("NoSuchBucket", 404)
		case "/fb/publica/.json":
			fmt.Fprint(w, `{"users":true,"orders":true}`)
		case "/fb/vacia/.json":
			fmt.Fprint(w, "null")
		case "/fb/cerrada/.json":
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"Permission denied"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c := NewChecker(srv.Client(), "test")
	c.URLFor = func(a Asset) string {
		if a.Provider == Firebase {
			return srv.URL + "/fb/" + a.Name + "/.json"
		}
		return srv.URL + "/s3/" + a.Name
	}
	return c
}

func TestCheck(t *testing.T) {
	c := fakeCloud(t)
	tests := []struct {
		asset    Asset
		severity findings.Severity
		detail   string
	}{
		{Asset{Provider: S3, Name: "abierto"}, findings.High, "PUBLIC LISTING"},
		{Asset{Provider: S3, Name: "privado"}, findings.Info, "listing is private"},
		{Asset{Provider: S3, Name: "borrado"}, findings.High, "Possible takeover"},
		{Asset{Provider: Firebase, Name: "publica", Host: "publica.firebaseio.com"}, findings.High, "Top-level keys: orders, users"},
		{Asset{Provider: Firebase, Name: "vacia", Host: "vacia.firebaseio.com"}, findings.Medium, "PUBLIC READ"},
		{Asset{Provider: Firebase, Name: "cerrada", Host: "cerrada.firebaseio.com"}, findings.Info, "deny public read"},
	}
	for _, tt := range tests {
		t.Run(tt.asset.Name, func(t *testing.T) {
			r := c.Check(context.Background(), tt.asset)
			details := strings.Join(r.Details, " | ")
			if r.Severity != tt.severity {
				t.Errorf("severidad = %v, esperaba %v (%s)", r.Severity, tt.severity, details)
			}
			if !strings.Contains(details, tt.detail) {
				t.Errorf("los detalles no mencionan %q: %s", tt.detail, details)
			}
			if r.Source != "cloud" {
				t.Errorf("Source = %q, esperaba cloud", r.Source)
			}
		})
	}
}

func TestCheck_ListingShowsOnlyASample(t *testing.T) {
	c := fakeCloud(t)
	r := c.Check(context.Background(), Asset{Provider: S3, Name: "abierto"})
	details := strings.Join(r.Details, " | ")
	if !strings.Contains(details, "backups/db-2026.sql.gz") || !strings.HasSuffix(details, "...") {
		t.Errorf("debería mostrar una muestra y '...' porque el listado está truncado: %s", details)
	}
}

func TestDefaultURL(t *testing.T) {
	tests := map[Asset]string{
		{Provider: S3, Name: "mi-bucket"}:              "https://mi-bucket.s3.amazonaws.com/?list-type=2&max-keys=5",
		{Provider: S3, Name: "assets.app.com"}:         "https://s3.amazonaws.com/assets.app.com/?list-type=2&max-keys=5",
		{Provider: GCS, Name: "fotos"}:                 "https://storage.googleapis.com/fotos?max-keys=5",
		{Provider: Firebase, Host: "p.firebaseio.com"}: "https://p.firebaseio.com/.json?shallow=true",
	}
	for a, want := range tests {
		if got := defaultURL(a); got != want {
			t.Errorf("defaultURL(%+v) = %q, esperaba %q", a, got, want)
		}
	}
}
