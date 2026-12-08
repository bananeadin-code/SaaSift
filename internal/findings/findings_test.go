package findings

import (
	"encoding/json"
	"testing"
)

func TestSeverityOrderAndString(t *testing.T) {
	if !(Critical > High && High > Medium && Medium > Low && Low > Info) {
		t.Error("el orden de las severidades es incorrecto")
	}
	if High.String() != "high" {
		t.Errorf("High.String() = %q", High.String())
	}
}

func TestSeverityJSON(t *testing.T) {
	b, err := json.Marshal(struct{ S Severity }{Critical})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"S":"critical"}` {
		t.Errorf("JSON = %s", b)
	}

	var back struct{ S Severity }
	if err := json.Unmarshal(b, &back); err != nil || back.S != Critical {
		t.Errorf("Unmarshal = %v, %v", back.S, err)
	}
}

func TestParse(t *testing.T) {
	if s, err := Parse("HIGH"); err != nil || s != High {
		t.Errorf("Parse(HIGH) = %v, %v", s, err)
	}
	if _, err := Parse("urgente"); err == nil {
		t.Error("esperaba error con un nombre inválido")
	}
}

func TestPathSeverity(t *testing.T) {
	tests := []struct {
		path   string
		status int
		want   Severity
	}{
		{".env", 200, High},
		{".env.production", 200, High},
		{".git/config", 200, High},
		{".aws/credentials", 200, High},
		{"backups/db.sql", 200, High},
		{"static/js/main.js.map", 200, Medium},
		{"swagger.json", 200, Medium},
		{"v3/api-docs", 200, Medium},
		{"admin", 200, Low},
		{"robots.txt", 200, Info},
		{"blog", 200, Info},
		{".env", 403, Info},
		{"admin", 401, Info},
		{".git/config", 301, Info},
	}
	for _, tt := range tests {
		if got := PathSeverity(tt.path, tt.status); got != tt.want {
			t.Errorf("PathSeverity(%q, %d) = %v, esperaba %v", tt.path, tt.status, got, tt.want)
		}
	}
}
