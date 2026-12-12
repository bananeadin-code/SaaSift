package scanner

import (
	"strings"
	"testing"

	"github.com/bananeadin-code/saasift/internal/findings"
)

func TestDisclosures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		sev    findings.Severity
		detail string
	}{
		{"apache", 200, "<html><head><title>Index of /backups</title>", findings.Medium, "Directory listing"},
		{"python http.server", 200, "<title>Directory listing for /</title>", findings.Medium, "Directory listing"},
		{"node serve-index", 200, "<title>listing directory /ftp</title>", findings.Medium, "Directory listing"},
		{"listado con 403 no cuenta", 403, "<title>Index of /x</title>", findings.Info, ""},
		{"página de error de Express (formato real)", 500,
			`<ul id="stacktrace"><li> &nbsp; &nbsp;at /juice-shop/build/routes/angular.js:18:18</li>`,
			findings.Low, "stack trace"},
		{"node en Windows", 500, "    at Object.<anonymous> (C:\\app\\index.js:3:9)", findings.Low, "stack trace"},
		{"node stack trace", 500, "Error: Unexpected path\n    at next (/app/node_modules/express/lib/router/index.js:280:10)", findings.Low, "stack trace"},
		{"python traceback", 500, "Traceback (most recent call last):\n  File \"app.py\"", findings.Low, "stack trace"},
		{"java", 500, "java.lang.NullPointerException\n\tat org.springframework.web.Servlet.run(Servlet.java:42)", findings.Low, "stack trace"},
		{"php", 200, "<b>Fatal error</b>: Uncaught Error in <b>/var/www/index.php</b> on line <b>12</b>", findings.Low, "stack trace"},
		{"go", 500, "panic: boom\n\ngoroutine 1 [running]:\nmain.main()", findings.Low, "stack trace"},
		{"página normal", 200, "<title>Bienvenido</title><p>Index of products</p>", findings.Info, ""},
		{"error sin stack trace", 500, "<h1>Internal Server Error</h1>", findings.Info, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sev, details := disclosures(tt.status, []byte(tt.body))
			if sev != tt.sev {
				t.Errorf("severidad = %v, esperaba %v", sev, tt.sev)
			}
			joined := strings.Join(details, " | ")
			if tt.detail == "" && joined != "" || !strings.Contains(joined, tt.detail) {
				t.Errorf("detalles = %q, esperaba que mencionaran %q", joined, tt.detail)
			}
		})
	}
}
