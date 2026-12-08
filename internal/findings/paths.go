package findings

import (
	"path"
	"strings"
)

type pathRule struct {
	severity Severity
	patterns []string
}

var pathRules = []pathRule{
	{High, []string{
		".env", ".env.*", ".git/*", ".svn/*", ".hg/*", ".aws/*",
		"credentials", "credentials.*", "secrets.*", ".htpasswd", ".npmrc",
		"id_rsa", "id_dsa", "*.pem", "*.key",
		"*.sql", "*.sqlite", "*.db", "*.bak", "*.old", "*.zip", "*.tar", "*.tar.gz", "*.tgz",
		"*.log", "web.config", "docker-compose.yml", "docker-compose.yaml",
		"actuator/env", "actuator/heapdump", "heapdump", "phpinfo.php", "info.php",
	}},
	{Medium, []string{
		"*.map", "swagger", "swagger.*", "swagger-ui*", "openapi.*", "api-docs",
		"*/api-docs", "graphql", "graphiql", "*/graphql", "actuator", "actuator/*",
		"server-status", "server-info", "debug", "metrics", "prometheus",
		".DS_Store", "config.json", "config.js", "config.yml", "config.yaml",
		"settings.json", "appsettings*.json", "package.json", "composer.json",
		"backup", "backups", "dump",
	}},
	{Low, []string{
		"admin", "administrator", "dashboard", "panel", "console", "backoffice",
		"manage", "management", "cms", "staff", "internal", "phpmyadmin",
		"adminer.php", "wp-admin", "wp-login.php", "staging", "dev", "test", "beta",
	}},
}

func PathSeverity(p string, status int) Severity {
	if status < 200 || status >= 300 {
		return Info
	}
	p = strings.ToLower(strings.Trim(p, "/"))
	base := path.Base(p)
	for _, rule := range pathRules {
		for _, pattern := range rule.patterns {

			if ok, _ := path.Match(pattern, p); ok {
				return rule.severity
			}
			if ok, _ := path.Match(pattern, base); ok {
				return rule.severity
			}
		}
	}
	return Info
}
