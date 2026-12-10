package scanner

import (
	"bytes"
	"net/http"
	"strings"
)

type wafSignature struct {
	name  string
	match func(h http.Header, body []byte) bool
}

func containsAll(body []byte, phrases ...string) bool {
	lower := bytes.ToLower(body)
	for _, p := range phrases {
		if !bytes.Contains(lower, []byte(p)) {
			return false
		}
	}
	return true
}

var wafSignatures = []wafSignature{
	{"AWS CloudFront/WAF", func(h http.Header, b []byte) bool {
		return containsAll(b, "the request could not be satisfied", "cloudfront")
	}},
	{"Cloudflare", func(h http.Header, b []byte) bool {
		return h.Get("Cf-Mitigated") != "" ||
			containsAll(b, "cloudflare", "ray id") ||
			containsAll(b, "attention required! | cloudflare")
	}},
	{"Akamai", func(h http.Header, b []byte) bool {
		return strings.Contains(h.Get("Server"), "AkamaiGHost") && containsAll(b, "access denied", "reference #")
	}},
	{"Imperva/Incapsula", func(h http.Header, b []byte) bool {
		return containsAll(b, "incapsula incident id") || containsAll(b, "_incapsula_resource")
	}},
	{"Sucuri", func(h http.Header, b []byte) bool {
		return containsAll(b, "sucuri website firewall")
	}},
	{"ModSecurity", func(h http.Header, b []byte) bool {
		return containsAll(b, "mod_security") || containsAll(b, "modsecurity")
	}},
}

func detectWAF(status int, h http.Header, body []byte) string {
	if status < 400 {
		return ""
	}
	for _, sig := range wafSignatures {
		if sig.match(h, body) {
			return sig.name
		}
	}
	return ""
}
