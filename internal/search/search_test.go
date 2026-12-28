package search

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Query
	}{
		{"", Query{}},
		{"   ", Query{}},
		{"log4j", Query{Terms: []string{"log4j"}}},
		{`"remote code execution" apache`, Query{Terms: []string{"remote code execution", "apache"}}},
		{"vendor:Microsoft product:\"Exchange Server\"", Query{Vendors: []string{"microsoft"}, Products: []string{"exchange_server"}}},
		{"cwe:CWE-79 cwe:89 cwe:abc", Query{CWEs: []string{"CWE-79", "CWE-89"}, Terms: []string{"cwe:abc"}}},
		{"year:2024 year:24 year:99999", Query{Years: []int{2024}, Terms: []string{"year:24", "year:99999"}}},
		{"cvss:>=9 epss:>0.5 score:<=70 cvss:9.8", Query{CVSS: []Cmp{{">=", 9}, {"=", 9.8}}, EPSS: []Cmp{{">", 0.5}}, Score: []Cmp{{"<=", 70}}}},
		{"epss:>50% epss:<=2.5%", Query{EPSS: []Cmp{{">", 0.5}, {"<=", 0.025}}}},
		{"epss:>150% cvss:>5%", Query{Terms: []string{"epss:>150%", "cvss:>5%"}}},
		{"cvss:>=11 epss:2 score:-1 cvss:>=x cvss:NaN", Query{Terms: []string{"cvss:>=11", "epss:2", "score:-1", "cvss:>=x", "cvss:NaN"}}},
		{"kev:true itw:yes exploit:1 poc:false nuclei:no patch:0 exp:TRUE", Query{Flags: map[string]bool{"kev": true, "itw": true, "exploit": true, "poc": false, "nuclei": false, "patch": false, "exp": true}}},
		{"kev:maybe", Query{Terms: []string{"kev:maybe"}}},
		{"package:npm/lodash pkg:github.com/gin-gonic/gin package:PYPI/django", Query{Packages: []Package{{"npm", "lodash"}, {"", "github.com/gin-gonic/gin"}, {"PyPI", "django"}}}},
		{"package:npm/@babel/core package:maven/org.apache:log4j", Query{Packages: []Package{{"npm", "@babel/core"}, {"Maven", "org.apache:log4j"}}}},
		{"package:../etc/passwd package:npm/a//b", Query{Terms: []string{"package:../etc/passwd", "package:npm/a//b"}}},
		{"foo:bar http://x", Query{Terms: []string{"foo:bar", "http://x"}}},
		{"vendor: vendor:<script>", Query{Terms: []string{"vendor:", "vendor:<script>"}}},
		{`"unterminated phrase`, Query{Terms: []string{"unterminated phrase"}}},
		{`vendor:"unterminated`, Query{Vendors: []string{"unterminated"}}},
		{`""  :x a"b`, Query{Terms: []string{":x", "a", "b"}}},
		{"CVE-2024-3400", Query{Terms: []string{"CVE-2024-3400"}}},
	} {
		got := Parse(tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q)\n got %#v\nwant %#v", tc.in, got, tc.want)
		}
	}
}

func TestParseLimits(t *testing.T) {
	q := Parse(strings.Repeat("a ", 100))
	if len(q.Terms) != MaxTokens {
		t.Fatalf("tokens=%d", len(q.Terms))
	}
	q = Parse(strings.Repeat("é", 1000))
	if len(q.Terms) != 1 || len(q.Terms[0]) > MaxLen {
		t.Fatalf("long input: %d", len(q.Terms[0]))
	}
	if !Parse("").Empty() || Parse("kev:true").Empty() {
		t.Fatal("Empty")
	}
}

func TestValidNames(t *testing.T) {
	for s, want := range map[string]bool{"microsoft": true, "http_server": true, "f5": true, "..": false, ".": false, "a/b": false, "a b": false, "<x>": false, "": false, strings.Repeat("a", 101): false} {
		if ValidName(s) != want {
			t.Errorf("ValidName(%q) != %v", s, want)
		}
	}
	for s, want := range map[string]bool{"lodash": true, "@babel/core": true, "github.com/a/b": true, "a/../b": false, "/a": false, "a/": false, "a//b": false, "a b": false} {
		if ValidPackage(s) != want {
			t.Errorf("ValidPackage(%q) != %v", s, want)
		}
	}
	if NormName("  Apache HTTP Server ") != "apache_http_server" {
		t.Fatal(NormName("  Apache HTTP Server "))
	}
}
