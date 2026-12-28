package inventory

import (
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"1.2", "1.2.0", 0}, {"v1.2.3", "1.2.3", 0},
		{"1.2.10", "1.2.9", 1}, {"1.0.0-rc1", "1.0.0", -1}, {"1.0.0-alpha", "1.0.0-beta", -1},
		{"2.0", "10.0", -1}, {"1.2.3+build5", "1.2.3", 0}, {"4.17.21", "4.17.20", 1}, {"1.0.1", "1.0.0rc2", 1},
	} {
		if got := Compare(tc.a, tc.b); got != tc.want {
			t.Errorf("Compare(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestMatchPackages(t *testing.T) {
	s := NewSet([]Item{
		{Kind: "package", Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		{Kind: "package", Ecosystem: "PyPI", Name: "Django_Rest", Version: ""},
		{Kind: "package", Ecosystem: "npm", Name: "tar", Version: "6.2.1"},
	})
	if !s.Match(nil, nil, []Pkg{{Ecosystem: "npm", Name: "lodash", Introduced: "0", Fixed: "4.17.21"}}) {
		t.Error("lodash 4.17.20 is affected (< 4.17.21)")
	}
	if !s.Match(nil, nil, []Pkg{{Ecosystem: "PyPI", Name: "django-rest"}}) {
		t.Error("PyPI names are normalised; no version means match")
	}
	if s.Match(nil, nil, []Pkg{{Ecosystem: "npm", Name: "tar", Introduced: "0", Fixed: "6.2.1"}}) {
		t.Error("tar 6.2.1 is fixed")
	}
	if !s.Match(nil, nil, []Pkg{{Ecosystem: "npm", Name: "tar", Introduced: "6.0.0", Fixed: "≤6.2.1"}}) {
		t.Error("last_affected 6.2.1 includes 6.2.1")
	}
	if !s.Match(nil, nil, []Pkg{{Ecosystem: "npm", Name: "tar", Introduced: "0", Fixed: "abc123"}}) {
		t.Error("an incomparable range matches")
	}
	if s.Match(nil, nil, []Pkg{{Ecosystem: "PyPI", Name: "tar"}, {Ecosystem: "npm", Name: "tar-fs"}}) {
		t.Error("other ecosystem or package must not match")
	}
}

func TestMatchProducts(t *testing.T) {
	s := NewSet([]Item{{Kind: "product", Vendor: "Microsoft Corporation", Name: "Exchange"}, {Kind: "product", Name: "FortiOS"}})
	if !s.Match([]string{"microsoft"}, []string{"exchange_server"}, nil) {
		t.Error("Exchange should match exchange_server for vendor microsoft")
	}
	if s.Match([]string{"acme"}, []string{"exchange_server"}, nil) {
		t.Error("another vendor's exchange must not match")
	}
	if !s.Match([]string{"fortinet"}, []string{"FortiOS 7.4"}, nil) {
		t.Error("FortiOS without vendor matches any vendor")
	}
	if s.Match([]string{"fortinet"}, []string{"fortiproxy"}, nil) {
		t.Error("fortiproxy is not fortios")
	}
}

func TestMatchWholeVendor(t *testing.T) {
	s := NewSet([]Item{{Kind: "product", Vendor: "Jenkins", Name: AnyProduct}})
	if !s.Match([]string{"jenkins"}, []string{"git_plugin"}, nil) || !s.Match([]string{"JENKINS"}, nil, nil) {
		t.Error("a whole-vendor item matches any product of the vendor")
	}
	if s.Match([]string{"cloudbees"}, []string{"jenkins"}, nil) {
		t.Error("a whole-vendor item needs the vendor")
	}
	if got := (Item{Kind: "product", Vendor: "zabbix", Name: "*"}).Label(); got != "zabbix (all products)" {
		t.Error(got)
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		file, body string
		want       []string // labels
	}{
		{"bom.json", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
			{"type":"library","name":"core","group":"@angular","version":"17.0.1","purl":"pkg:npm/%40angular/core@17.0.1"},
			{"type":"library","name":"log4j-core","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
			{"type":"application","name":"nginx","cpe":"cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"},
			{"type":"library","name":"openssl","version":"3.0.2","purl":"pkg:deb/debian/openssl@3.0.2?arch=amd64","components":[{"type":"library","name":"x","purl":"pkg:pypi/Requests@2.0"}]}]}`,
			[]string{"npm:@angular/core", "Maven:org.apache.logging.log4j:log4j-core", "f5 nginx", "openssl", "PyPI:Requests"}},
		{"sbom.spdx.json", `{"spdxVersion":"SPDX-2.3","packages":[{"name":"tar","versionInfo":"6.1.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/tar@6.1.0"}]},{"name":"Thing","supplier":"Organization: Acme Inc"}]}`,
			[]string{"npm:tar", "Acme Inc Thing"}},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/a":{"version":"1.0.0"},"node_modules/b/node_modules/a":{"version":"2.0.0"},"node_modules/@s/c":{"version":"3.0.0"}}}`,
			[]string{"npm:a", "npm:@s/c"}},
		{"requirements.txt", "# c\nDjango==4.2.1\nrequests[socks]>=2.0 ; python_version>'3'\n-r other.txt\n", []string{"PyPI:Django", "PyPI:requests"}},
		{"go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.20.0 // indirect\n)\nrequire github.com/a/b v1.0.0\n", []string{"Go:golang.org/x/net", "Go:github.com/a/b"}},
		{"Cargo.lock", "[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\n\n[metadata]\n", []string{"crates.io:serde"}},
		{"Gemfile.lock", "GEM\n  specs:\n    rails (7.1.0)\n      actionpack (= 7.1.0)\n    nokogiri (1.15.4-x86_64-linux)\n", []string{"RubyGems:rails", "RubyGems:nokogiri"}},
		{"yarn.lock", "\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n\nleft-pad@^1.0.0:\n  version \"1.3.0\"\n", []string{"npm:@babel/core", "npm:left-pad"}},
		{"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.1"},"App.Core":{"type":"Project"}}}}`, []string{"NuGet:Newtonsoft.Json"}},
		{"list.csv", "Üretici;Ürün;Sürüm\nMicrosoft;Exchange Server;2019\nFortinet;FortiOS;7.2\n", []string{"Microsoft Exchange Server", "Fortinet FortiOS"}},
		{"list.txt", "Exchange Server\nnpm:tar\npkg:pypi/flask@2.0\ncpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*\nmicrosoft, sharepoint, 2019\n", []string{"Exchange Server", "npm:tar", "PyPI:flask", "fortinet fortios", "microsoft sharepoint"}},
	}
	for _, tc := range cases {
		items, format, err := Parse(tc.file, []byte(tc.body))
		if err != nil {
			t.Errorf("%s: %v", tc.file, err)
			continue
		}
		var got []string
		for _, it := range items {
			got = append(got, it.Label())
		}
		if strings.Join(sorted(got), "|") != strings.Join(sorted(tc.want), "|") {
			t.Errorf("%s (%s): got %q, want %q", tc.file, format, got, tc.want)
		}
	}
	items, _, _ := Parse("package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/b/node_modules/a":{"version":"2.0.0"}}}`))
	if len(items) != 1 || items[0].Version != "1.0.0, 2.0.0" {
		t.Errorf("versions are merged: %+v", items)
	}
	if _, _, err := Parse("x.json", []byte(`{"name":"app","dependencies":{}}`)); err == nil {
		t.Error("package.json is not an inventory format")
	}
}

func sorted(v []string) []string {
	out := append([]string(nil), v...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
