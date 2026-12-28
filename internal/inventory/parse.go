package inventory

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxFileBytes caps one uploaded file.
const MaxFileBytes = 8 << 20

// Formats lists what Parse reads, for the import page.
var Formats = []string{
	"CycloneDX JSON", "SPDX JSON", "package-lock.json", "yarn.lock", "packages.lock.json (NuGet)",
	"requirements.txt", "Pipfile.lock", "poetry.lock", "go.mod", "Cargo.lock", "composer.lock", "Gemfile.lock", "CSV / text list",
}

// Parse reads an inventory file. The format is chosen from the file name and
// content; it is returned with the items.
func Parse(filename string, data []byte) ([]Item, string, error) {
	if len(data) > MaxFileBytes {
		return nil, "", fmt.Errorf("file is larger than %d MB", MaxFileBytes>>20)
	}
	data = toUTF8(data)
	if !utf8.Valid(data) {
		return nil, "", errors.New("file is not text (for Excel files, save as CSV first)")
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(filename, "\\", "/")))
	trim := bytes.TrimSpace(data)
	var items []Item
	var format string
	var err error
	switch {
	case len(trim) > 0 && trim[0] == '{':
		items, format, err = parseJSON(base, trim)
	case base == "yarn.lock":
		items, format = parseYarn(data), "yarn.lock"
	case base == "go.mod" || bytes.HasPrefix(trim, []byte("module ")):
		items, format = parseGoMod(data), "go.mod"
	case base == "cargo.lock":
		items, format = parseTOMLPackages(data, "crates.io"), "Cargo.lock"
	case base == "poetry.lock":
		items, format = parseTOMLPackages(data, "PyPI"), "poetry.lock"
	case base == "gemfile.lock":
		items, format = parseGemfile(data), "Gemfile.lock"
	case strings.HasPrefix(base, "requirements") || strings.HasSuffix(base, ".in") || base == "constraints.txt":
		items, format = parseRequirements(data), "requirements.txt"
	default:
		items, err = parseCSV(data)
		format = "CSV / text list"
	}
	if err != nil {
		return nil, format, err
	}
	items = clean(items)
	if len(items) == 0 {
		return nil, format, fmt.Errorf("no software found in the file (read as %s)", format)
	}
	if len(items) > MaxItems {
		return nil, format, ErrLimit
	}
	return items, format, nil
}

// toUTF8 decodes UTF-16 text (Excel's "Unicode text") and drops a UTF-8 BOM.
func toUTF8(b []byte) []byte {
	if len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		le := b[0] == 0xff
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			if le {
				u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
			} else {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			}
		}
		return []byte(string(utf16.Decode(u)))
	}
	return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
}

// clean trims fields, drops invalid entries and merges duplicates.
func clean(items []Item) []Item {
	out := items[:0]
	for _, it := range items {
		it.Name = strings.TrimSpace(it.Name)
		it.Vendor = strings.TrimSpace(it.Vendor)
		it.Version = strings.TrimSpace(it.Version)
		if it.Name == "" || len(it.Name) > 200 || len(it.Vendor) > 200 || strings.ContainsAny(it.Name+it.Vendor, "\x00\n\r") {
			continue
		}
		if len(it.Version) > 100 {
			it.Version = ""
		}
		if it.Kind == "package" {
			if it.Ecosystem = Ecosystem(it.Ecosystem); it.Ecosystem == "" {
				continue
			}
			it.Vendor = ""
		} else {
			it.Kind, it.Ecosystem = "product", ""
		}
		out = append(out, it)
	}
	return Dedupe(out)
}

func pkg(eco, name, version string) Item {
	return Item{Kind: "package", Ecosystem: eco, Name: name, Version: version}
}

// --- package URLs and CPEs ---

var purlTypes = map[string]string{
	"npm": "npm", "pypi": "PyPI", "nuget": "NuGet", "maven": "Maven", "golang": "Go",
	"cargo": "crates.io", "gem": "RubyGems", "composer": "Packagist", "pub": "Pub", "hex": "Hex",
}

// FromPURL turns a package URL into an item: a package for a language
// ecosystem, otherwise a product named after the package.
func FromPURL(p string) (Item, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(p), "pkg:")
	if !ok {
		return Item{}, false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	version := ""
	if i := strings.LastIndex(rest, "@"); i > 0 && !strings.HasSuffix(rest[:i], "/") {
		version, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	typ, rest, ok := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	if !ok || rest == "" {
		return Item{}, false
	}
	parts := strings.Split(rest, "/")
	for i, s := range parts {
		parts[i], _ = url.PathUnescape(s)
	}
	name, ns := parts[len(parts)-1], strings.Join(parts[:len(parts)-1], "/")
	eco := purlTypes[strings.ToLower(typ)]
	switch {
	case eco == "Maven" && ns != "":
		name = ns + ":" + name
	case eco == "PyPI", eco == "crates.io", eco == "RubyGems", eco == "Pub", eco == "Hex", eco == "NuGet":
		// no namespace
	case eco != "" && ns != "":
		name = ns + "/" + name // npm scope, Go module path, composer vendor
	}
	if eco != "" {
		return pkg(eco, name, version), true
	}
	// OS and other packages: a product named after the package.
	return Item{Kind: "product", Name: name, Version: version}, true
}

// FromCPE turns a CPE 2.3 (or 2.2 URI) name into a product.
func FromCPE(c string) (Item, bool) {
	c = strings.TrimSpace(c)
	var f []string
	switch {
	case strings.HasPrefix(c, "cpe:2.3:"):
		f = splitCPE(c)
		if len(f) < 6 {
			return Item{}, false
		}
		f = f[3:6]
	case strings.HasPrefix(c, "cpe:/"):
		f = strings.Split(strings.TrimPrefix(c, "cpe:/"), ":")
		if len(f) < 3 {
			f = append(f, "")
		}
		f = f[1:]
		if len(f) < 3 {
			f = append(f, "")
		}
	default:
		return Item{}, false
	}
	vendor, product, version := unCPE(f[0]), unCPE(f[1]), unCPE(f[2])
	if product == "" || product == "*" || product == "-" {
		return Item{}, false
	}
	if vendor == "*" || vendor == "-" {
		vendor = ""
	}
	if version == "*" || version == "-" {
		version = ""
	}
	return Item{Kind: "product", Vendor: vendor, Name: product, Version: version}, true
}

func splitCPE(c string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(c); i++ {
		switch {
		case c[i] == '\\' && i+1 < len(c):
			b.WriteByte(c[i])
			b.WriteByte(c[i+1])
			i++
		case c[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(c[i])
		}
	}
	return append(out, b.String())
}

func unCPE(s string) string {
	s, _ = url.PathUnescape(s)
	return strings.ReplaceAll(s, "\\", "")
}

// --- JSON formats ---

func parseJSON(base string, data []byte) ([]Item, string, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, "", fmt.Errorf("invalid JSON: %v", err)
	}
	has := func(k string) bool { _, ok := probe[k]; return ok }
	switch {
	case has("bomFormat") || has("components") && has("specVersion"):
		return parseCycloneDX(data)
	case has("spdxVersion"):
		return parseSPDX(data)
	case has("lockfileVersion") || base == "package-lock.json" || base == "npm-shrinkwrap.json":
		return parseNPMLock(data)
	case has("_meta") && has("default"):
		return parsePipfileLock(data)
	case has("packages") && (has("content-hash") || base == "composer.lock"):
		return parseComposer(data)
	case base == "packages.lock.json" || has("dependencies") && has("version") && !has("name"):
		return parseNuGetLock(data)
	}
	return nil, "JSON", errors.New("unknown JSON file: expected CycloneDX, SPDX, package-lock.json, Pipfile.lock, composer.lock or packages.lock.json")
}

type cdxComponent struct {
	Type       string                `json:"type"`
	Group      string                `json:"group"`
	Name       string                `json:"name"`
	Version    string                `json:"version"`
	Publisher  string                `json:"publisher"`
	PURL       string                `json:"purl"`
	CPE        string                `json:"cpe"`
	Supplier   struct{ Name string } `json:"supplier"`
	Components []cdxComponent        `json:"components"`
}

func parseCycloneDX(data []byte) ([]Item, string, error) {
	var doc struct {
		Metadata struct {
			Component *cdxComponent `json:"component"`
		} `json:"metadata"`
		Components []cdxComponent `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, "CycloneDX JSON", fmt.Errorf("invalid CycloneDX: %v", err)
	}
	var out []Item
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			if it, ok := cdxItem(c); ok {
				out = append(out, it)
			}
			walk(c.Components)
		}
	}
	walk(doc.Components)
	return out, "CycloneDX JSON", nil
}

func cdxItem(c cdxComponent) (Item, bool) {
	switch c.Type {
	case "file", "data", "machine-learning-model":
		return Item{}, false
	}
	if it, ok := FromPURL(c.PURL); ok && it.Kind == "package" {
		return withVersion(it, c.Version), true
	}
	if it, ok := FromCPE(c.CPE); ok {
		return withVersion(it, c.Version), true
	}
	if c.Name == "" {
		return Item{}, false
	}
	vendor := c.Publisher
	if vendor == "" {
		vendor = c.Supplier.Name
	}
	return Item{Kind: "product", Vendor: vendor, Name: c.Name, Version: c.Version}, true
}

func withVersion(it Item, v string) Item {
	if it.Version == "" {
		it.Version = v
	}
	return it
}

func parseSPDX(data []byte) ([]Item, string, error) {
	var doc struct {
		Packages []struct {
			Name         string `json:"name"`
			Version      string `json:"versionInfo"`
			Supplier     string `json:"supplier"`
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, "SPDX JSON", fmt.Errorf("invalid SPDX: %v", err)
	}
	var out []Item
	for _, p := range doc.Packages {
		var purl, cpe string
		for _, r := range p.ExternalRefs {
			switch strings.ToLower(r.Type) {
			case "purl":
				purl = r.Locator
			case "cpe23type", "cpe22type":
				if cpe == "" {
					cpe = r.Locator
				}
			}
		}
		if it, ok := FromPURL(purl); ok && it.Kind == "package" {
			out = append(out, withVersion(it, p.Version))
		} else if it, ok := FromCPE(cpe); ok {
			out = append(out, withVersion(it, p.Version))
		} else if p.Name != "" {
			vendor := p.Supplier
			if _, v, ok := strings.Cut(vendor, ":"); ok {
				vendor = v // "Organization: Acme"
			}
			if strings.EqualFold(strings.TrimSpace(vendor), "NOASSERTION") {
				vendor = ""
			}
			out = append(out, Item{Kind: "product", Vendor: vendor, Name: p.Name, Version: p.Version})
		}
	}
	return out, "SPDX JSON", nil
}

func parseNPMLock(data []byte) ([]Item, string, error) {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, "package-lock.json", fmt.Errorf("invalid package-lock.json: %v", err)
	}
	var out []Item
	for p, v := range doc.Packages {
		i := strings.LastIndex(p, "node_modules/")
		if i < 0 || v.Link {
			continue // the root project or a workspace link
		}
		name := p[i+len("node_modules/"):]
		if v.Name != "" {
			name = v.Name
		}
		out = append(out, pkg("npm", name, v.Version))
	}
	if len(doc.Packages) == 0 {
		var walk func(map[string]json.RawMessage)
		walk = func(deps map[string]json.RawMessage) {
			for name, raw := range deps {
				var d struct {
					Version      string                     `json:"version"`
					Dependencies map[string]json.RawMessage `json:"dependencies"`
				}
				if json.Unmarshal(raw, &d) == nil {
					out = append(out, pkg("npm", name, d.Version))
					walk(d.Dependencies)
				}
			}
		}
		walk(doc.Dependencies)
	}
	return out, "package-lock.json", nil
}

func parsePipfileLock(data []byte) ([]Item, string, error) {
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(data, &doc)
	var out []Item
	for _, section := range []string{"default", "develop"} {
		var deps map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(doc[section], &deps) == nil {
			for name, d := range deps {
				out = append(out, pkg("PyPI", name, strings.TrimLeft(d.Version, "=")))
			}
		}
	}
	return out, "Pipfile.lock", nil
}

func parseComposer(data []byte) ([]Item, string, error) {
	var doc struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, "composer.lock", fmt.Errorf("invalid composer.lock: %v", err)
	}
	var out []Item
	for _, p := range append(doc.Packages, doc.PackagesDev...) {
		out = append(out, pkg("Packagist", p.Name, strings.TrimPrefix(p.Version, "v")))
	}
	return out, "composer.lock", nil
}

func parseNuGetLock(data []byte) ([]Item, string, error) {
	var doc struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, "packages.lock.json", fmt.Errorf("invalid packages.lock.json: %v", err)
	}
	var out []Item
	for _, deps := range doc.Dependencies {
		for name, d := range deps {
			if strings.EqualFold(d.Type, "Project") {
				continue
			}
			out = append(out, pkg("NuGet", name, d.Resolved))
		}
	}
	return out, "packages.lock.json (NuGet)", nil
}

// --- text formats ---

func lines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

var reqName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(===?|~=|>=|<=|!=|>|<)\s*([^\s,;#]+))?`)

func parseRequirements(data []byte) []Item {
	var out []Item
	for _, l := range lines(data) {
		l = strings.TrimSpace(l)
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		if l == "" || l[0] == '#' || l[0] == '-' || strings.Contains(l, "://") {
			continue
		}
		m := reqName.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		version := ""
		if m[2] == "==" || m[2] == "===" {
			version = m[3]
		}
		out = append(out, pkg("PyPI", m[1], version))
	}
	return out
}

func parseGoMod(data []byte) []Item {
	var out []Item
	block := false
	for _, l := range lines(data) {
		l = strings.TrimSpace(l)
		if i := strings.Index(l, "//"); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		switch {
		case l == "require (":
			block = true
			continue
		case block && l == ")":
			block = false
			continue
		case strings.HasPrefix(l, "require "):
			l = strings.TrimSpace(strings.TrimPrefix(l, "require "))
		case !block:
			continue
		}
		if f := strings.Fields(l); len(f) >= 2 {
			out = append(out, pkg("Go", f[0], f[1]))
		}
	}
	return out
}

// parseTOMLPackages reads the [[package]] tables of Cargo.lock and poetry.lock.
func parseTOMLPackages(data []byte, eco string) []Item {
	var out []Item
	var cur *Item
	flush := func() {
		if cur != nil && cur.Name != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, l := range lines(data) {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			flush()
			if l == "[[package]]" {
				cur = &Item{Kind: "package", Ecosystem: eco}
			}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "name":
			cur.Name = v
		case "version":
			cur.Version = v
		}
	}
	flush()
	return out
}

var gemLine = regexp.MustCompile(`^    ([A-Za-z0-9._-]+) \(([^)\s]+)\)$`)

func parseGemfile(data []byte) []Item {
	var out []Item
	for _, l := range lines(data) {
		if m := gemLine.FindStringSubmatch(l); m != nil {
			v, _, _ := strings.Cut(m[2], "-") // "1.15.4-x86_64-linux"
			out = append(out, pkg("RubyGems", m[1], v))
		}
	}
	return out
}

// parseYarn reads yarn.lock v1 and berry: a header line of specs, then an
// indented version line.
func parseYarn(data []byte) []Item {
	var out []Item
	name := ""
	for _, l := range lines(data) {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if l[0] != ' ' && strings.HasSuffix(l, ":") {
			spec := strings.TrimSpace(strings.Split(strings.TrimSuffix(l, ":"), ",")[0])
			spec = strings.Trim(spec, `"`)
			name = ""
			if i := strings.LastIndex(spec, "@"); i > 0 {
				name = spec[:i]
			}
			continue
		}
		t := strings.TrimSpace(l)
		if name != "" && (strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:")) {
			v := strings.Trim(strings.TrimSpace(t[len("version"):]), `:" `)
			out = append(out, pkg("npm", name, v))
			name = ""
		}
	}
	return out
}

// --- CSV / plain list ---

var headerNames = map[string][]string{
	"vendor":    {"vendor", "publisher", "manufacturer", "supplier", "company", "üretici", "uretici", "yayıncı", "firma"},
	"name":      {"product", "name", "software", "application", "app", "title", "package", "component", "ürün", "urun", "yazılım", "yazilim", "uygulama", "ad"},
	"version":   {"version", "ver", "sürüm", "surum", "versiyon"},
	"ecosystem": {"ecosystem", "type", "platform", "ekosistem"},
}

// parseCSV reads a list: a header naming its columns (vendor, product,
// version, ecosystem — Turkish names work too), or no header and the columns
// product | vendor,product | vendor,product,version. A cell may also be a
// package URL, a CPE or "ecosystem:package".
func parseCSV(data []byte) ([]Item, error) {
	first, _, _ := bytes.Cut(data, []byte("\n"))
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	r.Comment = '#'
	switch {
	case bytes.Count(first, []byte("\t")) > 0:
		r.Comma = '\t'
	case bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")):
		r.Comma = ';'
	}
	var out []Item
	col := map[string]int{}
	row := 0
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("CSV line %d: %v", row+1, err)
		}
		row++
		if row == 1 {
			if c := headerColumns(rec); c != nil {
				col = c
				continue
			}
		}
		get := func(k string) string {
			if i, ok := col[k]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		var vendor, name, version, eco string
		if len(col) > 0 {
			vendor, name, version, eco = get("vendor"), get("name"), get("version"), get("ecosystem")
		} else {
			var f []string
			for _, x := range rec {
				if x = strings.TrimSpace(x); x != "" {
					f = append(f, x)
				}
			}
			switch len(f) {
			case 0:
				continue
			case 1:
				name = f[0]
			case 2:
				vendor, name = f[0], f[1]
			default:
				vendor, name, version = f[0], f[1], f[2]
			}
		}
		if it, ok := cellItem(vendor, name, version, eco); ok {
			out = append(out, it)
		}
	}
	return out, nil
}

func headerColumns(rec []string) map[string]int {
	col := map[string]int{}
	for i, h := range rec {
		h = strings.ToLower(strings.TrimSpace(h))
		for k, names := range headerNames {
			if _, done := col[k]; done {
				continue
			}
			for _, n := range names {
				if h == n || strings.HasPrefix(h, n+" ") || strings.HasPrefix(h, n+"_") {
					col[k] = i
					break
				}
			}
		}
	}
	if _, ok := col["name"]; !ok {
		return nil
	}
	return col
}

// cellItem reads one list entry; the name may itself be a package URL, CPE
// or "ecosystem:package".
func cellItem(vendor, name, version, eco string) (Item, bool) {
	if name == "" {
		return Item{}, false
	}
	if it, ok := FromPURL(name); ok {
		return withVersion(it, version), true
	}
	if it, ok := FromCPE(name); ok {
		return withVersion(it, version), true
	}
	if e := Ecosystem(eco); e != "" {
		return pkg(e, name, version), true
	}
	if p, n, ok := strings.Cut(name, ":"); ok && Ecosystem(p) != "" && n != "" {
		return pkg(Ecosystem(p), n, version), true
	}
	return Item{Kind: "product", Vendor: vendor, Name: name, Version: version}, true
}
