package inventory

import (
	"slices"
	"strings"

	"dune/internal/search"
)

// Pkg is one affected range of a package, as stored in the affected table.
type Pkg struct {
	Ecosystem, Name, Introduced, Fixed string
}

// Set is an inventory compiled for matching.
type Set struct {
	pkgs     map[string][]string // PackageKey → versions (may be empty)
	products []product
}

type product struct {
	label, vendor, name, full string // vendor/name/full are search.NameKey forms
	any                       bool   // every product of vendor
}

func NewSet(items []Item) *Set {
	s := &Set{pkgs: map[string][]string{}}
	for _, it := range items {
		if it.Kind == "package" {
			k := PackageKey(it.Ecosystem, it.Name)
			s.pkgs[k] = append(s.pkgs[k], splitVersions(it.Version)...)
			continue
		}
		if it.Name == AnyProduct {
			if v := search.NameKey(search.BareVendor(it.Vendor)); v != "" {
				s.products = append(s.products, product{label: it.Label(), vendor: v, any: true})
			}
			continue
		}
		p := product{label: it.Label(), name: search.NameKey(it.Name)}
		if p.name == "" {
			continue
		}
		if it.Vendor != "" {
			p.vendor = search.NameKey(search.BareVendor(it.Vendor))
			p.full = search.NameKey(it.Vendor + " " + it.Name)
		}
		s.products = append(s.products, p)
	}
	return s
}

func (s *Set) Empty() bool { return s == nil || len(s.pkgs)+len(s.products) == 0 }

// Match reports whether a CVE with these vendors, products and affected
// package ranges touches the inventory.
func (s *Set) Match(vendors, products []string, pkgs []Pkg) bool {
	return len(s.Hits(vendors, products, pkgs, 1)) > 0
}

// Hits returns up to limit inventory entries the CVE touches.
//
// A package matches by ecosystem and name; when the inventory knows its
// version and every affected range of the package can be compared, versions
// outside all ranges do not match. A product matches when its name equals the
// leading words of a CVE product (search.ProductKeys) and, if the item has a
// vendor, that vendor is one of the CVE's (or vendor and name together match).
func (s *Set) Hits(vendors, products []string, pkgs []Pkg, limit int) []string {
	if s.Empty() {
		return nil
	}
	var out []string
	byPkg := map[string][]Pkg{}
	var order []string
	for _, p := range pkgs {
		k := PackageKey(p.Ecosystem, p.Name)
		if _, ok := byPkg[k]; !ok {
			order = append(order, k)
		}
		byPkg[k] = append(byPkg[k], p)
	}
	for _, k := range order {
		versions, ok := s.pkgs[k]
		if !ok || !anyAffected(versions, byPkg[k]) {
			continue
		}
		p := byPkg[k][0]
		out = append(out, Ecosystem(p.Ecosystem)+":"+p.Name)
		if len(out) >= limit {
			return out
		}
	}
	if len(s.products) == 0 || len(products)+len(vendors) == 0 {
		return out
	}
	keys := search.ProductKeys(vendors, products)
	vk := map[string]bool{}
	for _, v := range vendors {
		vk[search.NameKey(v)] = true
		vk[search.NameKey(search.BareVendor(v))] = true
	}
	for _, p := range s.products {
		if p.any {
			if vk[p.vendor] {
				out = append(out, p.label)
				if len(out) >= limit {
					return out
				}
			}
			continue
		}
		hit := keys[p.name] && (p.vendor == "" || vk[p.vendor] || len(vendors) == 0)
		if !hit && p.full != "" {
			hit = keys[p.full]
		}
		if hit {
			if slices.Contains(out, p.label) {
				continue
			}
			out = append(out, p.label)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// anyAffected reports whether any inventory version lies in a range. It
// errs towards a match: no version, or a range it cannot compare, matches.
func anyAffected(versions []string, ranges []Pkg) bool {
	if len(versions) == 0 {
		return true
	}
	for _, v := range versions {
		if !Comparable(v) {
			return true
		}
		for _, r := range ranges {
			if inRange(v, r) {
				return true
			}
		}
	}
	return false
}

func inRange(v string, r Pkg) bool {
	in := strings.TrimSpace(r.Introduced)
	fx := strings.TrimSpace(r.Fixed)
	if in != "" && in != "0" {
		if !Comparable(in) {
			return true
		}
		if Compare(v, in) < 0 {
			return false
		}
	}
	if fx == "" {
		return true
	}
	if last, ok := strings.CutPrefix(fx, "≤"); ok {
		if !Comparable(last) {
			return true
		}
		return Compare(v, last) <= 0
	}
	if !Comparable(fx) {
		return true
	}
	return Compare(v, fx) < 0
}

// PackageKeys lists the keys (PackageKey) of the inventory's packages.
func (s *Set) PackageKeys() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.pkgs))
	for k := range s.pkgs {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Malicious reports whether a malicious-package record touches the inventory:
// the package is listed and all its versions are bad, or one of the known
// versions is, or the inventory does not know which version is used.
// certain is false in that last case.
func (s *Set) Malicious(key string, whole bool, bad []string) (hit, certain bool) {
	if s == nil {
		return false, false
	}
	versions, ok := s.pkgs[key]
	if !ok {
		return false, false
	}
	if whole {
		return true, true
	}
	if len(versions) == 0 {
		return true, false
	}
	for _, v := range versions {
		for _, b := range bad {
			if strings.TrimPrefix(strings.TrimSpace(v), "v") == strings.TrimPrefix(b, "v") {
				return true, true
			}
		}
	}
	return false, false
}
