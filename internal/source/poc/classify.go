package poc

import (
	"strings"
	"unicode"
)

// The nomi-sec archive lists every public GitHub repository whose name or
// description mentions a CVE. Many are not exploits: scanners, detection
// rules, mitigations, vulnerable lab setups. Classify sorts them by what the
// repository says about itself (name, description, topics). It never reads
// code, so an "exploit" grade still means unverified.

// exploitWords mark a repository that says it is an exploit or PoC.
var exploitWords = words(`exploit exploits exploiter exploiters exploiting exp poc pocs pwn pwned payload payloads weaponized weaponised
	rop 0day 利用 复现`)

// exploitPhrases are multi-word exploit markers, matched on the normalised text.
var exploitPhrases = []string{"proof of concept", "root shell", "reverse shell", "get root"}

// classWords and classPhrases name a kind of vulnerability (RCE, SQL
// injection, privilege escalation). Scanners and detection rules describe
// the bug with the same words, so they say nothing about what the repository
// is: they make it an exploit only when no defensive word is present.
var classWords = words(`rce lpe privesc pwnkit exploitation`)

// classPhrases are ordered so a longer phrase is matched before one it contains.
var classPhrases = []string{"remote code execution", "code execution", "privilege escalation", "command injection",
	"sql injection", "authentication bypass", "auth bypass", "container escape", "sandbox escape",
	"arbitrary file read", "arbitrary file write", "local root"}

// defensiveWords mark a repository for finding, blocking or fixing the bug.
var defensiveWords = words(`detect detects detection detections detector scanner scanners scan scanning checker check checks
	checking mitigation mitigations mitigate mitigator shield honeypot honeypots yara sigma ioc iocs hunt hunting
	patch patches patched patcher hotfix fix fixes fixed remediation remediate workaround waf firewall telemetry
	monitor monitoring audit auditor inventory sbom vulhub lab labs playground testbed containment observation
	advisory nuclei template templates 检测 扫描 修复`)

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// tokens splits s on anything that is not a letter or digit and at
// camelCase boundaries (TomcatScanPro → tomcat scan pro), lowercased.
func tokens(s string) []string {
	// Split before an upper-case letter that starts a capitalised word
	// (lower, Upper, lower), so "PoC" and "RCE" stay whole.
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		if i > 0 && i+1 < len(rs) && unicode.IsUpper(r) && unicode.IsLower(rs[i-1]) && unicode.IsLower(rs[i+1]) {
			b.WriteRune(' ')
		}
		b.WriteRune(r)
	}
	return strings.FieldsFunc(strings.ToLower(b.String()), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// Classify returns the exploits row kind and grade for a GitHub repository:
//
//	"poc", "exploit"   the repository says it is an exploit or proof of concept
//	"poc", "candidate" it only carries the CVE id (often a PoC, often not)
//	"ref", ""          it is a related repository, not an exploit
//
// Exploit wording wins over defensive wording only when it is at least as
// frequent: "exploit and detection script" is an exploit, an "exploit
// mitigation shield lab" is not. Vulnerability-class wording (classWords)
// never outweighs a defensive word: "scanner for an RCE" is not an exploit.
func Classify(cveID, name, description string, topics []string) (kind, grade string) {
	text := name + " " + description + " " + strings.Join(topics, " ")
	toks := tokens(text)
	exploit, class, defensive := 0, 0, 0
	for _, t := range toks {
		if exploitWords[t] {
			exploit++
		}
		if classWords[t] {
			class++
		}
		if defensiveWords[t] {
			defensive++
		}
		// Chinese has no spaces; match its markers inside longer tokens.
		for _, w := range []string{"利用", "复现"} {
			if t != w && strings.Contains(t, w) {
				exploit++
			}
		}
		for _, w := range []string{"检测", "扫描", "修复"} {
			if t != w && strings.Contains(t, w) {
				defensive++
			}
		}
	}
	norm := " " + strings.Join(toks, " ") + " "
	// Each phrase is counted once and removed, so "remote code execution"
	// does not also count as "code execution".
	count := func(phrases []string) int {
		n := 0
		for _, p := range phrases {
			n += strings.Count(norm, " "+p+" ")
			norm = strings.ReplaceAll(norm, " "+p+" ", "  ")
		}
		return n
	}
	exploit += count(exploitPhrases)
	class += count(classPhrases)
	switch {
	case exploit > 0 && exploit >= defensive:
		return "poc", "exploit"
	case defensive > 0:
		return "ref", ""
	case class > 0:
		return "poc", "exploit"
	case mentions(name+" "+description, cveID):
		return "poc", "candidate"
	}
	return "ref", ""
}

// mentions reports whether s contains the CVE id, ignoring case and the
// separators people put between or around its parts (CVE_2024_1234,
// DrupalCVE-2018-7602). CVE-2024-12345 does not mention CVE-2024-1234.
func mentions(s, cveID string) bool {
	alnum := func(x string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return -1
		}, x)
	}
	text, want := alnum(s), alnum(cveID)
	for want != "" {
		i := strings.Index(text, want)
		if i < 0 {
			return false
		}
		end := i + len(want)
		if end == len(text) || !unicode.IsDigit(rune(text[end])) {
			return true
		}
		text = text[i+1:]
	}
	return false
}

// shortText keeps a description on one line and at most 300 characters.
func shortText(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:299]) + "…"
	}
	return s
}
