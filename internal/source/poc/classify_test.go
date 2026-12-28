package poc

import "testing"

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		name, cve, repo, desc string
		topics                []string
		kind, grade           string
	}{
		{"mitigation lab (CVE-2026-120017 false alarm)", "CVE-2026-120017", "sap-saml-ebpf-shield", "CVE-2026-120017 (SAP SAML 2.0) eBPF HTTP shield lab: observation, containment and telemetry on stock Linux", nil, "ref", ""},
		{"kernel LPE", "CVE-2026-143147", "CVE-2026-143147-PoC-SMAP-OFF-1", "Linux kernel LPE (CVE-2026-143147): XFRM AH-tunnel + UDP corked skb_shared_info OOB write, stack pivot to a user-page ROP stack", []string{"exploit", "poc", "privilege-escalation"}, "poc", "exploit"},
		{"scanner", "CVE-2026-0001", "TomcatScanPro", "", nil, "ref", ""},
		{"checker", "CVE-2026-0001", "RDPVulnarableCheck", "", nil, "ref", ""},
		{"camelCase checker with CVE id", "CVE-2026-0001", "CVE-2026-0001-VulnCheck", "", nil, "ref", ""},
		{"honeypot", "CVE-2026-0001", "amthoneypot", "Intel AMT honeypot", nil, "ref", ""},
		{"detection rules", "CVE-2026-0001", "CVE-2026-0001-detection", "Sigma and YARA rules", nil, "ref", ""},
		{"PoC in name", "CVE-2026-0001", "CVE-2026-0001-PoC", "", nil, "poc", "exploit"},
		{"PoC camel", "CVE-2026-0001", "FooPoC", "", nil, "poc", "exploit"},
		{"CVE id only", "CVE-2026-0001", "CVE-2026-0001", "", nil, "poc", "candidate"},
		{"CVE id with underscores", "CVE-2026-0001", "cve_2026_0001", "", nil, "poc", "candidate"},
		{"CVE id glued to a word", "CVE-2018-7602", "DrupalCVE-2018-7602", "", nil, "poc", "candidate"},
		{"longer CVE number is another CVE", "CVE-2026-0001", "CVE-2026-00012", "", nil, "ref", ""},
		{"unrelated name", "CVE-2026-0001", "php-7.2", "", nil, "ref", ""},
		{"exploit beats one defensive word", "CVE-2026-0001", "CVE-2026-0001", "Exploit and detection script", nil, "poc", "exploit"},
		{"phrase", "CVE-2026-0001", "x", "Remote code execution in Foo", nil, "poc", "exploit"},
		{"chinese", "CVE-2026-0001", "CVE-2026-0001", "漏洞复现", nil, "poc", "exploit"},
		{"chinese detection", "CVE-2026-0001", "CVE-2026-0001", "漏洞检测工具", nil, "ref", ""},
		{"scanner and exploiter", "CVE-2026-0001", "Forti-Kill", "Forti-Kill — mass scanner & exploiter for FortiWeb CVE-2026-0001 (unauthenticated GUI auth bypass).", nil, "poc", "exploit"},
		{"scanner describing an RCE", "CVE-2026-0001", "CVE-2026-0001-scanner", "Scanner for CVE-2026-0001, an unauthenticated remote code execution (RCE) in Foo", nil, "ref", ""},
		{"nuclei template", "CVE-2026-0001", "CVE-2026-0001", "Nuclei template for the Foo SQL injection", nil, "ref", ""},
		{"exploitation detection", "CVE-2026-0001", "CVE-2026-0001", "Detects exploitation attempts", nil, "ref", ""},
		{"pwnkit checker", "CVE-2021-4034", "pwnkit-check", "", nil, "ref", ""},
		{"RCE in name, nothing defensive", "CVE-2026-0001", "CVE-2026-0001-RCE", "", nil, "poc", "exploit"},
		{"RCE exploit with detection notes", "CVE-2026-0001", "CVE-2026-0001", "RCE exploit, with detection notes", nil, "poc", "exploit"},
		{"phrase counted once", "CVE-2026-0001", "CVE-2026-0001", "Remote code execution proof of concept; detection and mitigation included", nil, "ref", ""},
		{"exploit mitigation topic loses", "CVE-2026-0001", "guard", "mitigation shield", []string{"exploit-mitigation"}, "ref", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind, grade := Classify(tc.cve, tc.repo, tc.desc, tc.topics)
			if kind != tc.kind || grade != tc.grade {
				t.Errorf("got %s/%s want %s/%s", kind, grade, tc.kind, tc.grade)
			}
		})
	}
}
