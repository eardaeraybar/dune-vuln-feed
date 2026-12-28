package nvd

import "testing"

func TestMakeTitle(t *testing.T) {
	cases := map[string]string{
		"Plex Media Server before 1.42.2 allows remote attackers to read files. More text.":                             "Plex Media Server before 1.42.2 allows remote attackers to read files.",
		"In the Linux kernel, the following vulnerability has been resolved:\n\nnet: fix use-after-free in foo\n\nLong": "Linux kernel: net: fix use-after-free in foo",
		"A flaw (e.g. bad input) exists in X. Second.":                                                                  "A flaw (e.g. bad input) exists in X.",
		"No punctuation at all":                      "No punctuation at all",
		"Version v. 2 of Foo Inc. is affected. Yes.": "Version v. 2 of Foo Inc. is affected.",
		"Next.js is a React framework for building full-stack web applications. Prior to 14.2.25, it is possible to bypass authorization checks in middleware.": "Prior to 14.2.25, it is possible to bypass authorization checks in middleware.",
		"Description:\n\nAn attacker with admin access may send requests. More.":                                                                                "An attacker with admin access may send requests.",
		"### Summary\n\n`qs.stringify` throws on null. More.":                                                                                                   "`qs.stringify` throws on null.",
		"**UNSUPPORTED WHEN ASSIGNED**\nA command injection vulnerability in Zyxel CPE. More.":                                                                  "A command injection vulnerability in Zyxel CPE.",
		"** DISPUTED ** A vulnerability was found in lenosp up to 20230831. It":                                                                                 "A vulnerability was found in lenosp up to 20230831.",
		"<p>A remote code execution vulnerability exists in Foo. More</p>":                                                                                      "A remote code execution vulnerability exists in Foo.",
		"A\nsecurity flaw was discovered in the NETGEAR\nWAX series access points. More.":                                                                       "A security flaw was discovered in the NETGEAR",
		"Joomla! Core - [20261101] - Improper ACL checks in Joomla 4.0.0-5.4.10. More.":                                                                         "Joomla! Core - [20261101] - Improper ACL checks in Joomla 4.0.0-5.4.10.",
		"Auth. (admin+) Stored XSS vulnerability in Foo plugin <= 1.2 versions.":                                                                                "Auth. (admin+) Stored XSS vulnerability in Foo plugin <= 1.2 versions.",
		". The Arm Mali GPU driver allows access to freed memory. More.":                                                                                        "The Arm Mali GPU driver allows access to freed memory.",
		".NET Core Remote Code Execution Vulnerability":                                                                                                         ".NET Core Remote Code Execution Vulnerability",
		"Improper check in the update module.\u00a0Impact: bad.":                                                                                                "Improper check in the update module.",
		"NGINX has a flaw when configured with the \n\nfoo::bar \n\ncommand on a server. More.":                                                                 "NGINX has a flaw when configured with the foo::bar command on a server.",
		"Foo Bar Information Disclosure Vulnerability\n\nAn attacker can read files.":                                                                           "Foo Bar Information Disclosure Vulnerability",
		"Description:": "Description:",
		"Gitea is a painless self-hosted Git service. Short.": "Gitea is a painless self-hosted Git service.",
	}
	for in, want := range cases {
		if got := MakeTitle(in); got != want {
			t.Errorf("MakeTitle(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRetitleKeepsCNATitles(t *testing.T) {
	desc := "Use of hard-coded key vulnerability in Apache Syncope. More."
	for title, want := range map[string]string{
		"Apache Syncope: passwords exposed through propagation tasks": "Apache Syncope: passwords exposed through propagation tasks",
		"Use of hard-coded key": "Use of hard-coded key vulnerability in Apache Syncope.",
	} {
		if got := Retitle(title, desc); got != want {
			t.Errorf("Retitle(%q) = %q, want %q", title, got, want)
		}
	}
}
