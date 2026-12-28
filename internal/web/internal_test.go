package web

import (
	"strings"
	"testing"
)

func TestNewsPageEscapesAndFilters(t *testing.T) {
	s, mb := authServer(t)
	for _, q := range []string{
		`INSERT INTO news_items(source,item_id,url,title,published,cve_ids,first_seen) VALUES('fulldisclosure','a','https://seclists.org/a','<script>x()</script> 0day','2026-12-19T00:00:00Z','[]','2026-12-19T00:00:00Z')`,
		`INSERT INTO news_items(source,item_id,url,title,published,cve_ids,first_seen) VALUES('jvn','b','javascript:alert(1)','JVN item','2026-12-18T00:00:00Z','["CVE-2026-0001"]','2026-12-18T00:00:00Z')`,
	} {
		if _, err := s.Store.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	b := signIn(t, s, mb, "a@example.com")
	body := b.do("GET", "/news", nil).Body.String()
	if strings.Contains(body, "<script>x()") || strings.Contains(body, `href="javascript:`) || !strings.Contains(body, "/cve/CVE-2026-0001") {
		t.Fatalf("news page: %s", body)
	}
	if body = b.do("GET", "/news?filter=no-cve", nil).Body.String(); strings.Contains(body, "JVN item") {
		t.Fatal("filter did not hide items with a CVE")
	}
}

// An item fetched late but published earlier must not jump above newer ones.
func TestNewsPageOrdersByPublished(t *testing.T) {
	s, mb := authServer(t)
	for _, q := range []string{
		`INSERT INTO news_items(source,item_id,url,title,published,cve_ids,first_seen) VALUES('certfr','n','https://example.org/n','NEWER item','2026-12-18 10:00:00.0','[]','2026-12-18T10:00:00Z')`,
		`INSERT INTO news_items(source,item_id,url,title,published,cve_ids,first_seen) VALUES('paloalto','o','https://example.org/o','OLDER item','2026-11-11T00:00:00Z','[]','2026-12-20T09:00:00Z')`,
		`INSERT INTO news_items(source,item_id,url,title,published,cve_ids,first_seen) VALUES('jvn','u','https://example.org/u','UNDATED item','','[]','2026-12-01T00:00:00Z')`,
	} {
		if _, err := s.Store.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	b := signIn(t, s, mb, "a@example.com")
	body := b.do("GET", "/news", nil).Body.String()
	n, u, o := strings.Index(body, "NEWER item"), strings.Index(body, "UNDATED item"), strings.Index(body, "OLDER item")
	if n < 0 || u < 0 || o < 0 || !(n < u && u < o) {
		t.Fatalf("order newer=%d undated=%d older=%d, want newer < undated < older", n, u, o)
	}
}
