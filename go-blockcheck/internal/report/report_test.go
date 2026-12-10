package report

import "testing"

func TestCollectorSummaryCommonCoverage(t *testing.T) {
	c := NewCollector(2)
	c.Append("a.com", "curl_test_http ipv4", "nfqws2 --lua-desync=http_hostcase")
	c.Append("a.com", "curl_test_http ipv4", "nfqws2 --lua-desync=multisplit:pos=midsld")
	c.Append("b.com", "curl_test_http ipv4", "nfqws2 --lua-desync=multisplit:pos=midsld")

	if got := len(c.Summary()); got != 3 {
		t.Fatalf("expected 3 summary lines, got %d", got)
	}
	common := c.Common()
	if len(common) != 1 || common[0] != "curl_test_http ipv4 : nfqws2 --lua-desync=multisplit:pos=midsld" {
		t.Fatalf("unexpected common: %#v", common)
	}
	cov := c.Coverage()
	if len(cov) != 2 || cov[0].Count != 2 || cov[1].Count != 1 {
		t.Fatalf("unexpected coverage order: %#v", cov)
	}
}
