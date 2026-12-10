package recorder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/events"
)

func TestReportSeparateFromLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "run.log")
	reportPath := ReportPathFor(logPath)
	if want := filepath.Join(dir, "run.report.txt"); reportPath != want {
		t.Fatalf("ReportPathFor = %q, want %q", reportPath, want)
	}

	rec, err := New(logPath, reportPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Domains:          []string{"a.example"},
		IPVs:             []int{4},
		TestSuite:        "standard",
		EnableHTTP:       true,
		EnableHTTPSTLS12: true,
		ScanLevel:        config.ScanStandard,
		Workers:          4,
		Repeats:          1,
	}
	rec.WriteHeader(cfg)
	rec.Record(events.Event{Kind: events.KindInfo, Message: "live log only line"})
	rec.Record(events.Event{
		Kind:        events.KindSummary,
		Summary:     []string{"curl_test_http ipv4 a.example : nfqws2 --payload=http_req"},
		DomainCount: 1,
	})
	rec.Record(events.Event{Kind: events.KindDone})
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	reportData, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}

	logText := string(logData)
	reportText := string(reportData)

	if !strings.Contains(logText, "live log only line") {
		t.Fatalf("log missing streaming line:\n%s", logText)
	}
	if !strings.Contains(logText, "* SUMMARY") {
		t.Fatalf("log missing summary:\n%s", logText)
	}
	if strings.Contains(reportText, "live log only line") {
		t.Fatalf("report should not contain streaming log noise:\n%s", reportText)
	}
	for _, want := range []string{"* SUMMARY", "curl_test_http ipv4 a.example", "# status:     complete"} {
		if !strings.Contains(reportText, want) {
			t.Fatalf("report missing %q:\n%s", want, reportText)
		}
	}
}
