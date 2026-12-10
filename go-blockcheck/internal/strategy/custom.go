package strategy

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
	"github.com/bol-van/zapret2/go-blockcheck/internal/probe"
	"github.com/bol-van/zapret2/go-blockcheck/internal/worker"
)

// RunCustom ports blockcheck2.d/custom/10-list.sh.
func RunCustom(ctx context.Context, rc *RunContext) {
	customDir := filepath.Join(rc.Cfg.Blockcheck2Dir, "custom")
	var path string
	switch rc.Target.Kind {
	case probe.KindHTTP:
		path = rc.Cfg.ListHTTP
		if path == "" {
			path = filepath.Join(customDir, "list_http.txt")
		}
	case probe.KindHTTPSTLS12:
		path = rc.Cfg.ListHTTPSTLS12
		if path == "" {
			path = filepath.Join(customDir, "list_https_tls12.txt")
		}
	case probe.KindHTTPSTLS13:
		path = rc.Cfg.ListHTTPSTLS13
		if path == "" {
			path = filepath.Join(customDir, "list_https_tls13.txt")
		}
	case probe.KindHTTP3:
		path = rc.Cfg.ListQUIC
		if path == "" {
			path = filepath.Join(customDir, "list_quic.txt")
		}
	}

	rc.RunModule(ctx, "custom/10-list", func(ctx context.Context, rc *RunContext) {
		jobs, err := LoadCustomList(path)
		if err != nil {
			rc.Bus.Warn(fmt.Sprintf("custom list %s: %v", path, err))
			return
		}
		rc.RunBatch(ctx, jobs, rc.Cfg.ScanLevel == config.ScanVeryQuick)
	})
}

// LoadCustomList parses a strategy list file (ignoring empty lines and # comments).
func LoadCustomList(path string) ([]worker.Job, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var jobs []worker.Job
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r\n"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		args := SplitStrategyLine(line)
		if len(args) > 0 {
			jobs = append(jobs, worker.Job{Args: args, Display: strings.Join(args, " ")})
		}
	}
	return jobs, sc.Err()
}

// SplitStrategyLine splits a strategy line respecting single/double quotes and backslash escapes,
// falling back to plain whitespace splitting if quotes are unbalanced (matching 10-list.sh).
func SplitStrategyLine(line string) []string {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			hasToken = true
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if (ch == ' ' || ch == '\t') && !inSingle && !inDouble {
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	if inSingle || inDouble || escaped {
		return strings.Fields(line)
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}
