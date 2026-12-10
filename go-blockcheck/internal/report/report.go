package report

import (
	"fmt"
	"sort"
	"sync"
)

// CoverageEntry represents a distinct strategy and how many domains it succeeded on.
type CoverageEntry struct {
	Count    int
	Total    int
	Strategy string
}

// Collector aggregates test outcomes across domains and protocols in a thread-safe manner.
type Collector struct {
	mu           sync.Mutex
	domainsCount int
	lines        []string
	keyOrder     []string
	keyCounts    map[string]int
	seenPerDom   map[string]map[string]bool // strategyKey -> set of domains (avoid double-counting)
}

func NewCollector(domainsCount int) *Collector {
	return &Collector{
		domainsCount: domainsCount,
		keyCounts:    make(map[string]int),
		seenPerDom:   make(map[string]map[string]bool),
	}
}

// Append records a result line (matching blockcheck2.sh report_append).
func (c *Collector) Append(domain, testWithIPv, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.lines = append(c.lines, fmt.Sprintf("%s %s : %s", testWithIPv, domain, value))

	if c.domainsCount > 1 {
		key := fmt.Sprintf("%s : %s", testWithIPv, value)
		if _, exists := c.keyCounts[key]; !exists {
			c.keyOrder = append(c.keyOrder, key)
			c.seenPerDom[key] = make(map[string]bool)
		}
		if !c.seenPerDom[key][domain] {
			c.seenPerDom[key][domain] = true
			c.keyCounts[key]++
		}
	}
}

// Summary returns all recorded lines in order.
func (c *Collector) Summary() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.lines))
	copy(out, c.lines)
	return out
}

// Common returns strategies that succeeded on every target domain (100% intersection).
func (c *Collector) Common() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, k := range c.keyOrder {
		if c.keyCounts[k] == c.domainsCount {
			out = append(out, k)
		}
	}
	return out
}

// Coverage returns every distinct strategy sorted by domain coverage descending.
func (c *Collector) Coverage() []CoverageEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]CoverageEntry, 0, len(c.keyOrder))
	for _, k := range c.keyOrder {
		out = append(out, CoverageEntry{
			Count:    c.keyCounts[k],
			Total:    c.domainsCount,
			Strategy: k,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Count > out[j].Count
	})
	return out
}
