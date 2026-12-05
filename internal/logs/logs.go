package logs

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var levelRe = regexp.MustCompile(`\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|PANIC)\b`)

func DetectLevel(text string) string {
	sample := text
	if len(sample) > 80 {
		sample = sample[:80]
	}
	m := levelRe.FindString(sample)
	if m == "" {
		return "INFO"
	}
	if m == "WARNING" {
		return "WARN"
	}
	return m
}

type Entry struct {
	Seq    int64   `json:"seq"`
	TS     float64 `json:"ts"`
	Source string  `json:"source"`
	Level  string  `json:"level"`
	Text   string  `json:"text"`
}

type bucket struct {
	tokens     float64
	updated    time.Time
	suppressed int
}

type Hub struct {
	mu          sync.Mutex
	capacity    int
	entries     []Entry
	seq         int64
	rate        float64
	burst       float64
	buckets     map[string]*bucket
	subscribers map[chan Entry]struct{}
}

func NewHub(capacity int, ratePerSec, burst float64) *Hub {
	if capacity <= 0 {
		capacity = 1000
	}
	if ratePerSec <= 0 {
		ratePerSec = 30.0
	}
	if burst <= 0 {
		burst = 300.0
	}
	return &Hub{
		capacity:    capacity,
		entries:     make([]Entry, 0, 128),
		rate:        ratePerSec,
		burst:       burst,
		buckets:     make(map[string]*bucket),
		subscribers: make(map[chan Entry]struct{}),
	}
}

func (h *Hub) takeTokenLocked(source string) bool {
	b, ok := h.buckets[source]
	now := time.Now()
	if !ok {
		b = &bucket{tokens: h.burst, updated: now}
		h.buckets[source] = b
	}
	elapsed := now.Sub(b.updated).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * h.rate
		if b.tokens > h.burst {
			b.tokens = h.burst
		}
		b.updated = now
	}
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true
	}
	b.suppressed++
	return false
}

func (h *Hub) Publish(source, text, level string, throttle bool) {
	text = strings.TrimRight(text, "\r\n")
	if text == "" {
		return
	}
	if level == "" {
		level = DetectLevel(text)
	} else if level == "WARNING" {
		level = "WARN"
	}

	h.mu.Lock()
	if throttle && !h.takeTokenLocked(source) {
		h.mu.Unlock()
		return
	}
	h.seq++
	entry := Entry{
		Seq:    h.seq,
		TS:     float64(time.Now().UnixMilli()) / 1000.0,
		Source: source,
		Level:  level,
		Text:   text,
	}
	if len(h.entries) >= h.capacity {
		copy(h.entries, h.entries[1:])
		h.entries[len(h.entries)-1] = entry
	} else {
		h.entries = append(h.entries, entry)
	}
	subs := make([]chan Entry, 0, len(h.subscribers))
	for ch := range h.subscribers {
		subs = append(subs, ch)
	}
	h.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- entry:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- entry:
			default:
			}
		}
	}
}

func (h *Hub) Infof(format string, args ...any) {
	h.Publish("app", fmt.Sprintf(format, args...), "INFO", false)
}

func (h *Hub) Warnf(format string, args ...any) {
	h.Publish("app", fmt.Sprintf(format, args...), "WARN", false)
}

func (h *Hub) Errorf(format string, args ...any) {
	h.Publish("app", fmt.Sprintf(format, args...), "ERROR", false)
}

func (h *Hub) Recent(limit int, source string) []Entry {
	h.mu.Lock()
	defer h.mu.Unlock()
	var filtered []Entry
	if source == "" {
		filtered = make([]Entry, len(h.entries))
		copy(filtered, h.entries)
	} else {
		for _, e := range h.entries {
			if e.Source == source {
				filtered = append(filtered, e)
			}
		}
	}
	if limit > 0 && len(filtered) > limit {
		filtered = filtered[len(filtered)-limit:]
	}
	return filtered
}

func (h *Hub) Sources() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	seen := make(map[string]struct{})
	for _, e := range h.entries {
		seen[e.Source] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (h *Hub) Subscribe(bufSize int) chan Entry {
	if bufSize <= 0 {
		bufSize = 256
	}
	ch := make(chan Entry, bufSize)
	h.mu.Lock()
	h.subscribers[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Unsubscribe(ch chan Entry) {
	h.mu.Lock()
	delete(h.subscribers, ch)
	h.mu.Unlock()
}

func (h *Hub) FlushSuppressed() {
	type item struct {
		source string
		count  int
	}
	var pending []item
	h.mu.Lock()
	for src, b := range h.buckets {
		if b.suppressed > 0 {
			pending = append(pending, item{src, b.suppressed})
			b.suppressed = 0
		}
	}
	h.mu.Unlock()
	for _, p := range pending {
		h.Publish(
			p.source,
			fmt.Sprintf("[wgproxy] %d log line(s) from %s suppressed (rate limit %g/s)", p.count, p.source, h.rate),
			"WARN",
			false,
		)
	}
}
