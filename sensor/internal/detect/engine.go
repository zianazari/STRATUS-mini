package detect

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"stratus-mini/sensor/internal/event"
)

// Engine evaluates a fixed set of rules. It keeps suppression state, so one
// Engine belongs to one goroutine.
type Engine struct {
	mu         sync.Mutex
	rules      []*Rule
	lastFired  map[string]time.Time // rule id + group values -> event time of the last alert
	suppressed map[string]int       // rule id -> matches swallowed by suppression
}

// NewEngine keeps only enabled rules.
func NewEngine(rules []*Rule) *Engine {
	var enabled []*Rule
	for _, r := range rules {
		if r.IsEnabled() {
			enabled = append(enabled, r)
		}
	}
	return &Engine{rules: enabled, lastFired: map[string]time.Time{}, suppressed: map[string]int{}}
}

// Rules returns the enabled rules.
func (e *Engine) Rules() []*Rule { return e.rules }

// Suppressed returns how many matches of ruleID were suppressed so far.
func (e *Engine) Suppressed(ruleID string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.suppressed[ruleID]
}

// Reset forgets suppression state (used by the attack harness between scenarios).
func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastFired = map[string]time.Time{}
}

// Evaluate returns one alert per rule that matches ev and is not suppressed.
func (e *Engine) Evaluate(ev event.Event, now time.Time) ([]event.Alert, error) {
	doc, err := toDoc(ev)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var alerts []event.Alert
	for _, r := range e.rules {
		if !r.Match.eval(doc) {
			continue
		}
		key := groupKey(r, doc)
		if last, ok := e.lastFired[key]; ok && r.suppress > 0 && ev.TS.Sub(last) < r.suppress {
			e.suppressed[r.ID]++
			continue
		}
		e.lastFired[key] = ev.TS
		alerts = append(alerts, newAlert(r, ev, now))
	}
	return alerts, nil
}

// groupKey identifies an incident: the rule plus the values of its group_by fields.
func groupKey(r *Rule, doc map[string]any) string {
	var b strings.Builder
	b.WriteString(r.ID)
	for _, path := range r.GroupBy {
		b.WriteByte('|')
		for i, v := range resolve(doc, path) {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(scalar(v))
		}
	}
	return b.String()
}

// Matches reports whether a single rule matches ev, without suppression
// (used by the fixture runner).
func Matches(r *Rule, ev event.Event) (bool, error) {
	doc, err := toDoc(ev)
	if err != nil {
		return false, err
	}
	return r.Match.eval(doc), nil
}

func newAlert(r *Rule, ev event.Event, now time.Time) event.Alert {
	return event.Alert{
		ID:          r.ID + ":" + ev.ID,
		RuleID:      r.ID,
		Title:       r.Title,
		Severity:    r.Severity,
		Mitre:       r.Mitre,
		Description: strings.TrimSpace(r.Description),
		DetectedAt:  now.UTC(),
		EventTime:   ev.TS,
		SysID:       ev.SysID,
		SrcIP:       ev.SrcIP,
		SrcPort:     ev.SrcPort,
		Msg:         ev.Msg,
		Event:       ev,
	}
}

// toDoc converts the event to the generic map rules are written against.
func toDoc(ev event.Event) (map[string]any, error) {
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func (n *Node) eval(doc any) bool {
	switch {
	case n.All != nil:
		for _, c := range n.All {
			if !c.eval(doc) {
				return false
			}
		}
		return true
	case n.Any != nil:
		return slices.ContainsFunc(n.Any, func(c *Node) bool { return c.eval(doc) })
	case n.Not != nil:
		return !n.Not.eval(doc)
	case n.Some != "":
		for _, item := range resolve(doc, n.Some) {
			if n.Where.eval(item) {
				return true
			}
		}
		return false
	}

	values := resolve(doc, n.Field)
	if n.Exists != nil {
		return (len(values) > 0) == *n.Exists
	}
	// A field that resolves to several values (a list) matches if any value does.
	return slices.ContainsFunc(values, n.matchValue)
}

func (n *Node) matchValue(v any) bool {
	switch {
	case n.Gt != nil, n.Gte != nil, n.Lt != nil, n.Lte != nil:
		f, ok := v.(float64) // JSON numbers; strings never compare numerically
		if !ok {
			return false
		}
		switch {
		case n.Gt != nil:
			return f > *n.Gt
		case n.Gte != nil:
			return f >= *n.Gte
		case n.Lt != nil:
			return f < *n.Lt
		default:
			return f <= *n.Lte
		}
	}
	s := scalar(v)
	switch {
	case n.Equals != nil:
		return s == scalar(n.Equals)
	case n.In != nil:
		return slices.ContainsFunc(n.In, func(want any) bool { return s == scalar(want) })
	case n.Contains != nil:
		return strings.Contains(s, *n.Contains)
	case n.StartsWith != nil:
		return strings.HasPrefix(s, *n.StartsWith)
	case n.EndsWith != nil:
		return strings.HasSuffix(s, *n.EndsWith)
	case n.Regex != nil:
		return n.re.MatchString(s)
	}
	return false
}

// resolve walks a dot path. Lists along the way are flattened. Missing and
// null values yield nothing.
func resolve(doc any, path string) []any {
	current := []any{doc}
	for _, key := range strings.Split(path, ".") {
		var next []any
		for _, c := range current {
			m, ok := c.(map[string]any)
			if !ok {
				continue
			}
			v, ok := m[key]
			if !ok || v == nil {
				continue
			}
			if list, isList := v.([]any); isList {
				next = append(next, list...)
			} else {
				next = append(next, v)
			}
		}
		current = next
	}
	return current
}

// scalar compares YAML values (int, bool) and JSON values (float64, bool)
// by their string form.
func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	default:
		return fmt.Sprint(t)
	}
}
