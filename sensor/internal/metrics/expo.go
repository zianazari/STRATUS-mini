// Package metrics serves the sensor's state in the Prometheus text
// exposition format (version 0.0.4), with the standard library only.
//
// There is no registry of long-lived metric objects: at scrape time the
// handler reads the counters the pipeline, the MISP client and the swarm
// observer already keep, and writes them out. That keeps the hot path free
// of metric bookkeeping and the metric set in one place (sensor.go).
package metrics

import (
	"bufio"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Label is one name="value" pair.
type Label struct{ Name, Value string }

// L builds labels from alternating names and values.
func L(kv ...string) []Label {
	out := make([]Label, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, Label{kv[i], kv[i+1]})
	}
	return out
}

// Writer writes metric families. Each family is written once, with all its
// samples, as the format requires.
type Writer struct {
	w   *bufio.Writer
	err error
}

// NewWriter wraps w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: bufio.NewWriter(w)} }

// Sample is one value of a family.
type Sample struct {
	Labels []Label
	Value  float64
}

// Family writes # HELP, # TYPE and the samples, sorted by labels so the
// output is stable. typ is "counter" or "gauge".
func (w *Writer) Family(name, typ, help string, samples ...Sample) {
	if w.err != nil {
		return
	}
	slices.SortFunc(samples, func(a, b Sample) int { return strings.Compare(labelString(a.Labels), labelString(b.Labels)) })
	var b strings.Builder
	b.WriteString("# HELP " + name + " " + escapeHelp(help) + "\n")
	b.WriteString("# TYPE " + name + " " + typ + "\n")
	for _, s := range samples {
		b.WriteString(name)
		b.WriteString(labelString(s.Labels))
		b.WriteByte(' ')
		b.WriteString(formatValue(s.Value))
		b.WriteByte('\n')
	}
	_, w.err = w.w.WriteString(b.String())
}

// One writes a family with a single unlabelled sample.
func (w *Writer) One(name, typ, help string, v float64) {
	w.Family(name, typ, help, Sample{Value: v})
}

// Flush finishes the output.
func (w *Writer) Flush() error {
	if w.err != nil {
		return w.err
	}
	return w.w.Flush()
}

func labelString(ls []Label) string {
	if len(ls) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, l := range ls {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(l.Name)
		b.WriteString(`="`)
		b.WriteString(escapeLabel(l.Value))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }

func formatValue(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
