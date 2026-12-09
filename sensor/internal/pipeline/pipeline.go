// Package pipeline wires the filters together (pipes and filters):
//
//	ingest ──packets──▶ normalize ──events──▶ enrich ──events──▶ detect ──alerts──▶ sink + notify
//	                        └────────────dead letters───────────────────────────────▶ sink
//
// Each filter runs in its own goroutine and talks to the next one through a
// bounded channel, so a slow sink (MISP over HTTP) slows the tail of the
// pipeline but never the UDP receive loop, which drops and counts instead.
// enrich and detect are single goroutines because they hold per-drone state.
package pipeline

import (
	"context"
	"encoding/hex"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/enrich"
	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/normalize"
	"stratus-mini/sensor/internal/notify"
	"stratus-mini/sensor/internal/sink"
)

// Pipeline is one sensor's processing chain.
type Pipeline struct {
	Enricher  *enrich.Enricher
	Engine    *detect.Engine
	Sink      sink.Sink
	Notifiers []notify.Notifier
	Log       *slog.Logger
	Now       func() time.Time
	// Observer, if set, sees every enriched event and every alert (the
	// metrics package uses it for per-drone state).
	Observer Observer

	Stats Stats
}

// Observer watches the pipeline without changing it.
type Observer interface {
	ObserveEvent(event.Event)
	ObserveAlert(event.Alert)
}

// Stats are the pipeline counters, read by the /stats endpoint (and by
// /metrics).
type Stats struct {
	Frames     atomic.Uint64
	Malformed  atomic.Uint64
	Alerts     atomic.Uint64
	SinkErrors atomic.Uint64

	mu       sync.Mutex
	perRule  map[string]uint64
	perDrone map[int]uint64
	msgs     map[string]uint64
}

// Snapshot is a copy of Stats for reporting.
type Snapshot struct {
	Frames         uint64            `json:"frames"`
	Malformed      uint64            `json:"malformed"`
	Alerts         uint64            `json:"alerts"`
	SinkErrors     uint64            `json:"sink_errors"`
	AlertsPerRule  map[string]uint64 `json:"alerts_per_rule"`
	AlertsPerDrone map[int]uint64    `json:"alerts_per_sysid"`
	FramesPerMsg   map[string]uint64 `json:"frames_per_msg"`
	RulesLoaded    []string          `json:"rules_loaded"`
}

// Snapshot copies the counters.
func (p *Pipeline) Snapshot() Snapshot {
	s := &p.Stats
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Snapshot{
		Frames: s.Frames.Load(), Malformed: s.Malformed.Load(), Alerts: s.Alerts.Load(), SinkErrors: s.SinkErrors.Load(),
		AlertsPerRule: map[string]uint64{}, AlertsPerDrone: map[int]uint64{}, FramesPerMsg: map[string]uint64{},
	}
	for k, v := range s.perRule {
		out.AlertsPerRule[k] = v
	}
	for k, v := range s.perDrone {
		out.AlertsPerDrone[k] = v
	}
	for k, v := range s.msgs {
		out.FramesPerMsg[k] = v
	}
	for _, r := range p.Engine.Rules() {
		out.RulesLoaded = append(out.RulesLoaded, r.ID)
	}
	sort.Strings(out.RulesLoaded)
	return out
}

func (s *Stats) count(m *map[string]uint64, k string) {
	s.mu.Lock()
	if *m == nil {
		*m = map[string]uint64{}
	}
	(*m)[k]++
	s.mu.Unlock()
}

// Reset clears enrichment history and alert suppression. Counters are kept.
func (p *Pipeline) Reset() {
	p.Enricher.Reset()
	p.Engine.Reset()
}

const queue = 1024

// Run processes packets until in is closed, then drains every stage and
// returns. Cancel the producer (ingest), not Run, to stop cleanly.
func (p *Pipeline) Run(in <-chan event.Packet) {
	if p.Now == nil {
		p.Now = time.Now
	}
	normalized := make(chan event.Event, queue)
	enriched := make(chan event.Event, queue)
	alerts := make(chan event.Alert, queue)
	dead := make(chan event.DeadLetter, queue)

	var wg sync.WaitGroup
	wg.Go(func() { p.normalizeStage(in, normalized, dead) })
	wg.Go(func() { p.enrichStage(normalized, enriched) })
	wg.Go(func() { p.detectStage(enriched, alerts) })
	wg.Go(func() { p.sinkStage(alerts, dead) })
	wg.Wait()
}

func (p *Pipeline) normalizeStage(in <-chan event.Packet, out chan<- event.Event, dead chan<- event.DeadLetter) {
	defer close(out)
	defer close(dead)
	for pkt := range in {
		events, err := normalize.Normalize(pkt)
		if err != nil {
			p.Stats.Malformed.Add(1)
			n := min(len(pkt.Data), 64)
			dead <- event.DeadLetter{TS: pkt.TS, Src: pkt.Src.String(), Error: err.Error(), Len: len(pkt.Data),
				Hex: hex.EncodeToString(pkt.Data[:n])}
		}
		for _, ev := range events {
			p.Stats.Frames.Add(1)
			p.Stats.count(&p.Stats.msgs, ev.Msg)
			out <- ev
		}
	}
}

func (p *Pipeline) enrichStage(in <-chan event.Event, out chan<- event.Event) {
	defer close(out)
	for ev := range in {
		p.Enricher.Enrich(&ev)
		if p.Observer != nil {
			p.Observer.ObserveEvent(ev)
		}
		out <- ev
	}
}

func (p *Pipeline) detectStage(in <-chan event.Event, out chan<- event.Alert) {
	defer close(out)
	for ev := range in {
		alerts, err := p.Engine.Evaluate(ev, p.Now())
		if err != nil {
			p.Log.Error("evaluate", "event", ev.ID, "err", err)
			continue
		}
		for _, a := range alerts {
			out <- a
		}
	}
}

func (p *Pipeline) sinkStage(alerts <-chan event.Alert, dead <-chan event.DeadLetter) {
	ctx := context.Background()
	for alerts != nil || dead != nil {
		select {
		case a, ok := <-alerts:
			if !ok {
				alerts = nil
				continue
			}
			p.Stats.Alerts.Add(1)
			p.Stats.count(&p.Stats.perRule, a.RuleID)
			p.Stats.mu.Lock()
			if p.Stats.perDrone == nil {
				p.Stats.perDrone = map[int]uint64{}
			}
			p.Stats.perDrone[a.SysID]++
			p.Stats.mu.Unlock()
			if p.Observer != nil {
				p.Observer.ObserveAlert(a)
			}
			if err := p.Sink.WriteAlert(ctx, a); err != nil {
				p.Stats.SinkErrors.Add(1)
				p.Log.Error("sink alert", "rule", a.RuleID, "err", err)
			}
			for _, n := range p.Notifiers {
				if err := n.Notify(ctx, a); err != nil {
					p.Log.Error("notify", "rule", a.RuleID, "err", err)
				}
			}
		case dl, ok := <-dead:
			if !ok {
				dead = nil
				continue
			}
			if err := p.Sink.WriteDeadLetter(ctx, dl); err != nil {
				p.Stats.SinkErrors.Add(1)
				p.Log.Error("sink dead letter", "err", err)
			}
		}
	}
}
