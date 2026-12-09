// Package enrich is the stateful filter. Rules look at one event at a time;
// attacks such as GPS spoofing only show up against history. enrich keeps the
// per-drone history and writes what it concludes into the event (src.*,
// kin.*), so the rules stay declarative and testable.
//
// An Enricher is not safe for concurrent use: the pipeline runs it in a
// single goroutine, which also keeps per-drone ordering intact.
package enrich

import (
	"math"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/event"
)

// Enricher holds the state.
type Enricher struct {
	roles  map[int]event.Source
	window float64 // seconds
	maxGap float64 // seconds
	tracks map[int]*track
}

// New builds an Enricher from the mission config.
func New(m *config.Mission) *Enricher {
	e := &Enricher{
		roles:  map[int]event.Source{},
		window: m.Kinematics.DriftWindow.Seconds(),
		maxGap: m.Kinematics.MaxGap.Seconds(),
		tracks: map[int]*track{},
	}
	for _, s := range m.Swarm {
		e.roles[s.SysID] = event.Source{Role: "swarm", Name: s.Name}
	}
	for _, s := range m.GroundStations {
		e.roles[s.SysID] = event.Source{Role: "gcs", Name: s.Name}
	}
	return e
}

// Enrich annotates ev in place.
func (e *Enricher) Enrich(ev *event.Event) {
	src, ok := e.roles[ev.SysID]
	if !ok {
		src = event.Source{Role: "unknown"}
	}
	ev.Src = &src

	if ev.Msg == "GLOBAL_POSITION_INT" {
		e.kinematics(ev)
	}
}

// sample is one reported position, in the drone's own clock.
type sample struct {
	t        float64 // seconds since the drone booted (time_boot_ms)
	lat, lon float64 // degrees
	vn, ve   float64 // reported velocity north/east, m/s
}

type track struct{ samples []sample } // oldest first, covering at most the drift window

func (e *Enricher) kinematics(ev *event.Event) {
	s, ok := toSample(ev.Fields)
	if !ok {
		return
	}
	tr := e.tracks[ev.SysID]
	if tr == nil {
		tr = &track{}
		e.tracks[ev.SysID] = tr
	}
	if len(tr.samples) == 0 {
		tr.samples = append(tr.samples, s)
		return
	}
	last := tr.samples[len(tr.samples)-1]
	dt := s.t - last.t
	switch {
	case dt <= 0:
		// Older than what we have: a duplicate, an out-of-order packet or a
		// reboot. Replay is a different rule's job; do not let it corrupt
		// the history or produce a nonsense speed.
		return
	case dt > e.maxGap:
		// Link loss: the drone may have flown anywhere meanwhile.
		tr.samples = append(tr.samples[:0], s)
		return
	}

	step := distance(last, s)
	k := &event.Kinematics{
		DT:            round(dt),
		StepM:         round(step),
		ImpliedSpeed:  round(step / dt),
		ReportedSpeed: round(math.Hypot(s.vn, s.ve)),
	}

	tr.samples = append(tr.samples, s)
	for len(tr.samples) > 2 && s.t-tr.samples[1].t >= e.window {
		tr.samples = tr.samples[1:]
	}

	// Dead reckoning: integrate the reported velocity over the window
	// (trapezoid rule) and compare with where the drone says it is now.
	first := tr.samples[0]
	var pn, pe float64
	for i := 1; i < len(tr.samples); i++ {
		a, b := tr.samples[i-1], tr.samples[i]
		h := b.t - a.t
		pn += (a.vn + b.vn) / 2 * h
		pe += (a.ve + b.ve) / 2 * h
	}
	an, ae := offset(first, s)
	k.DriftM = round(math.Hypot(an-pn, ae-pe))
	k.WindowS = round(s.t - first.t)
	ev.Kin = k
}

func toSample(f map[string]any) (sample, bool) {
	tb, ok1 := num(f["time_boot_ms"])
	lat, ok2 := num(f["lat"])
	lon, ok3 := num(f["lon"])
	vx, ok4 := num(f["vx"])
	vy, ok5 := num(f["vy"])
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		return sample{}, false
	}
	// GLOBAL_POSITION_INT units: degE7 for lat/lon, cm/s for velocity.
	return sample{t: tb / 1000, lat: lat / 1e7, lon: lon / 1e7, vn: vx / 100, ve: vy / 100}, true
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint32:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

const earthRadius = 6371000.0

// offset returns the north/east distance in metres from a to b. An
// equirectangular approximation is accurate to well under a metre over the
// few kilometres a swarm covers.
func offset(a, b sample) (north, east float64) {
	rad := math.Pi / 180
	north = (b.lat - a.lat) * rad * earthRadius
	east = (b.lon - a.lon) * rad * earthRadius * math.Cos((a.lat+b.lat)/2*rad)
	return
}

func distance(a, b sample) float64 { return math.Hypot(offset(a, b)) }

func round(v float64) float64 { return math.Round(v*100) / 100 }
