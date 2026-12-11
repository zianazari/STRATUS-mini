// Package enrich is the stateful filter. Rules look at one event at a time;
// drone attacks only show up against history. enrich keeps per-drone and
// per-link history and writes what it concludes into the event, so the rules
// stay declarative and testable:
//
//	src.*    who the sender claims to be (mission config)       every frame
//	link.*   sequence numbers and drone clock, for replay        every frame
//	rate.*   heartbeat frequency, for floods                     HEARTBEAT
//	kin.*    position vs own velocity, for GNSS spoofing         GLOBAL_POSITION_INT
//	geo.*    position vs geofence                                GLOBAL_POSITION_INT, swarm
//	swarm.*  position vs neighbours and formation                GLOBAL_POSITION_INT, swarm
//	intel.*  sender is a known-bad IP or sysid (MISP, seed file) every frame, only when listed
//	cmd.*    whom a command is addressed to (self/broadcast/other) messages with a target_system
//
// A position whose drone clock is older than one already seen (a replay or a
// reordered packet) gets link.* but no kin/geo/swarm: it is not where the
// drone is now, and judging it would only produce noise in other rules.
//
// The pipeline calls Enrich from one goroutine, which keeps per-drone order.
// A mutex makes Reset safe to call from the HTTP handler.
package enrich

import (
	"math"
	"sync"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/event"
)

// IntelSource answers whether a sender is known-bad. *intel.Store
// implements it; nil means no threat intelligence is loaded.
type IntelSource interface {
	Lookup(ip string, sysid int) *event.Intel
}

// Enricher holds the state.
type Enricher struct {
	// Intel is optional and may be set after New, before the first Enrich.
	Intel IntelSource

	mu      sync.Mutex
	mission *config.Mission
	roles   map[int]event.Source
	slots   map[int]config.Slot
	fence   *fence

	// state, cleared by Reset
	tracks  map[int]*track         // kinematics, per sysid
	links   map[linkKey]*linkState // sequence numbers, per sysid/compid
	clocks  map[int]*clockState    // drone clock, per sysid
	hbSysID map[int][]time.Time    // heartbeat times, per sysid
	hbSrcIP map[string][]time.Time // heartbeat times, per source IP
	latest  map[int]swarmPos       // last accepted position, per swarm sysid
	ref     *sample                // projection origin for the swarm check
	events  int
}

// New builds an Enricher from the mission config.
func New(m *config.Mission) *Enricher {
	e := &Enricher{mission: m, roles: map[int]event.Source{}, slots: map[int]config.Slot{}}
	for _, s := range m.Swarm {
		e.roles[s.SysID] = event.Source{Role: "swarm", Name: s.Name}
		if s.Slot != nil {
			e.slots[s.SysID] = *s.Slot
		}
	}
	for _, s := range m.GroundStations {
		e.roles[s.SysID] = event.Source{Role: "gcs", Name: s.Name}
	}
	if m.Geofence != nil {
		e.fence = newFence(m.Geofence)
	}
	e.reset()
	return e
}

// Reset forgets all history (used by the attack harness between scenarios).
func (e *Enricher) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reset()
}

func (e *Enricher) reset() {
	e.tracks = map[int]*track{}
	e.links = map[linkKey]*linkState{}
	e.clocks = map[int]*clockState{}
	e.hbSysID = map[int][]time.Time{}
	e.hbSrcIP = map[string][]time.Time{}
	e.latest = map[int]swarmPos{}
	e.ref = nil
	e.events = 0
}

// Enrich annotates ev in place.
func (e *Enricher) Enrich(ev *event.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()

	src, ok := e.roles[ev.SysID]
	if !ok {
		src = event.Source{Role: "unknown"}
	}
	ev.Src = &src
	if e.Intel != nil {
		ev.Intel = e.Intel.Lookup(ev.SrcIP, ev.SysID)
	}

	e.link(ev)
	if t, ok := num(ev.Fields["target_system"]); ok && isCommand(ev.Msg) {
		switch {
		case t == 0:
			ev.Cmd = &event.Command{Target: "broadcast"}
		case int(t) == ev.SysID:
			ev.Cmd = &event.Command{Target: "self"}
		default:
			ev.Cmd = &event.Command{Target: "other"}
		}
	}
	if ev.Msg == "HEARTBEAT" {
		e.rate(ev)
	}
	if ev.Msg == "GLOBAL_POSITION_INT" && !ev.Link.ClockRegressed {
		if s, ok := toSample(ev.Fields); ok {
			e.kinematics(ev, s)
			if src.Role == "swarm" {
				e.geo(ev, s)
				e.swarm(ev, s)
			}
		}
	}

	// Rate maps are keyed by source IP, which an attacker controls; sweep
	// idle entries now and then so they cannot grow without bound.
	e.events++
	if e.events%10000 == 0 {
		e.sweep(ev.TS)
	}
}

// sample is one reported position, in the drone's own clock.
type sample struct {
	t        float64 // seconds since the drone booted (time_boot_ms)
	lat, lon float64 // degrees
	vn, ve   float64 // reported velocity north/east, m/s
	altRel   float64 // metres above home
}

func toSample(f map[string]any) (sample, bool) {
	tb, ok1 := num(f["time_boot_ms"])
	lat, ok2 := num(f["lat"])
	lon, ok3 := num(f["lon"])
	vx, ok4 := num(f["vx"])
	vy, ok5 := num(f["vy"])
	rel, _ := num(f["relative_alt"])
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		return sample{}, false
	}
	// GLOBAL_POSITION_INT units: degE7, cm/s, mm.
	return sample{t: tb / 1000, lat: lat / 1e7, lon: lon / 1e7, vn: vx / 100, ve: vy / 100, altRel: rel / 1000}, true
}

// isCommand: the message types unauthorized-command looks at.
func isCommand(msg string) bool {
	switch msg {
	case "COMMAND_LONG", "COMMAND_INT", "SET_MODE", "SET_POSITION_TARGET_LOCAL_NED", "SET_POSITION_TARGET_GLOBAL_INT":
		return true
	}
	return false
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case uint8:
		return float64(n), true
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

// prune drops times older than window before now (times are in order).
func prune(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > window {
		i++
	}
	return ts[i:]
}

func (e *Enricher) sweep(now time.Time) {
	w := e.mission.Rates.Window
	for k, v := range e.hbSrcIP {
		if len(v) == 0 || now.Sub(v[len(v)-1]) > w {
			delete(e.hbSrcIP, k)
		}
	}
	for k, v := range e.hbSysID {
		if len(v) == 0 || now.Sub(v[len(v)-1]) > w {
			delete(e.hbSysID, k)
		}
	}
}
