package metrics

import (
	"strconv"
	"sync"
	"time"

	"stratus-mini/sensor/internal/event"
)

// Swarm keeps the latest state of each system in the mission (drones and
// ground stations), for the swarm-health panels. Systems that are not in the
// mission are not tracked one by one: their sysid is attacker-chosen, so
// they are counted together under role="unknown".
type Swarm struct {
	mu      sync.Mutex
	systems map[int]*system
	unknown uint64 // frames from systems outside the mission
	alerts  map[alertKey]uint64
	now     func() time.Time
}

type system struct {
	name, role string
	lastSeen   time.Time
	frames     uint64

	battery    float64 // percent, -1 unknown
	hasBattery bool
	deviation  float64 // swarm.deviation_m
	hasSwarm   bool
	outsideM   float64 // geo.outside_m
	altRelM    float64
	hasGeo     bool
	speed      float64 // kin.reported_speed_mps
	hasKin     bool
}

type alertKey struct {
	rule, severity string
	sysid          int
}

// NewSwarm returns an empty tracker.
func NewSwarm() *Swarm {
	return &Swarm{systems: map[int]*system{}, alerts: map[alertKey]uint64{}, now: time.Now}
}

// ObserveEvent records an enriched event.
func (s *Swarm) ObserveEvent(ev event.Event) {
	if ev.Src == nil || ev.Src.Role == "unknown" {
		s.mu.Lock()
		s.unknown++
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sys := s.systems[ev.SysID]
	if sys == nil {
		sys = &system{name: ev.Src.Name, role: ev.Src.Role}
		s.systems[ev.SysID] = sys
	}
	sys.frames++
	sys.lastSeen = s.now()
	if ev.Msg == "SYS_STATUS" {
		if v, ok := ev.Fields["battery_remaining"].(int8); ok && v >= 0 {
			sys.battery, sys.hasBattery = float64(v), true
		}
	}
	if ev.Swarm != nil {
		sys.deviation, sys.hasSwarm = ev.Swarm.DeviationM, true
	}
	if ev.Geo != nil {
		sys.outsideM, sys.altRelM, sys.hasGeo = ev.Geo.OutsideM, ev.Geo.AltRelM, true
	}
	if ev.Kin != nil {
		sys.speed, sys.hasKin = ev.Kin.ReportedSpeed, true
	}
}

// ObserveAlert counts an alert by rule, severity and sysid. The sysid comes
// from a single byte, so this has at most 255 values per rule.
func (s *Swarm) ObserveAlert(a event.Alert) {
	s.mu.Lock()
	s.alerts[alertKey{a.RuleID, a.Severity, a.SysID}]++
	s.mu.Unlock()
}

// Write writes the swarm families.
func (s *Swarm) Write(w *Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var frames, seen, battery, dev, outside, alt, speed []Sample
	for id, sys := range s.systems {
		ls := L("sysid", strconv.Itoa(id), "name", sys.name, "role", sys.role)
		frames = append(frames, Sample{ls, float64(sys.frames)})
		seen = append(seen, Sample{ls, float64(sys.lastSeen.UnixNano()) / 1e9})
		if sys.hasBattery {
			battery = append(battery, Sample{ls, sys.battery})
		}
		if sys.hasSwarm {
			dev = append(dev, Sample{ls, sys.deviation})
		}
		if sys.hasGeo {
			outside = append(outside, Sample{ls, sys.outsideM})
			alt = append(alt, Sample{ls, sys.altRelM})
		}
		if sys.hasKin {
			speed = append(speed, Sample{ls, sys.speed})
		}
	}
	frames = append(frames, Sample{L("sysid", "", "name", "", "role", "unknown"), float64(s.unknown)})
	w.Family("stratus_system_frames_total", "counter", "MAVLink frames per mission system; systems outside the mission are summed under role=unknown.", frames...)
	w.Family("stratus_system_last_seen_timestamp_seconds", "gauge", "Unix time of the last frame from a mission system.", seen...)
	w.Family("stratus_drone_battery_percent", "gauge", "Remaining battery from SYS_STATUS.", battery...)
	w.Family("stratus_drone_swarm_deviation_meters", "gauge", "Distance between the reported position and where neighbours and formation put the drone (swarm.deviation_m).", dev...)
	w.Family("stratus_drone_geofence_outside_meters", "gauge", "Distance outside the geofence, 0 inside (geo.outside_m).", outside...)
	w.Family("stratus_drone_altitude_relative_meters", "gauge", "Altitude above home (geo.alt_rel_m).", alt...)
	w.Family("stratus_drone_speed_mps", "gauge", "Ground speed the drone reports (kin.reported_speed_mps).", speed...)

	var alerts []Sample
	for k, n := range s.alerts {
		alerts = append(alerts, Sample{L("rule", k.rule, "severity", k.severity, "sysid", strconv.Itoa(k.sysid)), float64(n)})
	}
	w.Family("stratus_alerts_total", "counter", "Alerts raised, by rule, severity and the sender's sysid.", alerts...)
}
