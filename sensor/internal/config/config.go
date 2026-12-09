// Package config loads the mission description: who is in the swarm and in
// which formation slot, who may command it, where it may fly, and the
// enrichment parameters. It is mission knowledge, not detection logic, so it
// lives outside the rules.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Mission is config/mission.yaml.
type Mission struct {
	Swarm          []System   `yaml:"swarm"`
	GroundStations []System   `yaml:"ground_stations"`
	Geofence       *Geofence  `yaml:"geofence"`
	Kinematics     Kinematics `yaml:"kinematics"`
	Link           Link       `yaml:"link"`
	Rates          Rates      `yaml:"rates"`
	SwarmCheck     SwarmCheck `yaml:"swarm_check"`
}

// System is one MAVLink system.
type System struct {
	SysID int    `yaml:"sysid"`
	Name  string `yaml:"name"`
	Slot  *Slot  `yaml:"slot"` // swarm members only: planned formation position
}

// Slot is a planned formation position relative to the formation's
// reference point, in metres, in the formation's direction of travel.
type Slot struct {
	Forward float64 `yaml:"forward"`
	Right   float64 `yaml:"right"`
}

// Geofence is the approved operating area.
type Geofence struct {
	Polygon    []LatLon `yaml:"polygon"`       // at least 3 vertices, any winding
	MaxAltRelM float64  `yaml:"max_alt_rel_m"` // ceiling above home; 0 = none
}

// LatLon is a point in degrees.
type LatLon struct {
	Lat float64 `yaml:"lat"`
	Lon float64 `yaml:"lon"`
}

// Kinematics tunes the position/velocity consistency check.
type Kinematics struct {
	// DriftWindow is how far back drift is measured. Longer catches slower
	// drifts but accumulates more GPS and integration error.
	DriftWindow time.Duration `yaml:"drift_window"`
	// MaxGap: if two positions are further apart in time (link loss), the
	// history is reset rather than compared across the gap.
	MaxGap time.Duration `yaml:"max_gap"`
}

// Link tunes sequence-number and clock tracking.
type Link struct {
	// ResyncAfter: after this much silence from a system, its next frame
	// starts a new baseline (a reboot resets the sequence number and clock).
	ResyncAfter time.Duration `yaml:"resync_after"`
	// AnomalyWindow: how far back duplicate/backward frames are counted.
	AnomalyWindow time.Duration `yaml:"anomaly_window"`
}

// Rates tunes message-rate counting.
type Rates struct {
	Window time.Duration `yaml:"window"`
}

// SwarmCheck tunes the neighbour cross-check.
type SwarmCheck struct {
	// MaxAge: neighbour positions older than this are not used.
	MaxAge time.Duration `yaml:"max_age"`
}

// Load reads and validates a mission file. Unknown keys are errors.
func Load(path string) (*Mission, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var m Mission
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &m, nil
}

func (m *Mission) validate() error {
	var errs []error
	seen := map[int]bool{}
	for _, s := range append(append([]System{}, m.Swarm...), m.GroundStations...) {
		if s.SysID < 1 || s.SysID > 255 {
			errs = append(errs, fmt.Errorf("sysid %d out of range 1-255", s.SysID))
		}
		if seen[s.SysID] {
			errs = append(errs, fmt.Errorf("sysid %d listed twice", s.SysID))
		}
		seen[s.SysID] = true
	}
	for _, s := range m.GroundStations {
		if s.Slot != nil {
			errs = append(errs, fmt.Errorf("ground station %d cannot have a formation slot", s.SysID))
		}
	}
	if len(m.Swarm) == 0 {
		errs = append(errs, errors.New("swarm is empty"))
	}
	if g := m.Geofence; g != nil {
		if len(g.Polygon) < 3 {
			errs = append(errs, errors.New("geofence.polygon needs at least 3 points"))
		}
		for _, p := range g.Polygon {
			if p.Lat < -90 || p.Lat > 90 || p.Lon < -180 || p.Lon > 180 {
				errs = append(errs, fmt.Errorf("geofence point %v out of range", p))
			}
		}
		if g.MaxAltRelM < 0 {
			errs = append(errs, errors.New("geofence.max_alt_rel_m must be >= 0"))
		}
	}
	for name, d := range map[string]time.Duration{
		"kinematics.drift_window": m.Kinematics.DriftWindow, "kinematics.max_gap": m.Kinematics.MaxGap,
		"link.resync_after": m.Link.ResyncAfter, "link.anomaly_window": m.Link.AnomalyWindow,
		"rates.window": m.Rates.Window, "swarm_check.max_age": m.SwarmCheck.MaxAge,
	} {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be > 0", name))
		}
	}
	return errors.Join(errs...)
}
