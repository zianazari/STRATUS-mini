// Package config loads the mission description: which MAVLink system IDs
// belong to the swarm and to the ground stations, and enrichment parameters.
// It is mission knowledge, not detection logic, so it lives outside the rules.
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
	Kinematics     Kinematics `yaml:"kinematics"`
}

// System is one MAVLink system.
type System struct {
	SysID int    `yaml:"sysid"`
	Name  string `yaml:"name"`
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
	if len(m.Swarm) == 0 {
		errs = append(errs, errors.New("swarm is empty"))
	}
	if m.Kinematics.DriftWindow <= 0 || m.Kinematics.MaxGap <= 0 {
		errs = append(errs, errors.New("kinematics.drift_window and kinematics.max_gap must be > 0"))
	}
	return errors.Join(errs...)
}
