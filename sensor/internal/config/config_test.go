package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadRepoMission(t *testing.T) {
	m, err := Load("../../../config/mission.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Swarm) != 4 || m.GroundStations[0].SysID != 255 || m.Kinematics.DriftWindow != 5*time.Second {
		t.Fatalf("mission: %+v", m)
	}
}

func TestRejects(t *testing.T) {
	bad := map[string]string{
		"unknown key": "swarm: [{sysid: 1}]\nkinematics: {drift_window: 5s, max_gap: 3s}\nextra: 1\n",
		"duplicate":   "swarm: [{sysid: 1}]\nground_stations: [{sysid: 1}]\nkinematics: {drift_window: 5s, max_gap: 3s}\n",
		"range":       "swarm: [{sysid: 300}]\nkinematics: {drift_window: 5s, max_gap: 3s}\n",
		"no window":   "swarm: [{sysid: 1}]\n",
	}
	for name, body := range bad {
		p := filepath.Join(t.TempDir(), "m.yaml")
		_ = os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
