package scenario

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"stratus-mini/simulator/swarm"
)

// Every expectation must name a rule that exists, or `make attack` (M2)
// would wait for an alert that can never come.
func TestExpectationsNameRealRules(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range All() {
		if seen[s.Name] {
			t.Errorf("duplicate scenario %s", s.Name)
		}
		seen[s.Name] = true
		if s.Kind == Attack && len(s.Expect) == 0 && s.MinMalformed == 0 {
			t.Errorf("%s: attack with nothing to check", s.Name)
		}
		if s.Kind == Benign && len(s.Expect) != 0 {
			t.Errorf("%s: benign scenario expects alerts", s.Name)
		}
		for _, e := range append(append([]Expect{}, s.Expect...), s.Allow...) {
			if _, err := os.Stat(filepath.Join("../../detections/rules", e.RuleID+".yaml")); err != nil {
				t.Errorf("%s: rule %s not found", s.Name, e.RuleID)
			}
		}
	}
}

// The evasive manoeuvre must stay below the GPS rule's 30 m/s threshold, or
// the "benign" scenario would be testing nothing.
func TestEvasiveManoeuvreIsFastButPlausible(t *testing.T) {
	s := ByName("evasive-manoeuvre")
	d := swarm.Formation()[1]
	pos := func(tt float64) (float64, float64) {
		n, e := d.TruePosition(tt)
		dn, de := s.Manoeuvre(2, tt-10, n, e)
		return n + dn, e + de
	}
	peak := 0.0
	for tt := 9.0; tt < 15; tt += 0.01 {
		vn, ve := swarm.Velocity(pos, tt)
		peak = math.Max(peak, math.Hypot(vn, ve))
	}
	if peak < 14 || peak > 25 {
		t.Fatalf("peak speed %.1f m/s", peak)
	}
}
