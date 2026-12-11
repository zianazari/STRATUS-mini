package sitl

import (
	"testing"

	"stratus-mini/simulator/scenario"
)

func TestScenarios(t *testing.T) {
	seen := map[string]bool{}
	attacks := 0
	for _, s := range Scenarios() {
		if s == nil {
			t.Fatal("a scenario name in Scenarios() does not exist in package scenario")
		}
		if seen[s.Name] {
			t.Fatalf("duplicate scenario %s", s.Name)
		}
		seen[s.Name] = true
		// PX4 flies itself: a SITL scenario may only transmit on the
		// channel, never bend a drone's own telemetry.
		if s.Spoof != nil || s.Manoeuvre != nil || s.Drop != nil {
			t.Errorf("%s uses a Go-simulator hook, which has no effect on PX4", s.Name)
		}
		if s.Kind == scenario.Attack {
			attacks++
			if len(s.Expect) == 0 && s.MinMalformed == 0 {
				t.Errorf("attack %s checks nothing: no alert and no malformed count", s.Name)
			}
		} else if len(s.Expect) != 0 {
			t.Errorf("benign %s expects alerts", s.Name)
		}
	}
	if attacks == 0 || len(seen)-attacks == 0 {
		t.Fatalf("%d attacks and %d benign scenarios; want both", attacks, len(seen)-attacks)
	}
}
