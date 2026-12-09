package swarm

import (
	"math"
	"math/rand/v2"
	"testing"
)

func TestFormationIsPhysical(t *testing.T) {
	for _, d := range Formation() {
		for tt := 0.0; tt < 120; tt += 0.25 {
			vn, ve := Velocity(d.TruePosition, tt)
			speed := math.Hypot(vn, ve)
			// Inner and outer slots fly slightly slower/faster than the leader.
			if speed < 6 || speed > 10 {
				t.Fatalf("%s at %.2f s: speed %.2f", d.Name, tt, speed)
			}
			// Displacement over a step matches the average velocity.
			n1, e1 := d.TruePosition(tt)
			n2, e2 := d.TruePosition(tt + 0.25)
			vn2, ve2 := Velocity(d.TruePosition, tt+0.25)
			pn, pe := (vn+vn2)/2*0.25, (ve+ve2)/2*0.25
			if err := math.Hypot(n2-n1-pn, e2-e1-pe); err > 0.01 {
				t.Fatalf("%s: trapezoid error %.3f m", d.Name, err)
			}
		}
	}
}

func TestSpacing(t *testing.T) {
	ds := Formation()
	for tt := 0.0; tt < 60; tt += 1 {
		for i := range ds {
			for j := i + 1; j < len(ds); j++ {
				n1, e1 := ds[i].TruePosition(tt)
				n2, e2 := ds[j].TruePosition(tt)
				if d := math.Hypot(n1-n2, e1-e2); d < 10 {
					t.Fatalf("%s and %s only %.1f m apart", ds[i].Name, ds[j].Name, d)
				}
			}
		}
	}
}

func TestNoiseIsSmallAndSmooth(t *testing.T) {
	d := Formation()[0]
	r := rand.New(rand.NewPCG(1, 2))
	var pn, pe float64
	for range 4000 {
		n, e := d.StepNoise(r, 0.25)
		if math.Hypot(n-pn, e-pe) > 0.5 {
			t.Fatalf("noise jumped %.2f m in one step", math.Hypot(n-pn, e-pe))
		}
		if math.Hypot(n, e) > 3 {
			t.Fatalf("noise %.2f m too large", math.Hypot(n, e))
		}
		pn, pe = n, e
	}
}
