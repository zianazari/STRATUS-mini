package enrich

import (
	"math"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/event"
)

// fence is the geofence polygon in local metres (x east, y north) around
// its first vertex.
type fence struct {
	origin  sample
	xs, ys  []float64
	ceiling float64
}

func newFence(g *config.Geofence) *fence {
	f := &fence{origin: sample{lat: g.Polygon[0].Lat, lon: g.Polygon[0].Lon}, ceiling: g.MaxAltRelM}
	for _, p := range g.Polygon {
		n, e := offset(f.origin, sample{lat: p.Lat, lon: p.Lon})
		f.xs, f.ys = append(f.xs, e), append(f.ys, n)
	}
	return f
}

// inside uses ray casting: a point is inside if a ray from it crosses the
// polygon's edges an odd number of times.
func (f *fence) inside(x, y float64) bool {
	in := false
	n := len(f.xs)
	for i, j := 0, n-1; i < n; j, i = i, i+1 {
		xi, yi, xj, yj := f.xs[i], f.ys[i], f.xs[j], f.ys[j]
		if (yi > y) != (yj > y) && x < (xj-xi)*(y-yi)/(yj-yi)+xi {
			in = !in
		}
	}
	return in
}

// distance to the nearest polygon edge.
func (f *fence) edgeDistance(x, y float64) float64 {
	best := math.Inf(1)
	n := len(f.xs)
	for i, j := 0, n-1; i < n; j, i = i, i+1 {
		best = math.Min(best, segDist(x, y, f.xs[j], f.ys[j], f.xs[i], f.ys[i]))
	}
	return best
}

func segDist(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	l2 := dx*dx + dy*dy
	t := 0.0
	if l2 > 0 {
		t = math.Max(0, math.Min(1, ((px-ax)*dx+(py-ay)*dy)/l2))
	}
	return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
}

func (e *Enricher) geo(ev *event.Event, s sample) {
	f := e.fence
	if f == nil {
		return
	}
	n, east := offset(f.origin, s)
	g := &event.Geo{Inside: f.inside(east, n), AltRelM: round(s.altRel)}
	if !g.Inside {
		g.OutsideM = round(f.edgeDistance(east, n))
	}
	if f.ceiling > 0 && s.altRel > f.ceiling {
		g.AboveCeilingM = round(s.altRel - f.ceiling)
	}
	ev.Geo = g
}
