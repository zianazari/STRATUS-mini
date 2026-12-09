package enrich

import (
	"math"
	"sort"
	"time"

	"stratus-mini/sensor/internal/event"
)

// The swarm check: every other drone, plus the planned formation, predicts
// where this drone should be. Neighbour j says "I am at p_j, the formation
// is heading h, and your slot is (slot_i - slot_j) from mine, so you should
// be at p_j + R(h)(slot_i - slot_j)". The median distance between the
// reported position and those predictions is swarm.deviation_m.
//
// This catches what the self-consistency check (kin.*) cannot: a spoofer who
// moves position and velocity together. The drone's own reports agree with
// each other, but no longer with its neighbours. The median means one bad
// neighbour cannot frame an honest drone, and the formation heading comes
// from the neighbours' median velocity for the same reason.
//
// It assumes the swarm flies the formation in config/mission.yaml; a planned
// formation change would have to reach the sensor first (not implemented).

type swarmPos struct {
	ts     time.Time // receive time; drone clocks are not synchronised with each other
	n, e   float64   // metres from the projection origin
	vn, ve float64
}

func (e *Enricher) swarm(ev *event.Event, s sample) {
	slot, ok := e.slots[ev.SysID]
	if !ok {
		return
	}
	if e.ref == nil {
		ref := s
		e.ref = &ref
	}
	n, east := offset(*e.ref, s)
	me := swarmPos{ts: ev.TS, n: n, e: east, vn: s.vn, ve: s.ve}
	e.latest[ev.SysID] = me

	maxAge := e.mission.SwarmCheck.MaxAge
	type nb struct {
		swarmPos
		dF, dR float64
	}
	var nbs []nb
	var vns, ves []float64
	for id, p := range e.latest {
		other, hasSlot := e.slots[id]
		age := ev.TS.Sub(p.ts)
		if id == ev.SysID || !hasSlot || age > maxAge || age < -maxAge {
			continue
		}
		// Bring the neighbour to this event's time along its own velocity.
		dt := age.Seconds()
		p.n += p.vn * dt
		p.e += p.ve * dt
		nbs = append(nbs, nb{p, slot.Forward - other.Forward, slot.Right - other.Right})
		vns, ves = append(vns, p.vn), append(ves, p.ve)
	}
	if len(nbs) < 2 {
		return // not enough independent witnesses to judge
	}
	hn, he := median(vns), median(ves)
	if math.Hypot(hn, he) < 1 {
		return // hovering: the formation has no direction to orient the slots
	}
	h := math.Atan2(he, hn)
	devs := make([]float64, 0, len(nbs))
	for _, p := range nbs {
		pn := p.n + p.dF*math.Cos(h) - p.dR*math.Sin(h)
		pe := p.e + p.dF*math.Sin(h) + p.dR*math.Cos(h)
		devs = append(devs, math.Hypot(me.n-pn, me.e-pe))
	}
	deg := math.Mod(h*180/math.Pi+360, 360)
	ev.Swarm = &event.Swarm{Neighbours: len(nbs), DeviationM: round(median(devs)), HeadingDeg: round(deg)}
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	m := len(s) / 2
	if len(s)%2 == 1 {
		return s[m]
	}
	return (s[m-1] + s[m]) / 2
}
