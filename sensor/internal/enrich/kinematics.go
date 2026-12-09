package enrich

import (
	"math"

	"stratus-mini/sensor/internal/event"
)

// track is one drone's recent positions, oldest first, covering at most the
// drift window.
type track struct{ samples []sample }

// kinematics compares a drone's reported positions with its own reported
// velocity: an implied speed between two reports (jumps) and the drift
// between the reported displacement and the integrated velocity over the
// window (slow drags).
func (e *Enricher) kinematics(ev *event.Event, s sample) {
	window := e.mission.Kinematics.DriftWindow.Seconds()
	maxGap := e.mission.Kinematics.MaxGap.Seconds()

	tr := e.tracks[ev.SysID]
	if tr == nil {
		tr = &track{}
		e.tracks[ev.SysID] = tr
	}
	if len(tr.samples) == 0 {
		tr.samples = append(tr.samples, s)
		return
	}
	last := tr.samples[len(tr.samples)-1]
	dt := s.t - last.t
	switch {
	case dt <= 0:
		// Same drone time as the last one (a duplicate) or older: nothing to compare.
		return
	case dt > maxGap:
		// Link loss: the drone may have flown anywhere meanwhile.
		tr.samples = append(tr.samples[:0], s)
		return
	}

	step := distance(last, s)
	k := &event.Kinematics{
		DT:            round(dt),
		StepM:         round(step),
		ImpliedSpeed:  round(step / dt),
		ReportedSpeed: round(math.Hypot(s.vn, s.ve)),
	}

	tr.samples = append(tr.samples, s)
	for len(tr.samples) > 2 && s.t-tr.samples[1].t >= window {
		tr.samples = tr.samples[1:]
	}

	// Dead reckoning: integrate the reported velocity over the window
	// (trapezoid rule) and compare with where the drone says it is now.
	first := tr.samples[0]
	var pn, pe float64
	for i := 1; i < len(tr.samples); i++ {
		a, b := tr.samples[i-1], tr.samples[i]
		h := b.t - a.t
		pn += (a.vn + b.vn) / 2 * h
		pe += (a.ve + b.ve) / 2 * h
	}
	an, ae := offset(first, s)
	k.DriftM = round(math.Hypot(an-pn, ae-pe))
	k.WindowS = round(s.t - first.t)
	ev.Kin = k
}
