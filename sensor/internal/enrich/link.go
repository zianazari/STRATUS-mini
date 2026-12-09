package enrich

import (
	"time"

	"stratus-mini/sensor/internal/event"
)

// Each MAVLink sender (system + component) numbers its frames 0-255 and
// wraps. Live traffic moves forward by 1, or by more when frames are lost.
// A replayed frame carries an old number, so it shows up as a duplicate or as
// a step backwards.
//
// The baseline only moves forward: a replayed block never becomes the new
// reference while the real drone keeps talking. After ResyncAfter of
// silence (a reboot resets the counter and the clock) the next frame starts
// a new baseline. An attacker who silences the real drone that long, for
// example by jamming, can take over the stream; the swarm check is the
// backstop for that.

type linkKey struct{ sysid, compid int }

type linkState struct {
	lastSeq   int
	lastTS    time.Time // receive time of the last in-order frame
	anomalies []time.Time
}

type clockState struct {
	newest      float64   // newest time_boot_ms seen
	newestTS    time.Time // when it arrived
	regressions []time.Time
}

func (e *Enricher) link(ev *event.Event) {
	resync := e.mission.Link.ResyncAfter
	window := e.mission.Link.AnomalyWindow
	l := &event.Link{}
	ev.Link = l

	key := linkKey{ev.SysID, ev.CompID}
	st := e.links[key]
	switch {
	case st == nil:
		l.SeqStatus = "first"
		e.links[key] = &linkState{lastSeq: ev.Seq, lastTS: ev.TS}
	case ev.TS.Sub(st.lastTS) > resync:
		l.SeqStatus = "resync"
		*st = linkState{lastSeq: ev.Seq, lastTS: ev.TS}
	default:
		d := (ev.Seq - st.lastSeq) & 0xff
		switch {
		case d == 1:
			l.SeqStatus = "ok"
		case d == 0:
			l.SeqStatus = "duplicate"
		case d <= 128:
			l.SeqStatus = "gap"
		default:
			l.SeqStatus = "backward"
			d -= 256
		}
		l.SeqDelta = d
		if d > 0 {
			st.lastSeq, st.lastTS = ev.Seq, ev.TS
		} else {
			st.anomalies = append(st.anomalies, ev.TS)
		}
		st.anomalies = prune(st.anomalies, ev.TS, window)
		l.SeqAnomalies = len(st.anomalies)
	}

	if ev.Msg != "GLOBAL_POSITION_INT" {
		return
	}
	tb, ok := num(ev.Fields["time_boot_ms"])
	if !ok {
		return
	}
	c := e.clocks[ev.SysID]
	switch {
	case c == nil || ev.TS.Sub(c.newestTS) > resync:
		e.clocks[ev.SysID] = &clockState{newest: tb, newestTS: ev.TS}
	case tb < c.newest:
		l.ClockRegressed = true
		c.regressions = append(c.regressions, ev.TS)
	default:
		c.newest, c.newestTS = tb, ev.TS
	}
	c = e.clocks[ev.SysID]
	c.regressions = prune(c.regressions, ev.TS, window)
	l.ClockRegressions = len(c.regressions)
}

// rate counts HEARTBEATs per sysid and per source IP over the rate window.
func (e *Enricher) rate(ev *event.Event) {
	w := e.mission.Rates.Window
	e.hbSysID[ev.SysID] = append(prune(e.hbSysID[ev.SysID], ev.TS, w), ev.TS)
	e.hbSrcIP[ev.SrcIP] = append(prune(e.hbSrcIP[ev.SrcIP], ev.TS, w), ev.TS)
	ev.Rate = &event.Rate{
		HeartbeatSysID: round(float64(len(e.hbSysID[ev.SysID])) / w.Seconds()),
		HeartbeatSrcIP: round(float64(len(e.hbSrcIP[ev.SrcIP])) / w.Seconds()),
	}
}
