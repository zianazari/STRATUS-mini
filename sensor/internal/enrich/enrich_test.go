package enrich

import (
	"math"
	"testing"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/event"
)

func mission() *config.Mission {
	return &config.Mission{
		Swarm:          []config.System{{SysID: 1, Name: "alpha"}},
		GroundStations: []config.System{{SysID: 255, Name: "gcs"}},
		Kinematics:     config.Kinematics{DriftWindow: 5 * time.Second, MaxGap: 3 * time.Second},
		Link:           config.Link{ResyncAfter: 3 * time.Second, AnomalyWindow: 10 * time.Second},
		Rates:          config.Rates{Window: 2 * time.Second},
		SwarmCheck:     config.SwarmCheck{MaxAge: time.Second},
	}
}

const lat0, lon0 = 60.4518, 22.2666

// gpi builds a position event for a drone at (north, east) metres from the
// origin with velocity (vn, ve) m/s, at drone time t seconds.
func gpi(t, north, east, vn, ve float64) *event.Event {
	rad := math.Pi / 180
	lat := lat0 + north/earthRadius/rad
	lon := lon0 + east/(earthRadius*math.Cos(lat0*rad))/rad
	return &event.Event{SysID: 1, Msg: "GLOBAL_POSITION_INT", Fields: map[string]any{
		"time_boot_ms": uint32(t * 1000), "lat": int32(math.Round(lat * 1e7)), "lon": int32(math.Round(lon * 1e7)),
		"vx": int16(vn * 100), "vy": int16(ve * 100),
	}}
}

func TestRoles(t *testing.T) {
	e := New(mission())
	for sysid, want := range map[int]string{1: "swarm", 255: "gcs", 66: "unknown"} {
		ev := &event.Event{SysID: sysid, Msg: "HEARTBEAT"}
		e.Enrich(ev)
		if ev.Src.Role != want {
			t.Errorf("sysid %d: role %q, want %q", sysid, ev.Src.Role, want)
		}
	}
}

func TestStraightFlightIsConsistent(t *testing.T) {
	e := New(mission())
	var last *event.Event
	for i := range 40 { // 10 s at 4 Hz, 8 m/s north
		tt := float64(i) * 0.25
		last = gpi(tt, 8*tt, 0, 8, 0)
		e.Enrich(last)
	}
	k := last.Kin
	if k == nil {
		t.Fatal("no kinematics")
	}
	if math.Abs(k.ImpliedSpeed-8) > 0.2 || k.DriftM > 0.5 || k.WindowS < 5 || k.WindowS > 5.3 {
		t.Fatalf("kin = %+v", k)
	}
}

func TestJumpAndDrift(t *testing.T) {
	e := New(mission())
	for i := range 8 {
		tt := float64(i) * 0.25
		e.Enrich(gpi(tt, 8*tt, 0, 8, 0))
	}
	// 200 m east in one step while still reporting 8 m/s north.
	ev := gpi(2, 16, 200, 8, 0)
	e.Enrich(ev)
	if ev.Kin.ImpliedSpeed < 500 || ev.Kin.DriftM < 190 {
		t.Fatalf("jump not visible: %+v", ev.Kin)
	}

	// Slow drift: 3 m/s east that the velocity does not explain.
	e = New(mission())
	var last *event.Event
	for i := range 28 {
		tt := float64(i) * 0.25
		last = gpi(tt, 8*tt, 3*tt, 8, 0)
		e.Enrich(last)
	}
	if last.Kin.ImpliedSpeed > 9 || last.Kin.DriftM < 14 {
		t.Fatalf("drift should be small per step but large over the window: %+v", last.Kin)
	}
}

func TestOutOfOrderAndGaps(t *testing.T) {
	e := New(mission())
	e.Enrich(gpi(10, 0, 0, 8, 0))
	old := gpi(9, 500, 500, 8, 0) // older timestamp: ignored
	e.Enrich(old)
	if old.Kin != nil {
		t.Fatalf("out-of-order sample got kinematics: %+v", old.Kin)
	}
	far := gpi(20, 2000, 0, 8, 0) // 10 s later after link loss: history reset
	e.Enrich(far)
	if far.Kin != nil {
		t.Fatalf("sample after a gap should reset, got %+v", far.Kin)
	}
	next := gpi(20.25, 2002, 0, 8, 0)
	e.Enrich(next)
	if next.Kin == nil || next.Kin.DriftM > 0.5 {
		t.Fatalf("after reset: %+v", next.Kin)
	}
}

func TestCommandTarget(t *testing.T) {
	e := New(mission())
	for _, c := range []struct {
		sysid  int
		msg    string
		target uint8
		want   string // "" = no cmd block
	}{
		{4, "COMMAND_LONG", 4, "self"},
		{1, "COMMAND_LONG", 0, "broadcast"},
		{66, "COMMAND_INT", 2, "other"},
		{255, "SET_POSITION_TARGET_GLOBAL_INT", 3, "other"},
		{2, "COMMAND_ACK", 255, ""}, // a reply, not a command
	} {
		ev := &event.Event{SysID: c.sysid, Msg: c.msg, Fields: map[string]any{"target_system": c.target}}
		e.Enrich(ev)
		got := ""
		if ev.Cmd != nil {
			got = ev.Cmd.Target
		}
		if got != c.want {
			t.Errorf("sysid %d %s to %d: cmd.target %q, want %q", c.sysid, c.msg, c.target, got, c.want)
		}
	}
}
