// Package gcs is the swarm's ground station for PX4 SITL (sysid 255). It
// takes off the four PX4 drones and flies them along the same route and
// diamond formation as the Go simulator (package swarm), so the sensor's
// mission config fits both.
//
// How it flies them: PX4 "offboard" mode follows position setpoints that an
// outside computer streams to it. The ground station sends every drone a
// SET_POSITION_TARGET_GLOBAL_INT ten times a second: the drone's slot on the
// moving formation, plus the formation's velocity as a feed-forward term so
// PX4 does not trail behind. PX4 only accepts the switch to offboard while
// setpoints are already streaming, so the order is: stream, switch mode, arm.
//
// It also recovers drones, the way an operator would: a drone that has left
// offboard mode (an injected NAV_LAND, say) or was disarmed is put back into
// offboard and re-armed after a short pause, and climbs back into its slot.
package gcs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/message"

	"stratus-mini/simulator/link"
	"stratus-mini/simulator/swarm"
)

const (
	SysID  = 255
	CompID = 190 // MAV_COMP_ID_MISSIONPLANNER

	setpointHz   = 10
	rampSeconds  = 8.0 // the formation accelerates from 0 to swarm.Speed over this time
	recoverAfter = 3 * time.Second
	commandEvery = time.Second

	// PX4 packs its flight mode into HEARTBEAT.custom_mode: main mode in
	// bits 16-23, sub mode in bits 24-31 (px4_custom_mode.h).
	px4MainOffboard = 6
	px4MainAuto     = 4
)

var px4Main = map[uint32]string{1: "manual", 2: "altctl", 3: "posctl", 4: "auto", 5: "acro", 6: "offboard", 7: "stabilized", 8: "rattitude"}
var px4AutoSub = map[uint32]string{1: "ready", 2: "takeoff", 3: "hold", 4: "mission", 5: "rtl", 6: "land", 8: "follow", 9: "precland"}

// ModeName renders a PX4 custom_mode, e.g. "offboard" or "auto.land".
func ModeName(custom uint32) string {
	main, sub := (custom>>16)&0xff, (custom>>24)&0xff
	name, ok := px4Main[main]
	if !ok {
		return fmt.Sprintf("mode-%d", main)
	}
	if main == px4MainAuto {
		if s, ok := px4AutoSub[sub]; ok {
			return name + "." + s
		}
	}
	return name
}

// Options configure the ground station.
type Options struct {
	Radio  string // radio channel UDP address
	HTTP   string // status API address, "" = none
	Log    io.Writer
	Drones []*swarm.Drone // default swarm.Formation()
}

// Drone is what the ground station knows about one drone.
type Drone struct {
	SysID     int     `json:"sysid"`
	Name      string  `json:"name"`
	Seen      bool    `json:"seen"`
	Armed     bool    `json:"armed"`
	Mode      string  `json:"mode"`
	AltRel    float64 `json:"alt_rel_m"`
	SlotError float64 `json:"slot_error_m"` // horizontal distance from its formation slot
	HasPos    bool    `json:"has_position"`
	Recovers  int     `json:"recoveries"`
	Speed     float64 `json:"speed_mps"`
	ClockRate float64 `json:"clock_rate"` // PX4 time per wall-clock time; below 1 means the simulation runs slow

	clockBoot float64
	clockWall time.Time

	custom      uint32
	lat, lon    float64
	lastHB      time.Time
	lastCommand time.Time
	badSince    time.Time
	flying      bool // has reached the formation once
	recovering  bool
	slot        *swarm.Drone
}

// Status is the GCS's view, served on /status.
type Status struct {
	Phase  string   `json:"phase"`   // waiting, takeoff, formation
	RouteS float64  `json:"route_s"` // position on the route, in drone-clock seconds
	Speed  float64  `json:"formation_speed_mps"`
	Ready  bool     `json:"ready"` // all drones in offboard, at altitude, in their slots
	Drones []*Drone `json:"drones"`
}

// GCS is the ground station.
type GCS struct {
	o    Options
	conn *net.UDPConn
	snd  *link.Sender

	mu     sync.Mutex
	drones map[int]*Drone
	phase  string
	tau    float64 // route time, in swarm.TruePosition's units
	speedF float64 // 0..1, the ramp
	start  time.Time
}

// New connects to the radio channel.
func New(o Options) (*GCS, error) {
	if o.Log == nil {
		o.Log = io.Discard
	}
	if o.Drones == nil {
		o.Drones = swarm.Formation()
	}
	ra, err := net.ResolveUDPAddr("udp", o.Radio)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return nil, err
	}
	g := &GCS{o: o, conn: conn, snd: link.FromConn(conn, SysID, CompID), drones: map[int]*Drone{}, phase: "waiting", start: time.Now()}
	for _, d := range o.Drones {
		g.drones[d.SysID] = &Drone{SysID: d.SysID, Name: d.Name, slot: d}
	}
	return g, nil
}

// Run flies until ctx is cancelled.
func (g *GCS) Run(ctx context.Context) error {
	defer g.conn.Close()
	if g.o.HTTP != "" {
		srv := &http.Server{Addr: g.o.HTTP, Handler: g.handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.ListenAndServe() }()
		defer srv.Close()
	}
	go g.receive(ctx)

	tk := time.NewTicker(time.Second / setpointHz)
	defer tk.Stop()
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-tk.C:
		}
		if err := g.step(i); err != nil {
			fmt.Fprintf(g.o.Log, "gcs: %v\n", err)
		}
	}
}

func (g *GCS) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.Status())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

// Status returns a snapshot.
func (g *GCS) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := Status{Phase: g.phase, RouteS: math.Round(g.tau*10) / 10, Speed: math.Round(g.speedF*swarm.Speed*10) / 10, Ready: g.phase == "formation"}
	for _, d := range g.drones {
		c := *d
		st.Drones = append(st.Drones, &c)
		if !(d.Armed && d.custom>>16&0xff == px4MainOffboard && math.Abs(d.AltRel-swarm.AltRel) < 5 && d.SlotError < 10) {
			st.Ready = false
		}
	}
	sort.Slice(st.Drones, func(i, j int) bool { return st.Drones[i].SysID < st.Drones[j].SysID })
	return st
}

func (g *GCS) receive(ctx context.Context) {
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		_ = g.conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := g.conn.Read(buf)
		if err != nil {
			continue
		}
		frames, _ := link.Decode(buf[:n])
		g.mu.Lock()
		for _, f := range frames {
			d := g.drones[int(f.SysID)]
			if d == nil || f.CompID != 1 {
				continue
			}
			switch m := f.Msg.(type) {
			case *common.MessageHeartbeat:
				d.Seen = true
				d.lastHB = time.Now()
				d.Armed = m.BaseMode&common.MAV_MODE_FLAG_SAFETY_ARMED != 0
				d.custom = m.CustomMode
				d.Mode = ModeName(m.CustomMode)
			case *common.MessageGlobalPositionInt:
				d.HasPos = true
				d.lat, d.lon = float64(m.Lat)/1e7, float64(m.Lon)/1e7
				d.AltRel = math.Round(float64(m.RelativeAlt)/100) / 10
				d.Speed = math.Round(math.Hypot(float64(m.Vx), float64(m.Vy))) / 100
				now := time.Now()
				if d.clockWall.IsZero() {
					d.clockBoot, d.clockWall = float64(m.TimeBootMs), now
				} else if w := now.Sub(d.clockWall); w >= 10*time.Second {
					d.ClockRate = math.Round((float64(m.TimeBootMs)-d.clockBoot)/float64(w.Milliseconds())*1000) / 1000
					d.clockBoot, d.clockWall = float64(m.TimeBootMs), now
				}
			case *common.MessageCommandAck:
				if m.TargetSystem == SysID && m.Result != common.MAV_RESULT_ACCEPTED && m.Result != common.MAV_RESULT_IN_PROGRESS {
					fmt.Fprintf(g.o.Log, "gcs: %s refused %s: %s\n", d.Name, m.Command, m.Result)
				}
			}
		}
		g.mu.Unlock()
	}
}

// step runs at setpointHz.
func (g *GCS) step(i int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	dt := 1.0 / setpointHz

	if i%setpointHz == 0 {
		if err := g.send(&common.MessageHeartbeat{Type: common.MAV_TYPE_GCS, Autopilot: common.MAV_AUTOPILOT_INVALID,
			SystemStatus: common.MAV_STATE_ACTIVE, MavlinkVersion: 3}); err != nil {
			return err
		}
	}

	switch g.phase {
	case "waiting":
		ready := 0
		for _, d := range g.drones {
			if d.Seen && d.HasPos && now.Sub(d.lastHB) < 3*time.Second {
				ready++
			}
		}
		if ready == len(g.drones) {
			g.phase = "takeoff"
			fmt.Fprintf(g.o.Log, "gcs: all %d drones on the link with a position fix; taking off\n", ready)
		}
	case "takeoff":
		up := 0
		for _, d := range g.drones {
			if d.flying {
				up++
			}
		}
		if up == len(g.drones) {
			g.phase = "formation"
			fmt.Fprintln(g.o.Log, "gcs: all drones at altitude; the formation starts moving")
		}
	case "formation":
		// The route runs on the drones' clock, not the wall clock: PX4 SIH
		// in Docker was measured running at about 0.8x real time, and a
		// route timed by the wall clock then asks for more speed than the
		// drones have in their own time.
		g.speedF = math.Min(1, g.speedF+dt/rampSeconds)
		g.tau += g.speedF * dt * g.clockRate()
	}
	if g.phase == "waiting" {
		return nil
	}

	for _, d := range g.drones {
		pos := func(t float64) (float64, float64) { return d.slot.TruePosition(t) }
		n, e := pos(g.tau)
		vn, ve := swarm.Velocity(pos, g.tau)
		vn, ve = vn*g.speedF, ve*g.speedF
		lat, lon := swarm.LatLon(n, e)
		if d.HasPos {
			d.SlotError = math.Round(metres(d.lat, d.lon, float64(lat)/1e7, float64(lon)/1e7)*10) / 10
		}
		if err := g.send(&common.MessageSetPositionTargetGlobalInt{
			TimeBootMs:   uint32(now.Sub(g.start).Milliseconds()),
			TargetSystem: uint8(d.SysID), TargetComponent: 1,
			CoordinateFrame: common.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT,
			TypeMask: common.POSITION_TARGET_TYPEMASK_AX_IGNORE | common.POSITION_TARGET_TYPEMASK_AY_IGNORE |
				common.POSITION_TARGET_TYPEMASK_AZ_IGNORE | common.POSITION_TARGET_TYPEMASK_YAW_IGNORE |
				common.POSITION_TARGET_TYPEMASK_YAW_RATE_IGNORE,
			LatInt: lat, LonInt: lon, Alt: float32(swarm.AltRel),
			Vx: float32(vn), Vy: float32(ve),
		}); err != nil {
			return err
		}
		if err := g.supervise(d, now); err != nil {
			return err
		}
	}
	return nil
}

// supervise puts a drone into offboard and arms it, at most once per
// commandEvery. A drone that was already flying gets recoverAfter of grace
// first, the way an operator notices and reacts.
func (g *GCS) supervise(d *Drone, now time.Time) error {
	offboard := d.custom>>16&0xff == px4MainOffboard
	if d.Armed && offboard {
		d.badSince, d.recovering = time.Time{}, false
		if !d.flying && math.Abs(d.AltRel-swarm.AltRel) < 3 {
			d.flying = true
			fmt.Fprintf(g.o.Log, "gcs: %s is at %.0f m in offboard\n", d.Name, d.AltRel)
		}
		return nil
	}
	if d.flying {
		if d.badSince.IsZero() {
			d.badSince = now
			fmt.Fprintf(g.o.Log, "gcs: %s left the formation (mode %s, armed %v)\n", d.Name, d.Mode, d.Armed)
		}
		if now.Sub(d.badSince) < recoverAfter {
			return nil
		}
	}
	if now.Sub(d.lastCommand) < commandEvery {
		return nil
	}
	d.lastCommand = now
	if d.flying && !d.recovering {
		d.recovering = true
		d.Recovers++
		fmt.Fprintf(g.o.Log, "gcs: recovering %s: offboard + arm\n", d.Name)
	}
	if !offboard {
		if err := g.send(&common.MessageCommandLong{TargetSystem: uint8(d.SysID), TargetComponent: 1,
			Command: common.MAV_CMD_DO_SET_MODE, Param1: float32(common.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED), Param2: px4MainOffboard}); err != nil {
			return err
		}
	}
	if !d.Armed {
		return g.send(&common.MessageCommandLong{TargetSystem: uint8(d.SysID), TargetComponent: 1,
			Command: common.MAV_CMD_COMPONENT_ARM_DISARM, Param1: 1})
	}
	return nil
}

// clockRate is the median measured PX4 clock rate, 1 until measured.
// Called with g.mu held.
func (g *GCS) clockRate() float64 {
	var r []float64
	for _, d := range g.drones {
		if d.ClockRate > 0 {
			r = append(r, d.ClockRate)
		}
	}
	if len(r) == 0 {
		return 1
	}
	sort.Float64s(r)
	return r[len(r)/2]
}

func (g *GCS) send(m message.Message) error { return g.snd.Send(m) }

func metres(lat1, lon1, lat2, lon2 float64) float64 {
	const R = 6371000.0
	rad := math.Pi / 180
	dn := (lat2 - lat1) * rad * R
	de := (lon2 - lon1) * rad * R * math.Cos((lat1+lat2)/2*rad)
	return math.Hypot(dn, de)
}
