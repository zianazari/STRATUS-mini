// Package scenario defines the attacks and the benign near-misses the
// simulator mixes into normal swarm traffic. Each scenario states which
// alerts the sensor must raise (Expect) and which it may raise as a side
// effect (Allow). Anything else is a false positive. A benign scenario
// expects nothing. `simulator attack` replays them all and fails on any
// miss, false alarm or sensor crash.
package scenario

import (
	"math"
	"math/rand/v2"
	"sort"
	"time"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/message"

	"stratus-mini/simulator/link"
	"stratus-mini/simulator/swarm"
)

func mustEncode(sysID uint8, m message.Message) []byte {
	b, err := link.Encode(sysID, 1, 0, m)
	if err != nil {
		panic(err)
	}
	return b
}

// Kind separates attacks from benign traffic.
type Kind string

const (
	Attack Kind = "attack"
	Benign Kind = "benign"
)

// Expect is one alert (rule and sysid on the alert).
type Expect struct {
	RuleID string
	SysID  int
}

// World is what an action can use to send traffic. Actions run in their own
// goroutine, so they may take time (a flood, a slow replay).
type World interface {
	// Send sends msg from a system: a swarm drone, the ground station (255)
	// or any other ID, which gets its own socket like a separate radio.
	Send(sysID, compID uint8, msg message.Message) error
	// SendRaw sends bytes unchanged from a named extra socket ("attacker").
	SendRaw(socket string, data []byte) error
	// Captured returns the last n datagrams a system sent (what a
	// passive eavesdropper on the link would have recorded).
	Captured(sysID uint8, n int) [][]byte
}

// Action is a one-off event at a time relative to the scenario start.
type Action struct {
	At    float64
	Label string
	Do    func(w World) error
}

// Scenario is one story. All hooks take ts = seconds since the scenario
// started (negative before it starts) and may be nil.
type Scenario struct {
	Name        string
	Kind        Kind
	Description string
	Duration    time.Duration // how long the scenario runs after the warm-up
	Expect      []Expect
	Allow       []Expect
	// MinMalformed: the sensor must count at least this many undecodable datagrams.
	MinMalformed uint64

	// Spoof shifts the position a drone *reports*. With SpoofVelocity the
	// reported velocity follows the shifted track (a careful spoofer);
	// without it the velocity stays true (a crude one).
	Spoof         func(sysID int, ts float64) (dn, de float64)
	SpoofVelocity bool
	// Manoeuvre shifts where a drone *really* flies; velocity follows.
	// It receives the drone's unmodified position so it can steer relative to it.
	Manoeuvre func(sysID int, ts, n, e float64) (dn, de float64)
	// Drop loses a drone's packet on the radio link.
	Drop func(sysID int, ts float64, r *rand.Rand) bool

	Actions []Action
}

// All returns every scenario, attacks first, then by name.
func All() []*Scenario {
	s := []*Scenario{
		gpsJump(), gpsDrift(), gpsDragOff(), commandInjection(), telemetryReplay(),
		heartbeatFlood(), geofenceBreach(), malformedPackets(), knownBadSender(),
		evasiveManoeuvre(), gcsCommand(), gcsReconnect(), packetLoss(), unlistedVisitor(),
	}
	sort.SliceStable(s, func(i, j int) bool {
		if s[i].Kind != s[j].Kind {
			return s[i].Kind == Attack
		}
		return s[i].Name < s[j].Name
	})
	return s
}

// ByName finds a scenario.
func ByName(name string) *Scenario {
	for _, s := range All() {
		if s.Name == name {
			return s
		}
	}
	return nil
}

func only(id int, f func(ts float64) (float64, float64)) func(int, float64) (float64, float64) {
	return func(sysID int, ts float64) (float64, float64) {
		if sysID != id || ts < 0 {
			return 0, 0
		}
		return f(ts)
	}
}

func gpsJump() *Scenario {
	return &Scenario{
		Name: "gps-jump", Kind: Attack, Duration: 4 * time.Second,
		Description: "charlie's GNSS is spoofed: its reported position jumps 250 m east, velocity unchanged",
		Expect:      []Expect{{"gps-spoof-kinematic", 3}, {"swarm-position-inconsistent", 3}},
		Allow:       []Expect{{"geofence-violation", 3}}, // the fake position may be outside the fence
		Spoof:       only(3, func(float64) (float64, float64) { return 0, 250 }),
	}
}

func gpsDrift() *Scenario {
	return &Scenario{
		Name: "gps-drift", Kind: Attack, Duration: 14 * time.Second,
		Description: "charlie's reported position is dragged east at 3 m/s; its velocity does not follow",
		Expect:      []Expect{{"gps-spoof-kinematic", 3}, {"swarm-position-inconsistent", 3}},
		Allow:       []Expect{{"geofence-violation", 3}},
		Spoof:       only(3, func(ts float64) (float64, float64) { return 0, 3 * ts }),
	}
}

func gpsDragOff() *Scenario {
	return &Scenario{
		Name: "gps-dragoff", Kind: Attack, Duration: 14 * time.Second,
		Description: "delta is spoofed carefully: position dragged east up to 4 m/s and its velocity follows, " +
			"so only its neighbours can tell",
		Expect: []Expect{{"swarm-position-inconsistent", 4}},
		Allow:  []Expect{{"gps-spoof-kinematic", 4}, {"geofence-violation", 4}},
		Spoof: only(4, func(ts float64) (float64, float64) {
			if ts < 4 {
				return 0, 0.5 * ts * ts // accelerate at 1 m/s^2
			}
			return 0, 8 + 4*(ts-4)
		}),
		SpoofVelocity: true,
	}
}

func commandInjection() *Scenario {
	disarm := &common.MessageCommandLong{
		TargetSystem: 2, TargetComponent: 1, Command: common.MAV_CMD_COMPONENT_ARM_DISARM,
		Param1: 0, Param2: 21196, // 0 = disarm, 21196 = force, even in flight
	}
	land := &common.MessageCommandLong{TargetSystem: 4, TargetComponent: 1, Command: common.MAV_CMD_NAV_LAND}
	send := func(m message.Message) func(World) error {
		return func(w World) error { return w.Send(66, 190, m) }
	}
	return &Scenario{
		Name: "command-injection", Kind: Attack, Duration: 5 * time.Second,
		Description: "an unknown system (sysid 66) force-disarms bravo, retries twice, then orders delta to land",
		Expect:      []Expect{{"unauthorized-command", 66}},
		// Once an analyst has put sysid 66 on the MISP blocklist (the demo
		// in docs/misp.md does), the intel match is correct too.
		Allow: []Expect{{"known-bad-sender", 66}},
		Actions: []Action{
			{At: 0, Label: "sysid 66 -> bravo: COMMAND_LONG ARM_DISARM force-disarm", Do: send(disarm)},
			{At: 0.5, Label: "sysid 66 -> bravo: retry", Do: send(disarm)},
			{At: 1.0, Label: "sysid 66 -> bravo: retry", Do: send(disarm)},
			{At: 3.0, Label: "sysid 66 -> delta: COMMAND_LONG NAV_LAND", Do: send(land)},
		},
	}
}

func telemetryReplay() *Scenario {
	return &Scenario{
		Name: "telemetry-replay", Kind: Attack, Duration: 5 * time.Second,
		Description: "an eavesdropper re-sends 24 of bravo's recorded frames from another port while bravo keeps flying",
		Expect:      []Expect{{"telemetry-replay", 2}},
		Actions: []Action{{At: 0, Label: "attacker replays bravo's last 24 frames over 2 s", Do: func(w World) error {
			for _, b := range w.Captured(2, 24) {
				if err := w.SendRaw("attacker", b); err != nil {
					return err
				}
				time.Sleep(time.Second / 12)
			}
			return nil
		}}},
	}
}

func heartbeatFlood() *Scenario {
	return &Scenario{
		Name: "heartbeat-flood", Kind: Attack, Duration: 5 * time.Second,
		Description: "sysid 77 sends 300 HEARTBEATs per second for 3 s",
		Expect:      []Expect{{"heartbeat-flood", 77}},
		Actions: []Action{{At: 0, Label: "sysid 77 floods HEARTBEAT at 300/s for 3 s", Do: func(w World) error {
			hb := &common.MessageHeartbeat{Type: common.MAV_TYPE_GCS, Autopilot: common.MAV_AUTOPILOT_INVALID, MavlinkVersion: 3}
			for range 30 { // 30 bursts of 30, 100 ms apart
				for range 30 {
					if err := w.Send(77, 190, hb); err != nil {
						return err
					}
				}
				time.Sleep(100 * time.Millisecond)
			}
			return nil
		}}},
	}
}

// heartbeats sends n HEARTBEATs at 1 Hz from sysid, like an idle drone.
func heartbeats(sysID uint8, n int) func(World) error {
	return func(w World) error {
		hb := &common.MessageHeartbeat{Type: common.MAV_TYPE_QUADROTOR, Autopilot: common.MAV_AUTOPILOT_PX4,
			BaseMode: common.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, SystemStatus: common.MAV_STATE_STANDBY, MavlinkVersion: 3}
		for i := range n {
			if i > 0 {
				time.Sleep(time.Second)
			}
			if err := w.Send(sysID, 1, hb); err != nil {
				return err
			}
		}
		return nil
	}
}

// knownBadSender needs threat intelligence: sysid 99 is on the blocklist in
// config/intel-seed.yaml, which the sensor gets from MISP (Docker stack) or
// from INTEL_FILE (local runs).
func knownBadSender() *Scenario {
	return &Scenario{
		Name: "known-bad-sender", Kind: Attack, Duration: 5 * time.Second,
		Description: "sysid 99, on the blocklist (an airframe lost earlier), comes back on the link and only sends HEARTBEATs",
		Expect:      []Expect{{"known-bad-sender", 99}},
		Actions:     []Action{{At: 0, Label: "sysid 99 sends HEARTBEAT at 1 Hz for 4 s", Do: heartbeats(99, 4)}},
	}
}

func unlistedVisitor() *Scenario {
	return &Scenario{
		Name: "unlisted-visitor", Kind: Benign, Duration: 5 * time.Second,
		Description: "sysid 98, unknown to the mission but not on the blocklist, sends HEARTBEATs (a neighbouring operator's drone)",
		Actions:     []Action{{At: 0, Label: "sysid 98 sends HEARTBEAT at 1 Hz for 4 s", Do: heartbeats(98, 4)}},
	}
}

func geofenceBreach() *Scenario {
	return &Scenario{
		Name: "geofence-breach", Kind: Attack, Duration: 13 * time.Second,
		Description: "delta really leaves the formation and flies east at 12 m/s, through the geofence (flyaway or hijack)",
		Expect:      []Expect{{"geofence-violation", 4}, {"swarm-position-inconsistent", 4}},
		Manoeuvre: func(id int, ts, _, _ float64) (float64, float64) {
			if id != 4 || ts < 0 {
				return 0, 0
			}
			if ts < 4 {
				return 0, 1.5 * ts * ts // accelerate at 3 m/s^2 to 12 m/s
			}
			return 0, 24 + 12*(ts-4)
		},
	}
}

func malformedPackets() *Scenario {
	payloads := func() [][]byte {
		r := rand.New(rand.NewPCG(7, 7))
		hb := mustEncode(1, &common.MessageHeartbeat{Type: common.MAV_TYPE_QUADROTOR})
		gpi := mustEncode(3, &common.MessageGlobalPositionInt{Lat: 604380000, Lon: 221500000})
		badCRC := append([]byte(nil), hb...)
		badCRC[len(badCRC)-1] ^= 0xff
		big := make([]byte, 9000)
		for i := range big {
			big[i] = byte(r.IntN(256))
		}
		big[0] = 0x00 // not a MAVLink magic byte
		p := [][]byte{
			{},                     // empty datagram
			[]byte("hello, drone"), // not MAVLink at all
			gpi[:len(gpi)/2],       // truncated frame
			badCRC,                 // corrupted checksum
			{0xfd, 0xff, 0, 0, 7, 1, 1, 33, 0, 0, 1, 2, 3}, // claims 255 payload bytes, has 3
			{0xfe, 0x09, 0x01}, // MAVLink 1 header, cut short
			big,                // 9 kB of noise
		}
		for range 200 { // short random datagrams
			b := make([]byte, 1+r.IntN(300))
			for i := range b {
				b[i] = byte(r.IntN(256))
			}
			if b[0] == 0xfd || b[0] == 0xfe {
				b[0] = 0x00 // keep every one undecodable, so the count is exact
			}
			p = append(p, b)
		}
		return p
	}()
	return &Scenario{
		Name: "malformed-packets", Kind: Attack, Duration: 3 * time.Second,
		Description: "207 undecodable datagrams (empty, truncated, bad CRC, lying length, 9 kB noise, random bytes); the sensor must count the 206 non-empty ones and keep running",
		// Every datagram except the empty one must be counted. Docker
		// Desktop's UDP port forwarding drops zero-length datagrams before
		// they reach the container (measured: 0 of 1 arrive, while 1-byte
		// and 9 kB ones do), so against make up the sensor never sees it.
		// The empty case is still covered by the local run and by
		// internal/mav's decoder tests.
		MinMalformed: uint64(len(payloads) - 1),
		Actions: []Action{{At: 0, Label: "fuzzer sends 207 malformed datagrams", Do: func(w World) error {
			for _, b := range payloads {
				if err := w.SendRaw("fuzzer", b); err != nil {
					return err
				}
				time.Sleep(2 * time.Millisecond)
			}
			return nil
		}}},
	}
}

func evasiveManoeuvre() *Scenario {
	const amp, dur = 20.0, 4.0 // 20 m sideways and back in 4 s: ~17 m/s peak, ~2.5 g
	return &Scenario{
		Name: "evasive-manoeuvre", Kind: Benign, Duration: 6 * time.Second,
		Description: "bravo dodges 20 m sideways and back in 4 s (fast but physically possible)",
		Manoeuvre: func(id int, ts, _, _ float64) (float64, float64) {
			if id != 2 || ts < 0 || ts > dur {
				return 0, 0
			}
			s := math.Sin(math.Pi * ts / dur)
			return 0, amp * s * s
		},
	}
}

func gcsCommand() *Scenario {
	speed := &common.MessageCommandLong{TargetSystem: 0, TargetComponent: 0, Command: common.MAV_CMD_DO_CHANGE_SPEED,
		Param1: 1, Param2: 6, Param3: -1}
	return &Scenario{
		Name: "gcs-command", Kind: Benign, Duration: 3 * time.Second,
		Description: "the ground station (sysid 255) broadcasts DO_CHANGE_SPEED and every drone acknowledges",
		Actions: []Action{
			{At: 0, Label: "gcs -> all: COMMAND_LONG DO_CHANGE_SPEED 6 m/s", Do: func(w World) error {
				return w.Send(255, 190, speed)
			}},
			{At: 0.25, Label: "drones -> gcs: COMMAND_ACK accepted", Do: func(w World) error {
				for _, d := range swarm.Formation() {
					ack := &common.MessageCommandAck{Command: common.MAV_CMD_DO_CHANGE_SPEED,
						Result: common.MAV_RESULT_ACCEPTED, TargetSystem: 255, TargetComponent: 190}
					if err := w.Send(uint8(d.SysID), 1, ack); err != nil {
						return err
					}
				}
				return nil
			}},
		},
	}
}

func gcsReconnect() *Scenario {
	return &Scenario{
		Name: "gcs-reconnect", Kind: Benign, Duration: 4 * time.Second,
		Description: "the ground station reconnects and sends six HEARTBEATs in half a second",
		Actions: []Action{{At: 0, Label: "gcs sends 6 HEARTBEATs in 0.5 s", Do: func(w World) error {
			hb := &common.MessageHeartbeat{Type: common.MAV_TYPE_GCS, Autopilot: common.MAV_AUTOPILOT_INVALID,
				SystemStatus: common.MAV_STATE_ACTIVE, MavlinkVersion: 3}
			for range 6 {
				if err := w.Send(255, 190, hb); err != nil {
					return err
				}
				time.Sleep(100 * time.Millisecond)
			}
			return nil
		}}},
	}
}

func packetLoss() *Scenario {
	return &Scenario{
		Name: "packet-loss", Kind: Benign, Duration: 10 * time.Second,
		Description: "alpha loses 1.5 s of packets and the whole link drops 5% at random",
		Drop: func(id int, ts float64, r *rand.Rand) bool {
			if ts < 0 || ts > 10 {
				return false
			}
			if id == 1 && ts >= 2 && ts < 3.5 {
				return true
			}
			return r.Float64() < 0.05
		},
	}
}
