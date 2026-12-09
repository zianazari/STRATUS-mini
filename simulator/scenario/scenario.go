// Package scenario defines the attacks and the benign near-misses the
// simulator mixes into normal swarm traffic. Each scenario states what the
// sensor must raise (Expect); a benign scenario expects nothing. In M2
// `simulator attack` replays them all and fails on any miss or false alarm.
package scenario

import (
	"math"
	"math/rand/v2"
	"sort"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/message"

	"stratus-mini/simulator/swarm"
)

// Kind separates attacks from benign traffic.
type Kind string

const (
	Attack Kind = "attack"
	Benign Kind = "benign"
)

// Expect is one alert the sensor must raise.
type Expect struct {
	RuleID string
	SysID  int
}

// World is what an action can use to send traffic.
type World interface {
	// Send sends msg from a system: a swarm drone, the ground station (255)
	// or any other ID, which gets its own socket like a separate attacker radio.
	Send(sysID, compID uint8, msg message.Message) error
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
	Expect      []Expect

	// Spoof shifts the position a drone *reports*; its velocity is left
	// alone, as a crude GNSS spoof would.
	Spoof func(sysID int, ts float64) (dn, de float64)
	// Manoeuvre shifts where a drone *really* flies; velocity follows, so
	// the reports stay physically consistent.
	Manoeuvre func(sysID int, ts float64) (dn, de float64)
	// Drop loses a drone's packet on the radio link.
	Drop func(sysID int, ts float64, r *rand.Rand) bool

	Actions []Action
}

// All returns every scenario, by name.
func All() []*Scenario {
	s := []*Scenario{
		gpsJump(), gpsDrift(), commandInjection(),
		evasiveManoeuvre(), gcsCommand(), packetLoss(),
	}
	sort.Slice(s, func(i, j int) bool { return s[i].Name < s[j].Name })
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

func gpsJump() *Scenario {
	return &Scenario{
		Name: "gps-jump", Kind: Attack,
		Description: "charlie's GNSS is spoofed: its reported position jumps 250 m east and stays there, velocity unchanged",
		Expect:      []Expect{{"gps-spoof-kinematic", 3}},
		Spoof: func(id int, ts float64) (float64, float64) {
			if id == 3 && ts >= 0 {
				return 0, 250
			}
			return 0, 0
		},
	}
}

func gpsDrift() *Scenario {
	return &Scenario{
		Name: "gps-drift", Kind: Attack,
		Description: "charlie's reported position is dragged east at 3 m/s; each step looks plausible, its velocity does not agree",
		Expect:      []Expect{{"gps-spoof-kinematic", 3}},
		Spoof: func(id int, ts float64) (float64, float64) {
			if id == 3 && ts >= 0 {
				return 0, 3 * math.Min(ts, 15)
			}
			return 0, 0
		},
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
		Name: "command-injection", Kind: Attack,
		Description: "an unknown system (sysid 66) force-disarms bravo, retries twice, then orders delta to land",
		Expect:      []Expect{{"unauthorized-command", 66}},
		Actions: []Action{
			{At: 0, Label: "sysid 66 -> bravo: COMMAND_LONG ARM_DISARM force-disarm", Do: send(disarm)},
			{At: 0.5, Label: "sysid 66 -> bravo: retry", Do: send(disarm)},
			{At: 1.0, Label: "sysid 66 -> bravo: retry", Do: send(disarm)},
			{At: 3.0, Label: "sysid 66 -> delta: COMMAND_LONG NAV_LAND", Do: send(land)},
		},
	}
}

func evasiveManoeuvre() *Scenario {
	const amp, dur = 20.0, 4.0 // 20 m sideways and back in 4 s: ~17 m/s peak, ~2.5 g
	return &Scenario{
		Name: "evasive-manoeuvre", Kind: Benign,
		Description: "bravo dodges 20 m sideways and back in 4 s (fast but physically possible)",
		Manoeuvre: func(id int, ts float64) (float64, float64) {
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
		Name: "gcs-command", Kind: Benign,
		Description: "the ground station (sysid 255) broadcasts DO_CHANGE_SPEED and every drone acknowledges",
		Actions: []Action{
			{At: 0, Label: "gcs -> all: COMMAND_LONG DO_CHANGE_SPEED 6 m/s", Do: func(w World) error {
				return w.Send(255, 190, speed)
			}},
			{At: 0.2, Label: "drones -> gcs: COMMAND_ACK accepted", Do: func(w World) error {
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

func packetLoss() *Scenario {
	return &Scenario{
		Name: "packet-loss", Kind: Benign,
		Description: "alpha loses 1.5 s of packets and the whole link drops 5% at random for 10 s",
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
