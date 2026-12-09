// Package sim runs the swarm in real time and sends its MAVLink traffic:
// per drone GLOBAL_POSITION_INT at 4 Hz, HEARTBEAT and SYS_STATUS at 1 Hz,
// plus the ground station's HEARTBEAT, with an optional scenario mixed in.
package sim

import (
	"context"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"time"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/message"

	"stratus-mini/simulator/link"
	"stratus-mini/simulator/scenario"
	"stratus-mini/simulator/swarm"
)

const (
	posHz      = 4
	tick       = time.Second / posHz
	gcsSysID   = 255
	gcsCompID  = 190 // MAV_COMP_ID_MISSIONPLANNER
	background = 0.01
)

// Options configure one run.
type Options struct {
	Target   string             // sensor UDP address
	Duration time.Duration      // 0 = until cancelled
	Scenario *scenario.Scenario // nil = benign traffic only
	Start    time.Duration      // when the scenario begins
	Seed     uint64
	Log      io.Writer
}

// Sim holds the senders.
type Sim struct {
	o       Options
	drones  []*swarm.Drone
	senders map[uint8]*link.Sender
	rand    *rand.Rand
}

// Run blocks until the duration has passed or ctx is cancelled.
func Run(ctx context.Context, o Options) error {
	if o.Log == nil {
		o.Log = io.Discard
	}
	s := &Sim{o: o, drones: swarm.Formation(), senders: map[uint8]*link.Sender{},
		rand: rand.New(rand.NewPCG(o.Seed, o.Seed^0x5eed))}
	defer func() {
		for _, snd := range s.senders {
			snd.Close()
		}
	}()
	return s.loop(ctx)
}

// Send implements scenario.World.
func (s *Sim) Send(sysID, compID uint8, msg message.Message) error {
	snd, err := s.sender(sysID, compID)
	if err != nil {
		return err
	}
	return snd.Send(msg)
}

func (s *Sim) sender(sysID, compID uint8) (*link.Sender, error) {
	if snd, ok := s.senders[sysID]; ok {
		return snd, nil
	}
	snd, err := link.Dial(s.o.Target, sysID, compID)
	if err != nil {
		return nil, err
	}
	snd.Seq = uint8(s.rand.IntN(256)) // links do not start at 0 in the middle of a flight
	s.senders[sysID] = snd
	return snd, nil
}

func (s *Sim) loop(ctx context.Context) error {
	sc := s.o.Scenario
	start := s.o.Start.Seconds()
	done := make([]bool, 0)
	if sc != nil {
		done = make([]bool, len(sc.Actions))
		fmt.Fprintf(s.o.Log, "scenario %s (%s): %s\n", sc.Name, sc.Kind, sc.Description)
	}
	tk := time.NewTicker(tick)
	defer tk.Stop()
	announced := false
	for i := 0; ; i++ {
		t := float64(i) / posHz
		if s.o.Duration > 0 && t >= s.o.Duration.Seconds() {
			fmt.Fprintf(s.o.Log, "t=%5.1fs done\n", t)
			return nil
		}
		ts := t - start
		if sc != nil && !announced && ts >= 0 {
			announced = true
			fmt.Fprintf(s.o.Log, "t=%5.1fs scenario starts\n", t)
		}

		for _, d := range s.drones {
			if err := s.sendDrone(d, i, t, ts); err != nil {
				return err
			}
		}
		if i%posHz == 0 {
			if err := s.Send(gcsSysID, gcsCompID, &common.MessageHeartbeat{Type: common.MAV_TYPE_GCS,
				Autopilot: common.MAV_AUTOPILOT_INVALID, SystemStatus: common.MAV_STATE_ACTIVE, MavlinkVersion: 3}); err != nil {
				return err
			}
		}
		if sc != nil {
			for k, a := range sc.Actions {
				if !done[k] && ts >= a.At {
					done[k] = true
					fmt.Fprintf(s.o.Log, "t=%5.1fs %s\n", t, a.Label)
					if err := a.Do(s); err != nil {
						return err
					}
				}
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-tk.C:
		}
	}
}

func (s *Sim) sendDrone(d *swarm.Drone, i int, t, ts float64) error {
	sc := s.o.Scenario
	id := uint8(d.SysID)
	snd, err := s.sender(id, 1)
	if err != nil {
		return err
	}
	lost := func() bool {
		if sc != nil && sc.Drop != nil && sc.Drop(d.SysID, ts, s.rand) {
			return true
		}
		return s.rand.Float64() < background
	}
	send := func(m message.Message) error {
		if lost() {
			snd.Seq++ // the sender still used the number; the packet just never arrived
			return nil
		}
		return snd.Send(m)
	}

	pos := func(tt float64) (float64, float64) {
		n, e := d.TruePosition(tt)
		if sc != nil && sc.Manoeuvre != nil {
			dn, de := sc.Manoeuvre(d.SysID, tt-s.o.Start.Seconds())
			n, e = n+dn, e+de
		}
		return n, e
	}
	n, e := pos(t)
	vn, ve := swarm.Velocity(pos, t)
	nn, ne := d.StepNoise(s.rand, 1.0/posHz)
	n, e = n+nn, e+ne
	if sc != nil && sc.Spoof != nil {
		dn, de := sc.Spoof(d.SysID, ts)
		n, e = n+dn, e+de
	}
	lat, lon := swarm.LatLon(n, e)
	hdg := math.Mod(math.Atan2(ve, vn)*180/math.Pi+360, 360)
	if err := send(&common.MessageGlobalPositionInt{
		TimeBootMs: d.BootOffsetMS + uint32(t*1000),
		Lat:        lat, Lon: lon,
		Alt: int32(swarm.AltMSL * 1000), RelativeAlt: int32(swarm.AltRel * 1000),
		Vx: int16(math.Round(vn * 100)), Vy: int16(math.Round(ve * 100)),
		Hdg: uint16(hdg * 100),
	}); err != nil {
		return err
	}

	if i%posHz != 0 {
		return nil
	}
	if err := send(&common.MessageHeartbeat{
		Type: common.MAV_TYPE_QUADROTOR, Autopilot: common.MAV_AUTOPILOT_PX4,
		BaseMode:     common.MAV_MODE_FLAG_SAFETY_ARMED | common.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED,
		SystemStatus: common.MAV_STATE_ACTIVE, MavlinkVersion: 3,
	}); err != nil {
		return err
	}
	// A slow, clamped discharge: about 1% every 30 s.
	remaining := math.Max(5, 100-t/30)
	return send(&common.MessageSysStatus{
		VoltageBattery: uint16(13600 + remaining*32), CurrentBattery: 1850, BatteryRemaining: int8(remaining),
		Load: 350, DropRateComm: 0,
	})
}
