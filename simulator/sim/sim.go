// Package sim runs the swarm in real time and sends its MAVLink traffic:
// per drone GLOBAL_POSITION_INT at 4 Hz, HEARTBEAT and SYS_STATUS at 1 Hz,
// plus the ground station's HEARTBEAT, with an optional scenario mixed in.
//
// The flight loop and scenario actions run concurrently (a flood or a slow
// replay must not stall the swarm), so all sends go through one mutex.
package sim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"sync"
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
	keep       = 64 // datagrams remembered per system, for replay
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
	o      Options
	drones []*swarm.Drone

	mu       sync.Mutex
	senders  map[uint8]*link.Sender
	extra    map[string]*link.Sender
	captured map[uint8][][]byte
	rand     *rand.Rand
}

// Run blocks until the duration has passed (and every scenario action has
// finished) or ctx is cancelled.
func Run(ctx context.Context, o Options) error {
	if o.Log == nil {
		o.Log = io.Discard
	}
	s := &Sim{o: o, drones: swarm.Formation(), senders: map[uint8]*link.Sender{}, extra: map[string]*link.Sender{},
		captured: map[uint8][][]byte{}, rand: rand.New(rand.NewPCG(o.Seed, o.Seed^0x5eed))}
	defer func() {
		for _, snd := range s.senders {
			snd.Close()
		}
		for _, snd := range s.extra {
			snd.Close()
		}
	}()
	return s.loop(ctx)
}

// Send implements scenario.World.
func (s *Sim) Send(sysID, compID uint8, msg message.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.send(sysID, compID, msg)
}

func (s *Sim) send(sysID, compID uint8, msg message.Message) error {
	snd, err := s.sender(sysID, compID)
	if err != nil {
		return err
	}
	b, err := link.Encode(snd.SysID, snd.CompID, snd.Seq, msg)
	if err != nil {
		return err
	}
	snd.Seq++
	c := append(s.captured[sysID], b)
	if len(c) > keep {
		c = c[len(c)-keep:]
	}
	s.captured[sysID] = c
	return snd.Raw(b)
}

// SendRaw implements scenario.World.
func (s *Sim) SendRaw(socket string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snd, ok := s.extra[socket]
	if !ok {
		var err error
		if snd, err = link.Dial(s.o.Target, 0, 0); err != nil {
			return err
		}
		s.extra[socket] = snd
	}
	return snd.Raw(data)
}

// Captured implements scenario.World.
func (s *Sim) Captured(sysID uint8, n int) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.captured[sysID]
	if len(c) > n {
		c = c[len(c)-n:]
	}
	return append([][]byte(nil), c...)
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
	var done []bool
	if sc != nil {
		done = make([]bool, len(sc.Actions))
		fmt.Fprintf(s.o.Log, "  %s (%s): %s\n", sc.Name, sc.Kind, sc.Description)
	}
	var actions sync.WaitGroup
	var errMu sync.Mutex
	var actionErr error
	defer actions.Wait()

	tk := time.NewTicker(tick)
	defer tk.Stop()
	announced := false
	for i := 0; ; i++ {
		t := float64(i) / posHz
		if s.o.Duration > 0 && t >= s.o.Duration.Seconds() {
			actions.Wait()
			return actionErr
		}
		ts := t - start
		if sc != nil && !announced && ts >= 0 {
			announced = true
			fmt.Fprintf(s.o.Log, "  t=%5.2fs scenario starts\n", t)
		}

		s.mu.Lock()
		err := s.tick(i, t, ts)
		s.mu.Unlock()
		if err != nil {
			return err
		}
		if sc != nil {
			for k, a := range sc.Actions {
				if !done[k] && ts >= a.At {
					done[k] = true
					fmt.Fprintf(s.o.Log, "  t=%5.2fs %s\n", t, a.Label)
					actions.Go(func() {
						if err := a.Do(s); err != nil {
							errMu.Lock()
							actionErr = errors.Join(actionErr, fmt.Errorf("%s: %w", a.Label, err))
							errMu.Unlock()
						}
					})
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

// tick sends one round of telemetry. Called with s.mu held.
func (s *Sim) tick(i int, t, ts float64) error {
	for _, d := range s.drones {
		if err := s.sendDrone(d, i, t, ts); err != nil {
			return err
		}
	}
	if i%posHz == 0 {
		return s.send(gcsSysID, gcsCompID, &common.MessageHeartbeat{Type: common.MAV_TYPE_GCS,
			Autopilot: common.MAV_AUTOPILOT_INVALID, SystemStatus: common.MAV_STATE_ACTIVE, MavlinkVersion: 3})
	}
	return nil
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
		return s.send(id, 1, m)
	}

	start := s.o.Start.Seconds()
	truePos := func(tt float64) (float64, float64) {
		n, e := d.TruePosition(tt)
		if sc != nil && sc.Manoeuvre != nil {
			dn, de := sc.Manoeuvre(d.SysID, tt-start, n, e)
			n, e = n+dn, e+de
		}
		return n, e
	}
	reported := truePos
	if sc != nil && sc.Spoof != nil {
		reported = func(tt float64) (float64, float64) {
			n, e := truePos(tt)
			dn, de := sc.Spoof(d.SysID, tt-start)
			return n + dn, e + de
		}
	}
	n, e := reported(t)
	vn, ve := swarm.Velocity(truePos, t)
	if sc != nil && sc.SpoofVelocity {
		vn, ve = swarm.Velocity(reported, t)
	}
	nn, ne := d.StepNoise(s.rand, 1.0/posHz)
	n, e = n+nn, e+ne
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
		Load: 350,
	})
}
