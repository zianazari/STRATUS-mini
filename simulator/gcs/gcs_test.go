package gcs

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"

	"stratus-mini/simulator/link"
)

func TestModeName(t *testing.T) {
	for custom, want := range map[uint32]string{
		6 << 16:       "offboard",
		4<<16 | 6<<24: "auto.land",
		4<<16 | 3<<24: "auto.hold",
		3 << 16:       "posctl",
		42 << 16:      "mode-42",
	} {
		if got := ModeName(custom); got != want {
			t.Errorf("ModeName(%#x) = %q, want %q", custom, got, want)
		}
	}
}

func TestClockRateIsMedianOfMeasured(t *testing.T) {
	g := &GCS{drones: map[int]*Drone{1: {ClockRate: 0.8}, 2: {ClockRate: 0.81}, 3: {}, 4: {ClockRate: 0.5}}}
	if r := g.clockRate(); r != 0.8 {
		t.Fatalf("clockRate = %v, want 0.8", r)
	}
	if r := (&GCS{drones: map[int]*Drone{1: {}}}).clockRate(); r != 1 {
		t.Fatalf("unmeasured clockRate = %v, want 1", r)
	}
}

// A fake PX4 on the other end of the "radio": the ground station must
// stream setpoints, switch it to offboard and arm it, in that order of
// priority, and report it on /status.
func TestTakeoffSequence(t *testing.T) {
	px4, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer px4.Close()
	g, err := New(Options{Radio: px4.LocalAddr().String(), Drones: nil})
	if err != nil {
		t.Fatal(err)
	}
	for id := range g.drones {
		if id != 1 {
			delete(g.drones, id) // one drone is enough here
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = g.Run(ctx) }()

	// Learn the GCS's address from its first datagram, then play PX4.
	buf := make([]byte, 2048)
	_ = px4.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, gcsAddr, err := px4.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	drone := func(armed bool, custom uint32) {
		var base common.MAV_MODE_FLAG = common.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED
		if armed {
			base |= common.MAV_MODE_FLAG_SAFETY_ARMED
		}
		hb, _ := link.Encode(1, 1, 0, &common.MessageHeartbeat{Type: common.MAV_TYPE_QUADROTOR, Autopilot: common.MAV_AUTOPILOT_PX4,
			BaseMode: base, CustomMode: custom, MavlinkVersion: 3})
		pos, _ := link.Encode(1, 1, 1, &common.MessageGlobalPositionInt{Lat: 604380000, Lon: 221536457, RelativeAlt: 0})
		_, _ = px4.WriteToUDP(hb, gcsAddr)
		_, _ = px4.WriteToUDP(pos, gcsAddr)
	}

	var sawSetpoint, sawOffboard, sawArm bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !(sawSetpoint && sawOffboard && sawArm) {
		drone(false, 0)
		_ = px4.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := px4.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		frames, _ := link.Decode(buf[:n])
		for _, f := range frames {
			switch m := f.Msg.(type) {
			case *common.MessageSetPositionTargetGlobalInt:
				sawSetpoint = sawSetpoint || (m.TargetSystem == 1 && m.Alt == 60)
			case *common.MessageCommandLong:
				switch m.Command {
				case common.MAV_CMD_DO_SET_MODE:
					sawOffboard = sawOffboard || m.Param2 == px4MainOffboard
				case common.MAV_CMD_COMPONENT_ARM_DISARM:
					sawArm = sawArm || m.Param1 == 1
				}
			}
		}
	}
	if !(sawSetpoint && sawOffboard && sawArm) {
		t.Fatalf("setpoint %v, offboard %v, arm %v: want all three", sawSetpoint, sawOffboard, sawArm)
	}
	if st := g.Status(); st.Phase != "takeoff" || len(st.Drones) != 1 || !st.Drones[0].Seen {
		t.Fatalf("status %+v", st)
	}
}
