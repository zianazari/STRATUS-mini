package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/mav"
	"stratus-mini/sensor/internal/notify"
	"stratus-mini/sensor/internal/ruletest"
)

// Observer identity used to join the radio channel. The channel only sends
// to stations it has heard, so the recorder announces itself with a
// HEARTBEAT every two seconds; sysid 254 is not in the mission config, so
// the sensor sees an unlisted station that only listens (no rule fires).
const (
	observerSysID  = 254
	observerCompID = 191 // MAV_COMP_ID_ONBOARD_COMPUTER, a passive monitor
)

func cmdCapture(args []string) error {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	join := fs.String("join", "127.0.0.1:14560", "radio channel to join (make sitl publishes it here); empty: just listen")
	listen := fs.String("listen", "", "UDP address to listen on when not joining")
	duration := fs.Duration("duration", 10*time.Second, "how long to record")
	msgs := fs.String("msgs", "HEARTBEAT,GLOBAL_POSITION_INT,SYS_STATUS,COMMAND_LONG,COMMAND_INT,COMMAND_ACK,SET_MODE",
		"message types to keep (the ones the rules use); \"all\" keeps every message the dialect knows")
	desc := fs.String("description", "", "fixture description (required by the fixture format)")
	out := fs.String("o", "", "output fixture file")
	_ = fs.Parse(args)
	if *out == "" || strings.TrimSpace(*desc) == "" {
		return errors.New("capture needs -o FILE and -description TEXT")
	}
	keep := strings.Split(*msgs, ",")

	var conn *net.UDPConn
	var err error
	if *join != "" {
		ra, err := net.ResolveUDPAddr("udp", *join)
		if err != nil {
			return err
		}
		conn, err = net.DialUDP("udp", nil, ra)
		if err != nil {
			return err
		}
	} else {
		la, err := net.ResolveUDPAddr("udp", *listen)
		if err != nil {
			return err
		}
		if conn, err = net.ListenUDP("udp", la); err != nil {
			return err
		}
	}
	defer conn.Close()

	var seq uint8
	announce := func() error {
		if *join == "" {
			return nil
		}
		b, err := mav.Encode(mav.Spec{SysID: observerSysID, CompID: observerCompID, Seq: seq, Msg: "HEARTBEAT",
			Fields: map[string]any{"type": "MAV_TYPE_ONBOARD_CONTROLLER", "autopilot": "MAV_AUTOPILOT_INVALID", "mavlink_version": 3}})
		if err != nil {
			return err
		}
		seq++
		_, err = conn.Write(b)
		return err
	}
	if err := announce(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "recording %s from %s ...\n", *duration, conn.LocalAddr())

	fx := ruletest.Fixture{Description: *desc}
	start := time.Now()
	lastAnnounce := start
	buf := make([]byte, 65535)
	skipped := map[string]int{}
	for time.Since(start) < *duration {
		if time.Since(lastAnnounce) > 2*time.Second {
			if err := announce(); err != nil {
				return err
			}
			lastAnnounce = time.Now()
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			continue
		}
		t := math.Round(time.Since(start).Seconds()*1000) / 1000
		frames, _ := mav.Decode(buf[:n])
		for _, f := range frames {
			name := mav.MsgName(f.Msg)
			if f.SysID == observerSysID || name == "UNKNOWN" || (*msgs != "all" && !slices.Contains(keep, name)) {
				skipped[name]++
				continue
			}
			fx.Frames = append(fx.Frames, ruletest.Frame{T: t, Src: from.String(), SysID: int(f.SysID), CompID: int(f.CompID),
				Seq: int(f.Seq), Msg: name, Fields: jsonSafe(mav.Fields(f.Msg))})
		}
	}
	// On the radio channel every frame arrives from the hub; keep the
	// per-station ports apart the way the sensor's tap does by giving each
	// system a stable synthetic source.
	if *join != "" {
		for i := range fx.Frames {
			fx.Frames[i].Src = fmt.Sprintf("172.22.0.7:%d", 40000+fx.Frames[i].SysID)
		}
	}
	if len(fx.Frames) == 0 {
		return errors.New("recorded no frames: is make sitl running?")
	}
	b, err := marshalFixture(fx)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %d frames to %s (skipped: %v)\n", len(fx.Frames), *out, skipped)
	return nil
}

// marshalFixture writes one frame per line, like the hand-written fixtures,
// so a recording stays small and diffs stay readable.
func marshalFixture(fx ruletest.Fixture) ([]byte, error) {
	desc, err := json.Marshal(fx.Description)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("{\n  \"description\": " + string(desc) + ",\n  \"frames\": [\n")
	for i, f := range fx.Frames {
		line, err := json.Marshal(f)
		if err != nil {
			return nil, err
		}
		b.WriteString("    " + string(line))
		if i < len(fx.Frames)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	return []byte(b.String()), nil
}

// jsonSafe replaces NaN and infinite floats (PX4 uses NaN for "unset"
// command parameters), which JSON cannot carry, with 0.
func jsonSafe(f map[string]any) map[string]any {
	for k, v := range f {
		switch x := v.(type) {
		case float32:
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
				f[k] = 0
			}
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				f[k] = 0
			}
		}
	}
	return f
}

// printSummary replays events through the engine and prints, per drone,
// the largest value each rule input reached, then the alerts.
func printSummary(eng *detect.Engine, events []event.Event) error {
	type peak struct {
		frames                                  int
		implied, drift, swarmDev, outside, hbps float64
		seqAnomalies                            int
	}
	per := map[int]*peak{}
	var alerts []event.Alert
	for _, ev := range events {
		m := per[ev.SysID]
		if m == nil {
			m = &peak{}
			per[ev.SysID] = m
		}
		m.frames++
		if k := ev.Kin; k != nil {
			m.implied = math.Max(m.implied, k.ImpliedSpeed)
			m.drift = math.Max(m.drift, k.DriftM)
		}
		if s := ev.Swarm; s != nil {
			m.swarmDev = math.Max(m.swarmDev, s.DeviationM)
		}
		if g := ev.Geo; g != nil {
			m.outside = math.Max(m.outside, g.OutsideM)
		}
		if r := ev.Rate; r != nil {
			m.hbps = math.Max(m.hbps, r.HeartbeatSysID)
		}
		if l := ev.Link; l != nil && l.SeqAnomalies > m.seqAnomalies {
			m.seqAnomalies = l.SeqAnomalies
		}
		a, err := eng.Evaluate(ev, time.Now())
		if err != nil {
			return err
		}
		alerts = append(alerts, a...)
	}
	ids := make([]int, 0, len(per))
	for id := range per {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	fmt.Println("largest value per drone (rule threshold in brackets)")
	fmt.Println("sysid  frames  implied m/s [30]  drift m [10]  swarm dev m [35]  outside fence m [3]  heartbeat/s [10]  seq anomalies [3]")
	for _, id := range ids {
		m := per[id]
		fmt.Printf("%5d  %6d  %16.2f  %12.2f  %16.2f  %19.2f  %16.2f  %17d\n", id, m.frames, m.implied, m.drift, m.swarmDev, m.outside, m.hbps, m.seqAnomalies)
	}
	fmt.Printf("\nalerts: %d\n", len(alerts))
	for _, a := range alerts {
		fmt.Println("  " + notify.Format(a))
	}
	return nil
}
