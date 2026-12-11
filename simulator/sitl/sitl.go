// Package sitl runs attack and benign scenarios against the PX4 SITL swarm
// (make sitl) and judges the sensor the same way `simulator attack` does.
//
// The Go simulator owns its drones, so it can bend their telemetry. Here the
// drones are real PX4 autopilots: the harness can only do what an outsider
// on the radio channel can do, which is to transmit and to listen. So these
// are the network-level scenarios (command injection, replay, flood, a
// known-bad station, malformed frames) plus benign traffic, and PX4 reacts
// for real: an injected NAV_LAND lands the drone until the ground station
// recovers it. GNSS spoofing stays in the Go simulator (docs/sitl.md).
//
// Every attacker or visitor is its own station on the channel (its own UDP
// socket). A passive eavesdropper station records what the drones send,
// for the replay, and reports how PX4 answered the attacker.
package sitl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bluenviron/gomavlib/v4/pkg/dialects/common"
	"github.com/bluenviron/gomavlib/v4/pkg/message"

	"stratus-mini/simulator/gcs"
	"stratus-mini/simulator/link"
	"stratus-mini/simulator/scenario"
	"stratus-mini/simulator/swarm"
	"stratus-mini/simulator/verify"
)

// Options configure a run.
type Options struct {
	Radio      string        // radio channel, e.g. 127.0.0.1:14560
	SensorAPI  string        // e.g. http://127.0.0.1:8080
	GCSAPI     string        // e.g. http://127.0.0.1:8090
	Only       []string      // scenario names; empty = all
	ReadyWait  time.Duration // how long the swarm may take to be back in formation
	SettleTime time.Duration // the formation must stay ready this long before a scenario
	Log        io.Writer
}

// Scenarios returns the SITL scenarios: attacks first.
func Scenarios() []*scenario.Scenario {
	var out []*scenario.Scenario
	out = append(out, commandInjection())
	for _, name := range []string{"telemetry-replay", "heartbeat-flood", "known-bad-sender", "malformed-packets"} {
		out = append(out, scenario.ByName(name))
	}
	out = append(out, formationFlight(), gcsCommand())
	for _, name := range []string{"gcs-reconnect", "unlisted-visitor"} {
		out = append(out, scenario.ByName(name))
	}
	return out
}

func commandInjection() *scenario.Scenario {
	disarm := &common.MessageCommandLong{TargetSystem: 2, TargetComponent: 1,
		Command: common.MAV_CMD_COMPONENT_ARM_DISARM, Param1: 0} // not forced: PX4 refuses in flight
	land := &common.MessageCommandLong{TargetSystem: 4, TargetComponent: 1, Command: common.MAV_CMD_NAV_LAND}
	send := func(m message.Message) func(scenario.World) error {
		return func(w scenario.World) error { return w.Send(66, 190, m) }
	}
	return &scenario.Scenario{
		Name: "command-injection", Kind: scenario.Attack, Duration: 6 * time.Second,
		Description: "an unknown station (sysid 66) tells bravo to disarm in flight and delta to land; " +
			"PX4 refuses the disarm and obeys the landing until the ground station takes delta back",
		Expect: []scenario.Expect{{RuleID: "unauthorized-command", SysID: 66}},
		Allow: []scenario.Expect{
			{RuleID: "known-bad-sender", SysID: 66},           // if an analyst has listed sysid 66 in MISP
			{RuleID: "swarm-position-inconsistent", SysID: 4}, // delta really leaves its slot
		},
		Actions: []scenario.Action{
			{At: 0, Label: "sysid 66 -> bravo: COMMAND_LONG ARM_DISARM (disarm)", Do: send(disarm)},
			{At: 2, Label: "sysid 66 -> delta: COMMAND_LONG NAV_LAND", Do: send(land)},
		},
	}
}

func formationFlight() *scenario.Scenario {
	return &scenario.Scenario{
		Name: "formation-flight", Kind: scenario.Benign, Duration: 40 * time.Second,
		Description: "40 s of the PX4 swarm flying its turning route in formation, with every message PX4 sends",
	}
}

func gcsCommand() *scenario.Scenario {
	speed := &common.MessageCommandLong{TargetSystem: 0, TargetComponent: 0, Command: common.MAV_CMD_DO_CHANGE_SPEED,
		Param1: 1, Param2: float32(swarm.Speed), Param3: -1}
	return &scenario.Scenario{
		Name: "gcs-command", Kind: scenario.Benign, Duration: 3 * time.Second,
		Description: "a second ground-station console (sysid 255, new port) broadcasts DO_CHANGE_SPEED; the drones answer",
		Actions: []scenario.Action{{At: 0, Label: "gcs -> all: COMMAND_LONG DO_CHANGE_SPEED", Do: func(w scenario.World) error {
			return w.Send(gcs.SysID, gcs.CompID, speed)
		}}},
	}
}

// Run executes the scenarios and returns an error if any failed.
func Run(ctx context.Context, o Options) error {
	if o.Log == nil {
		o.Log = io.Discard
	}
	if o.ReadyWait == 0 {
		o.ReadyWait = 3 * time.Minute
	}
	if o.SettleTime == 0 {
		o.SettleTime = 5 * time.Second
	}
	scenarios := Scenarios()
	if len(o.Only) > 0 {
		var pick []*scenario.Scenario
		for _, name := range o.Only {
			var found *scenario.Scenario
			for _, s := range scenarios {
				if s.Name == strings.TrimSpace(name) {
					found = s
				}
			}
			if found == nil {
				return fmt.Errorf("unknown SITL scenario %q", name)
			}
			pick = append(pick, found)
		}
		scenarios = pick
	}

	sensor := verify.New(o.SensorAPI)
	if err := sensor.Health(); err != nil {
		return fmt.Errorf("sensor API %s is not answering (%v); start the stack with make sitl", o.SensorAPI, err)
	}
	if st, err := sensor.Stats(); err == nil && st.IntelIndicators() == 0 {
		fmt.Fprintln(o.Log, "warning: the sensor has no threat intelligence loaded, so known-bad-sender will be missed")
	}
	ears, err := listen(ctx, o.Radio, o.Log)
	if err != nil {
		return err
	}
	defer ears.close()

	var results []verify.Result
	for i, s := range scenarios {
		fmt.Fprintf(o.Log, "[%d/%d] %s (%s)\n  %s\n", i+1, len(scenarios), s.Name, s.Kind, s.Description)
		if err := waitReady(ctx, o, "before the scenario"); err != nil {
			return err
		}
		if err := sensor.Reset(); err != nil {
			return err
		}
		before, err := sensor.Stats()
		if err != nil {
			return err
		}
		_, cursor, err := sensor.AlertsAfter(0)
		if err != nil {
			return err
		}

		w := &world{radio: o.Radio, stations: map[string]*link.Sender{}, ears: ears}
		ears.watch(o.Log)
		start := time.Now()
		var actions sync.WaitGroup
		var errMu sync.Mutex
		var actionErr error
		for _, a := range s.Actions {
			actions.Go(func() {
				time.Sleep(time.Until(start.Add(time.Duration(a.At * float64(time.Second)))))
				fmt.Fprintf(o.Log, "  t=%5.2fs %s\n", time.Since(start).Seconds(), a.Label)
				if err := a.Do(w); err != nil {
					errMu.Lock()
					actionErr = errors.Join(actionErr, fmt.Errorf("%s: %w", a.Label, err))
					errMu.Unlock()
				}
			})
		}
		actions.Wait()
		select {
		case <-ctx.Done():
			w.close()
			return ctx.Err()
		case <-time.After(time.Until(start.Add(s.Duration))):
		}
		w.close()
		if actionErr != nil {
			return actionErr
		}
		// Whatever PX4 did in response (a landing, a recovery) belongs to
		// this scenario: keep counting alerts until the swarm is back.
		recoverErr := waitReady(ctx, o, "after the scenario")
		time.Sleep(1500 * time.Millisecond)
		ears.unwatch()

		healthErr := sensor.Health()
		var alerts []verify.Alert
		var after verify.Stats
		if healthErr == nil {
			if alerts, _, err = sensor.AlertsAfter(cursor); err != nil {
				healthErr = err
			} else if after, err = sensor.Stats(); err != nil {
				healthErr = err
			}
		}
		r := verify.Judge(s, alerts, after.Malformed-before.Malformed, healthErr)
		if recoverErr != nil {
			r.Problems = append(r.Problems, "swarm did not recover: "+recoverErr.Error())
		}
		results = append(results, r)
		status := "PASS"
		if !r.OK() {
			status = "FAIL"
		}
		fmt.Fprintf(o.Log, "  %s  fired: %s  (%.0f s including recovery)\n\n", status, verify.Format(r.Got), time.Since(start).Seconds())
		if healthErr != nil || recoverErr != nil {
			break
		}
	}
	return summarize(o.Log, scenarios, results)
}

func summarize(log io.Writer, scenarios []*scenario.Scenario, results []verify.Result) error {
	fmt.Fprintln(log, "summary (PX4 SITL)")
	failed := 0
	for _, r := range results {
		status := "PASS"
		if !r.OK() {
			status = "FAIL"
			failed++
		}
		fmt.Fprintf(log, "  %s  %-18s %-6s expected: %s\n", status, r.Scenario.Name, r.Scenario.Kind, verify.Format(r.Scenario.Expect))
		if len(r.Missing) > 0 {
			fmt.Fprintf(log, "        MISSED: %s\n", verify.Format(r.Missing))
		}
		if len(r.Unexpected) > 0 {
			fmt.Fprintf(log, "        FALSE POSITIVE: %s\n", verify.Format(r.Unexpected))
		}
		if r.Scenario.MinMalformed > 0 {
			fmt.Fprintf(log, "        malformed datagrams counted: %d (required: at least %d)\n", r.Malformed, r.Scenario.MinMalformed)
		}
		for _, p := range r.Problems {
			fmt.Fprintf(log, "        %s\n", p)
		}
	}
	if n := len(scenarios) - len(results); n > 0 {
		failed += n
		fmt.Fprintf(log, "  FAIL  %d scenarios not run\n", n)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d SITL scenarios failed", failed, len(scenarios))
	}
	fmt.Fprintf(log, "\nall %d SITL scenarios passed against real PX4 autopilots: every attack detected, no false positives, sensor healthy\n", len(scenarios))
	return nil
}

// waitReady blocks until the ground station reports the formation ready
// for SettleTime without a break.
func waitReady(ctx context.Context, o Options, when string) error {
	deadline := time.Now().Add(o.ReadyWait)
	client := &http.Client{Timeout: 3 * time.Second}
	var since time.Time
	var last gcs.Status
	for time.Now().Before(deadline) {
		st, err := gcsStatus(client, o.GCSAPI)
		if err == nil && st.Ready {
			if since.IsZero() {
				since = time.Now()
			}
			if time.Since(since) >= o.SettleTime {
				return nil
			}
		} else {
			since = time.Time{}
			last = st
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	var b strings.Builder
	for _, d := range last.Drones {
		fmt.Fprintf(&b, " %s:%s/armed=%v/alt=%.0f/slot=%.0fm", d.Name, d.Mode, d.Armed, d.AltRel, d.SlotError)
	}
	return fmt.Errorf("formation not ready %s within %s (phase %s;%s)", when, o.ReadyWait, last.Phase, b.String())
}

func gcsStatus(c *http.Client, base string) (gcs.Status, error) {
	var st gcs.Status
	resp, err := c.Get(strings.TrimRight(base, "/") + "/status")
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return st, errors.New(resp.Status)
	}
	return st, json.NewDecoder(resp.Body).Decode(&st)
}

// world implements scenario.World on the radio channel.
type world struct {
	radio    string
	mu       sync.Mutex
	stations map[string]*link.Sender
	ears     *ears
}

func (w *world) station(name string, sysID, compID uint8) (*link.Sender, error) {
	if s, ok := w.stations[name]; ok {
		return s, nil
	}
	s, err := link.Dial(w.radio, sysID, compID)
	if err != nil {
		return nil, err
	}
	w.stations[name] = s
	return s, nil
}

func (w *world) Send(sysID, compID uint8, msg message.Message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, err := w.station(fmt.Sprintf("sysid-%d", sysID), sysID, compID)
	if err != nil {
		return err
	}
	return s.Send(msg)
}

func (w *world) SendRaw(socket string, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, err := w.station(socket, 0, 0)
	if err != nil {
		return err
	}
	return s.Raw(data)
}

func (w *world) Captured(sysID uint8, n int) [][]byte { return w.ears.captured(sysID, n) }

func (w *world) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, s := range w.stations {
		s.Close()
	}
}

// ears is a passive station on the channel. The channel only sends to
// stations it has heard, so it announces itself with a HEARTBEAT from
// sysid 254 (an onboard monitor, not in the mission config) every two
// seconds; it never sends anything else.
type ears struct {
	conn *net.UDPConn
	snd  *link.Sender

	mu       sync.Mutex
	recent   map[uint8][][]byte // last datagrams per drone, for the replay
	log      io.Writer          // non-nil while a scenario runs: report PX4's reactions
	lastMode map[uint8]string
}

const keepDatagrams = 64

func listen(ctx context.Context, radio string, log io.Writer) (*ears, error) {
	ra, err := net.ResolveUDPAddr("udp", radio)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return nil, err
	}
	e := &ears{conn: conn, snd: link.FromConn(conn, 254, 191), recent: map[uint8][][]byte{}, lastMode: map[uint8]string{}}
	hb := &common.MessageHeartbeat{Type: common.MAV_TYPE_ONBOARD_CONTROLLER, Autopilot: common.MAV_AUTOPILOT_INVALID, MavlinkVersion: 3}
	if err := e.snd.Send(hb); err != nil {
		conn.Close()
		return nil, err
	}
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				if e.snd.Send(hb) != nil {
					return
				}
			}
		}
	}()
	go e.read()
	return e, nil
}

func (e *ears) read() {
	buf := make([]byte, 65535)
	for {
		n, err := e.conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		frames, _ := link.Decode(buf[:n])
		if len(frames) == 0 {
			continue
		}
		id := frames[0].SysID
		e.mu.Lock()
		if id >= 1 && id <= 4 {
			c := append(e.recent[id], append([]byte(nil), buf[:n]...))
			if len(c) > keepDatagrams {
				c = c[len(c)-keepDatagrams:]
			}
			e.recent[id] = c
		}
		for _, f := range frames {
			e.report(f)
		}
		e.mu.Unlock()
	}
}

// report prints how the drones react while a scenario runs. Called with e.mu held.
func (e *ears) report(f link.Frame) {
	if f.SysID < 1 || f.SysID > 4 || f.CompID != 1 {
		return
	}
	name := swarm.Formation()[f.SysID-1].Name
	switch m := f.Msg.(type) {
	case *common.MessageCommandAck:
		if e.log != nil && m.TargetSystem != gcs.SysID {
			fmt.Fprintf(e.log, "           %s answered sysid %d: %s %s\n", name, m.TargetSystem, m.Command, m.Result)
		}
	case *common.MessageHeartbeat:
		mode := gcs.ModeName(m.CustomMode)
		if m.BaseMode&common.MAV_MODE_FLAG_SAFETY_ARMED == 0 {
			mode += " (disarmed)"
		}
		if prev, ok := e.lastMode[f.SysID]; ok && prev != mode && e.log != nil {
			fmt.Fprintf(e.log, "           %s: %s -> %s\n", name, prev, mode)
		}
		e.lastMode[f.SysID] = mode
	}
}

func (e *ears) watch(log io.Writer) { e.mu.Lock(); e.log = log; e.mu.Unlock() }
func (e *ears) unwatch()            { e.mu.Lock(); e.log = nil; e.mu.Unlock() }

func (e *ears) captured(sysID uint8, n int) [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.recent[sysID]
	if len(c) > n {
		c = c[len(c)-n:]
	}
	return append([][]byte(nil), c...)
}

func (e *ears) close() { e.conn.Close() }
