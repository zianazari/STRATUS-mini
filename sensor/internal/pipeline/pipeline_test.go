package pipeline

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/enrich"
	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/mav"
)

type memSink struct {
	mu     sync.Mutex
	alerts []event.Alert
	dead   []event.DeadLetter
}

func (m *memSink) Name() string { return "mem" }
func (m *memSink) WriteAlert(_ context.Context, a event.Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.alerts = append(m.alerts, a)
	return nil
}
func (m *memSink) WriteDeadLetter(_ context.Context, d event.DeadLetter) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dead = append(m.dead, d)
	return nil
}
func (m *memSink) Close() error { return nil }

func TestEndToEnd(t *testing.T) {
	rules, err := detect.LoadDir("../../../detections/rules")
	if err != nil {
		t.Fatal(err)
	}
	mission, err := config.Load("../../../config/mission.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ms := &memSink{}
	p := &Pipeline{Enricher: enrich.New(mission), Engine: detect.NewEngine(rules), Sink: ms,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	in := make(chan event.Packet, 8)
	done := make(chan struct{})
	go func() { p.Run(in); close(done) }()

	src := netip.MustParseAddrPort("10.0.0.66:40000")
	send := func(spec mav.Spec) {
		b, err := mav.Encode(spec)
		if err != nil {
			t.Fatal(err)
		}
		in <- event.Packet{TS: time.Now(), Src: src, Data: b}
	}
	// A legitimate ground-station command, then the same command from an
	// unknown system, then garbage.
	cmd := map[string]any{"target_system": 2, "command": "MAV_CMD_COMPONENT_ARM_DISARM", "param2": 21196}
	send(mav.Spec{SysID: 255, CompID: 190, Seq: 1, Msg: "COMMAND_LONG", Fields: cmd})
	send(mav.Spec{SysID: 66, CompID: 190, Seq: 1, Msg: "COMMAND_LONG", Fields: cmd})
	in <- event.Packet{TS: time.Now(), Src: src, Data: []byte{0xfd, 0x01, 0x02}}
	close(in)
	<-done

	if len(ms.alerts) != 1 || ms.alerts[0].RuleID != "unauthorized-command" || ms.alerts[0].SysID != 66 {
		t.Fatalf("alerts: %+v", ms.alerts)
	}
	if len(ms.dead) != 1 {
		t.Fatalf("dead letters: %d", len(ms.dead))
	}
	s := p.Snapshot()
	if s.Frames != 2 || s.Malformed != 1 || s.Alerts != 1 || s.AlertsPerRule["unauthorized-command"] != 1 {
		t.Fatalf("stats: %+v", s)
	}
}
