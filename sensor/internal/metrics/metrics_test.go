package metrics

import (
	"bufio"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/intel"
)

// The line grammar of the text format, enough to catch malformed output.
var (
	reHelp   = regexp.MustCompile(`^# HELP [a-zA-Z_:][a-zA-Z0-9_:]* .*$`)
	reType   = regexp.MustCompile(`^# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) (counter|gauge)$`)
	reSample = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? (-?[0-9.e+-]+|NaN|[+-]Inf)$`)
)

func checkFormat(t *testing.T, out string) map[string]string {
	t.Helper()
	types := map[string]string{}
	samples := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "# HELP"):
			if !reHelp.MatchString(line) {
				t.Errorf("bad HELP: %q", line)
			}
		case strings.HasPrefix(line, "# TYPE"):
			m := reType.FindStringSubmatch(line)
			if m == nil {
				t.Errorf("bad TYPE: %q", line)
				continue
			}
			if _, dup := types[m[1]]; dup {
				t.Errorf("family %s written twice", m[1])
			}
			types[m[1]] = m[2]
		default:
			m := reSample.FindStringSubmatch(line)
			if m == nil {
				t.Errorf("bad sample: %q", line)
				continue
			}
			if _, ok := types[m[1]]; !ok {
				t.Errorf("sample before its TYPE: %q", line)
			}
			if types[m[1]] == "counter" && !strings.HasSuffix(m[1], "_total") {
				t.Errorf("counter without _total: %s", m[1])
			}
			key, val, _ := strings.Cut(line, " ")
			samples[key] = val
		}
	}
	return samples
}

func TestEscaping(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	w.Family("x_total", "counter", "help with \\ and\nnewline", Sample{L("a", `quote " back \ nl`+"\n"), 1})
	_ = w.Flush()
	want := "# HELP x_total help with \\\\ and\\nnewline\n# TYPE x_total counter\nx_total{a=\"quote \\\" back \\\\ nl\\n\"} 1\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
	checkFormat(t, b.String())
}

func TestSwarmAndHandler(t *testing.T) {
	sw := NewSwarm()
	t0 := time.Unix(1_800_000_000, 0)
	sw.now = func() time.Time { return t0 }
	drone := &event.Source{Role: "swarm", Name: "alpha"}
	sw.ObserveEvent(event.Event{SysID: 1, Msg: "SYS_STATUS", Src: drone, Fields: map[string]any{"battery_remaining": int8(87)}})
	sw.ObserveEvent(event.Event{SysID: 1, Msg: "GLOBAL_POSITION_INT", Src: drone,
		Swarm: &event.Swarm{DeviationM: 4.5}, Geo: &event.Geo{OutsideM: 0, AltRelM: 40}, Kin: &event.Kinematics{ReportedSpeed: 8}})
	sw.ObserveEvent(event.Event{SysID: 1, Msg: "SYS_STATUS", Src: drone, Fields: map[string]any{"battery_remaining": int8(-1)}}) // unknown: keep 87
	for range 3 {
		sw.ObserveEvent(event.Event{SysID: 66, Msg: "COMMAND_LONG", Src: &event.Source{Role: "unknown"}})
	}
	sw.ObserveAlert(event.Alert{RuleID: "unauthorized-command", Severity: "critical", SysID: 66})
	sw.ObserveAlert(event.Alert{RuleID: "unauthorized-command", Severity: "critical", SysID: 66})

	st := intel.NewStore()
	st.Replace("file", []intel.Indicator{{Kind: intel.SysID, Value: "99"}})

	rec := httptest.NewRecorder()
	Handler(Sources{Swarm: sw, Intel: st}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", ct)
	}
	got := checkFormat(t, rec.Body.String())

	a := `{sysid="1",name="alpha",role="swarm"}`
	for k, want := range map[string]string{
		"stratus_system_frames_total" + a:                                                  "3",
		`stratus_system_frames_total{sysid="",name="",role="unknown"}`:                     "3",
		"stratus_system_last_seen_timestamp_seconds" + a:                                   "1.8e+09",
		"stratus_drone_battery_percent" + a:                                                "87",
		"stratus_drone_swarm_deviation_meters" + a:                                         "4.5",
		"stratus_drone_altitude_relative_meters" + a:                                       "40",
		"stratus_drone_speed_mps" + a:                                                      "8",
		`stratus_alerts_total{rule="unauthorized-command",severity="critical",sysid="66"}`: "2",
		`stratus_intel_indicators{source="file"}`:                                          "1",
		"stratus_misp_enabled":                                                             "0",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	if _, ok := got[`stratus_system_frames_total{sysid="66",name="",role="unknown"}`]; ok {
		t.Error("unknown sysid tracked one by one (attacker-controlled cardinality)")
	}
}
