package misp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/intel"
)

var techniques = map[string]string{
	"T1692.001": "Unauthorized Message: Command Message",
	"T1692.002": "Unauthorized Message: Reporting Message",
	"T0814":     "Denial of Service",
}

func alert(rule string, sysid int, ip string, at time.Time) event.Alert {
	return event.Alert{ID: rule + "-" + ip, RuleID: rule, Title: "Command from a system that may not command", Severity: "high",
		Mitre: []string{"T1692.001"}, DetectedAt: at, SysID: sysid, SrcIP: ip}
}

// drain closes the sink, which drains the queue.
func drain(t *testing.T, s *Sink) SinkStats {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return s.Stats()
}

func TestGalaxyTag(t *testing.T) {
	// Cluster names checked against MISP's mitre-attack-pattern galaxy, v42.
	for id, want := range map[string]string{
		"T1692.002": `misp-galaxy:mitre-attack-pattern="Reporting Message - T1692.002"`,
		"T1692.001": `misp-galaxy:mitre-attack-pattern="Command Message - T1692.001"`,
		"T0814":     `misp-galaxy:mitre-attack-pattern="Denial of Service - T0814"`,
	} {
		if got := GalaxyTag(id, techniques[id]); got != want {
			t.Errorf("%s: got %s want %s", id, got, want)
		}
	}
}

func TestLooseJSON(t *testing.T) {
	var v struct {
		A, B ID
		C, D Bool
	}
	if err := json.Unmarshal([]byte(`{"A":"12","B":13,"C":"1","D":true}`), &v); err != nil || v.A != "12" || v.B != "13" || !v.C || !v.D {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestAuthFailure(t *testing.T) {
	c, _ := New("http://127.0.0.1:1", "k", false)
	if _, err := c.Version(context.Background()); err == nil {
		t.Fatal("unreachable MISP: no error")
	}
	_, c2 := newFake(t)
	c2.key = "wrong"
	_, err := c2.Version(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 403 || ae.Message != "Authentication failed." {
		t.Fatalf("got %v", err)
	}
	if _, err := New("ftp://x", "k", false); err == nil {
		t.Fatal("bad URL accepted")
	}
	if _, err := New("https://x", "", false); err == nil {
		t.Fatal("empty key accepted")
	}
}

func TestPushCreatesEventAndSightings(t *testing.T) {
	f, c := newFake(t)
	s := NewSink(c, SinkConfig{TLP: "tlp:amber", Techniques: techniques})
	day := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	ctx := context.Background()
	_ = s.WriteAlert(ctx, alert("unauthorized-command", 66, "172.20.0.9", day))
	_ = s.WriteAlert(ctx, alert("unauthorized-command", 66, "172.20.0.9", day.Add(time.Minute)))  // repeat
	_ = s.WriteAlert(ctx, alert("unauthorized-command", 67, "127.0.0.1", day.Add(2*time.Minute))) // loopback
	st := drain(t, s)

	if st.Pushed != 3 || st.Failed != 0 || st.Events != 1 || st.Sightings != 2 {
		t.Fatalf("stats: %+v", st)
	}
	evs := f.eventsByInfo()
	if len(evs) != 1 {
		t.Fatalf("want 1 event, got %d", len(evs))
	}
	e := evs["STRATUS-mini 2026-12-09: Command from a system that may not command [unauthorized-command]"]
	if e == nil {
		t.Fatalf("event info: %v", evs)
	}
	if e.ThreatLevel != "1" {
		t.Errorf("threat level %s", e.ThreatLevel)
	}
	wantTags := []string{"tlp:amber", TagObservation, `misp-galaxy:mitre-attack-pattern="Command Message - T1692.001"`}
	if !slices.Equal(e.Tags, wantTags) {
		t.Errorf("event tags %v, want %v", e.Tags, wantTags)
	}

	attrs := f.attrsOf(e.ID)
	var got []string
	for _, a := range attrs {
		if a.ToIDs {
			t.Errorf("%s %s pushed with to_ids=true", a.Type, a.Value)
		}
		got = append(got, a.Type+"="+a.Value)
		if a.Value == "66" && !slices.Contains(a.Tags, TagSysID) {
			t.Errorf("sysid attribute not tagged: %v", a.Tags)
		}
	}
	// 127.0.0.1 is not pushed; 66 and its IP once each, plus the rule name.
	want := []string{"ip-src=172.20.0.9", "text=66", "text=67", "text=unauthorized-command"}
	if !slices.Equal(got, want) {
		t.Fatalf("attributes %v, want %v", got, want)
	}
	for _, a := range attrs {
		n := f.sights[a.ID]
		if (a.Value == "66" || a.Value == "172.20.0.9") != (n == 1) {
			t.Errorf("%s: %d sightings", a.Value, n)
		}
	}
}

func TestPushAfterRestartReusesEvent(t *testing.T) {
	f, c := newFake(t)
	day := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	s1 := NewSink(c, SinkConfig{Techniques: techniques})
	_ = s1.WriteAlert(context.Background(), alert("unauthorized-command", 66, "172.20.0.9", day))
	drain(t, s1)

	s2 := NewSink(c, SinkConfig{Techniques: techniques}) // fresh caches
	_ = s2.WriteAlert(context.Background(), alert("unauthorized-command", 66, "172.20.0.9", day.Add(time.Hour)))
	st := drain(t, s2)
	if len(f.eventsByInfo()) != 1 || st.Events != 0 || st.Sightings != 2 {
		t.Fatalf("restart created duplicates: events=%d stats=%+v", len(f.eventsByInfo()), st)
	}
	// A new day is a new event.
	s3 := NewSink(c, SinkConfig{Techniques: techniques})
	_ = s3.WriteAlert(context.Background(), alert("unauthorized-command", 66, "172.20.0.9", day.Add(24*time.Hour)))
	drain(t, s3)
	if len(f.eventsByInfo()) != 2 {
		t.Fatal("next day must open a new event")
	}
}

func TestPushFailureIsCountedNotFatal(t *testing.T) {
	f, c := newFake(t)
	f.down = true
	s := NewSink(c, SinkConfig{Retries: -1})
	_ = s.WriteAlert(context.Background(), alert("unauthorized-command", 66, "172.20.0.9", time.Now()))
	st := drain(t, s)
	if st.Failed != 1 || st.Pushed != 0 || st.LastError == "" {
		t.Fatalf("stats: %+v", st)
	}
	if err := s.WriteAlert(context.Background(), alert("x", 1, "", time.Now())); err == nil {
		t.Fatal("write after close: no error")
	}
}

func TestQueueFullDrops(t *testing.T) {
	f, c := newFake(t)
	f.mu.Lock() // stall the fake so the worker blocks on its first request
	s := NewSink(c, SinkConfig{QueueSize: 1, Retries: -1, Timeout: 200 * time.Millisecond})
	var dropped int
	for i := range 10 {
		if s.WriteAlert(context.Background(), alert("r", i+1, "", time.Now())) != nil {
			dropped++
		}
	}
	f.mu.Unlock()
	st := drain(t, s)
	if dropped == 0 || st.Dropped != uint64(dropped) {
		t.Fatalf("dropped=%d stats=%+v", dropped, st)
	}
}

func TestBlocklistPull(t *testing.T) {
	f, c := newFake(t)
	ctx := context.Background()
	// Analyst-curated blocklist event: to_ids attributes.
	bl, _ := c.AddEvent(ctx, NewEvent{Info: "STRATUS-mini blocklist", Date: "2026-12-09", ThreatLevelID: "1", Analysis: "2", Distribution: "0"})
	blTag, _ := c.EnsureTag(ctx, TagBlocklist, "#000000")
	sysTag, _ := c.EnsureTag(ctx, TagSysID, "#666666")
	_ = c.TagEvent(ctx, bl.ID, blTag)
	a1, _ := c.AddAttribute(ctx, bl.ID, NewAttribute{Category: "Network activity", Type: "text", Value: "99", ToIDs: true, Comment: "lost airframe"})
	_ = c.TagAttribute(ctx, a1.ID, sysTag)
	_, _ = c.AddAttribute(ctx, bl.ID, NewAttribute{Category: "Network activity", Type: "ip-src", Value: "203.0.113.66", ToIDs: true})
	_, _ = c.AddAttribute(ctx, bl.ID, NewAttribute{Category: "Network activity", Type: "text", Value: "not a sysid", ToIDs: true}) // no sysid tag
	_, _ = c.AddAttribute(ctx, bl.ID, NewAttribute{Category: "Network activity", Type: "ip-src", Value: "198.51.100.1", ToIDs: false})

	// The sensor's own observation of sysid 66 must never come back.
	s := NewSink(c, SinkConfig{Techniques: techniques})
	_ = s.WriteAlert(ctx, alert("unauthorized-command", 66, "172.20.0.9", time.Now()))
	drain(t, s)

	store := intel.NewStore()
	p := &Puller{Client: c, Store: store, Tag: TagBlocklist}
	if err := p.Once(ctx); err != nil {
		t.Fatal(err)
	}
	st := p.Stats()
	if st.Indicators != 2 || st.Skipped != 1 {
		t.Fatalf("pull stats: %+v", st)
	}
	if got := store.Lookup("10.0.0.1", 99); got == nil || got.Source != "misp" || got.Comment != "lost airframe" {
		t.Fatalf("sysid 99: %+v", got)
	}
	if store.Lookup("203.0.113.66", 1) == nil {
		t.Fatal("ip not loaded")
	}
	if store.Lookup("172.20.0.9", 66) != nil || store.Lookup("198.51.100.1", 1) != nil {
		t.Fatal("observation (to_ids=false) was pulled back: feedback loop")
	}

	// MISP down: keep what we have.
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	if err := p.Once(ctx); err == nil {
		t.Fatal("pull from a down MISP: no error")
	}
	if store.Lookup("10.0.0.1", 99) == nil || p.Stats().Failed != 1 {
		t.Fatal("failed pull emptied the blocklist")
	}
}

func TestEnsureTagIdempotent(t *testing.T) {
	_, c := newFake(t)
	ctx := context.Background()
	a, err := c.EnsureTag(ctx, `misp-galaxy:mitre-attack-pattern="Command Message - T1692.001"`, "#0088cc")
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.EnsureTag(ctx, `misp-galaxy:mitre-attack-pattern="Command Message - T1692.001"`, "#0088cc")
	if err != nil || a != b {
		t.Fatalf("%v %s %s", err, a, b)
	}
}

func TestEnableTaxonomy(t *testing.T) {
	_, c := newFake(t)
	ctx := context.Background()
	if already, err := c.EnableTaxonomy(ctx, "tlp"); err != nil || already {
		t.Fatal(already, err)
	}
	if already, err := c.EnableTaxonomy(ctx, "tlp"); err != nil || !already {
		t.Fatal("second call: ", already, err)
	}
	if _, err := c.EnableTaxonomy(ctx, "nope"); err == nil {
		t.Fatal("unknown namespace accepted")
	}
}
