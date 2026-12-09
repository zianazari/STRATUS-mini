package misp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"stratus-mini/sensor/internal/event"
)

// Tags the sensor puts on what it pushes.
const (
	TagObservation = "stratus-mini:observation" // events the sensor created
	TagSysID       = "stratus-mini:mavlink-sysid"
	TagBlocklist   = "stratus-mini:blocklist" // analyst-curated, pulled back
)

// SinkConfig configures the push side.
type SinkConfig struct {
	TLP        string            // event tag, e.g. "tlp:amber"
	Techniques map[string]string // ATT&CK ID -> name, for galaxy tags
	QueueSize  int               // default 256
	Timeout    time.Duration     // per alert, all requests included; default 20s
	Retries    int               // extra attempts per alert; 0 means 2, negative means none
	Log        *slog.Logger
}

// SinkStats are the push counters (served on /stats, and as metrics in M4).
type SinkStats struct {
	Pushed     uint64    `json:"pushed"`  // alerts fully recorded in MISP
	Failed     uint64    `json:"failed"`  // alerts given up on after retries
	Dropped    uint64    `json:"dropped"` // alerts refused because the queue was full
	Events     uint64    `json:"events_created"`
	Attributes uint64    `json:"attributes_added"`
	Sightings  uint64    `json:"sightings_added"`
	Queued     int       `json:"queued"`
	LastError  string    `json:"last_error,omitempty"`
	LastOK     time.Time `json:"last_ok,omitzero"`
}

// Sink records alerts in MISP. It implements sink.Sink.
//
// Layout: one MISP event per rule per UTC day ("STRATUS-mini 2026-12-09:
// <rule title> [<rule id>]"), tagged with the TLP, stratus-mini:observation
// and the rule's ATT&CK galaxy clusters, holding a text attribute with the
// rule ID. Each alert adds its indicators: the MAVLink sysid (text, tagged
// stratus-mini:mavlink-sysid) and the source IP (ip-src), unless it is a
// loopback or unspecified address. An indicator already in the event gets a
// sighting instead of a duplicate.
//
// Every attribute is pushed with to_ids=false: these are observations, not
// vetted indicators, and the pull side only takes to_ids attributes from
// blocklist events. Otherwise one alert would put its own sender on the
// blocklist and every later frame from it would alert again.
//
// MISP calls happen on a worker goroutine with a bounded queue, so a slow or
// unreachable MISP never stalls detection; WriteAlert only enqueues.
type Sink struct {
	c   *Client
	cfg SinkConfig
	q   chan event.Alert
	wg  sync.WaitGroup

	ctx    context.Context
	cancel context.CancelFunc

	// worker-only caches
	events map[string]ID // event info -> id
	attrs  map[string]ID // event id|type|value -> attribute id
	tags   map[string]ID // tag name -> id

	pushed, failed, dropped, nEvents, nAttrs, nSightings atomic.Uint64
	mu                                                   sync.Mutex
	lastErr                                              string
	lastOK                                               time.Time
	now                                                  func() time.Time
}

// NewSink starts the worker.
func NewSink(c *Client, cfg SinkConfig) *Sink {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 256
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	} else if cfg.Retries == 0 {
		cfg.Retries = 2
	}
	if cfg.TLP == "" {
		cfg.TLP = "tlp:amber"
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	s := &Sink{c: c, cfg: cfg, q: make(chan event.Alert, cfg.QueueSize),
		events: map[string]ID{}, attrs: map[string]ID{}, tags: map[string]ID{}, now: time.Now}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(1)
	go s.worker()
	return s
}

// Name implements sink.Sink.
func (s *Sink) Name() string { return "misp" }

// WriteAlert queues the alert; it never blocks.
func (s *Sink) WriteAlert(_ context.Context, a event.Alert) (err error) {
	defer func() {
		if recover() != nil { // queue closed: Close already ran
			err = errors.New("misp sink closed")
		}
	}()
	select {
	case s.q <- a:
		return nil
	default:
		s.dropped.Add(1)
		return errors.New("misp queue full, alert dropped")
	}
}

// WriteDeadLetter implements sink.Sink. Undecodable datagrams are not threat
// intelligence; the file sink keeps them.
func (s *Sink) WriteDeadLetter(context.Context, event.DeadLetter) error { return nil }

// Close drains the queue for up to 10 s, then gives up on the rest.
func (s *Sink) Close() error {
	close(s.q)
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.cancel()
		<-done
	}
	s.cancel()
	return nil
}

// Stats returns the counters.
func (s *Sink) Stats() SinkStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SinkStats{Pushed: s.pushed.Load(), Failed: s.failed.Load(), Dropped: s.dropped.Load(),
		Events: s.nEvents.Load(), Attributes: s.nAttrs.Load(), Sightings: s.nSightings.Load(),
		Queued: len(s.q), LastError: s.lastErr, LastOK: s.lastOK}
}

func (s *Sink) worker() {
	defer s.wg.Done()
	for a := range s.q {
		var err error
		for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
			if attempt > 0 {
				select {
				case <-time.After(time.Duration(attempt*attempt) * time.Second):
				case <-s.ctx.Done():
				}
			}
			if s.ctx.Err() != nil {
				break
			}
			ctx, cancel := context.WithTimeout(s.ctx, s.cfg.Timeout)
			err = s.push(ctx, a)
			cancel()
			if err == nil {
				break
			}
		}
		s.mu.Lock()
		if err != nil {
			s.failed.Add(1)
			s.lastErr = err.Error()
			s.cfg.Log.Warn("misp push failed", "alert", a.ID, "rule", a.RuleID, "err", err)
		} else {
			s.pushed.Add(1)
			s.lastOK = s.now().UTC()
		}
		s.mu.Unlock()
	}
}

// EventInfo is the info line of the event an alert belongs to.
func EventInfo(a event.Alert) string {
	return fmt.Sprintf("STRATUS-mini %s: %s [%s]", a.DetectedAt.UTC().Format(time.DateOnly), a.Title, a.RuleID)
}

func (s *Sink) push(ctx context.Context, a event.Alert) error {
	eventID, err := s.event(ctx, a)
	if err != nil {
		return err
	}
	for _, ind := range indicators(a) {
		if err := s.indicator(ctx, eventID, ind); err != nil {
			return err
		}
	}
	return nil
}

// event returns the event for the alert's rule and day, creating it once.
func (s *Sink) event(ctx context.Context, a event.Alert) (ID, error) {
	info := EventInfo(a)
	if id, ok := s.events[info]; ok {
		return id, nil
	}
	// After a restart the event may already exist.
	if ev, err := s.c.FindEvent(ctx, info); err != nil {
		return "", err
	} else if ev != nil {
		s.events[info] = ev.ID
		return ev.ID, nil
	}

	ev, err := s.c.AddEvent(ctx, NewEvent{
		Info: info, Date: a.DetectedAt.UTC().Format(time.DateOnly),
		ThreatLevelID: ThreatLevel(a.Severity), Analysis: "0", Distribution: "0",
	})
	if err != nil {
		return "", err
	}
	s.nEvents.Add(1)
	// Cache now: if tagging fails, the retry must not create a second event.
	s.events[info] = ev.ID

	tags := []struct{ name, colour string }{{s.cfg.TLP, "#FFC000"}, {TagObservation, "#336699"}}
	for _, id := range a.Mitre {
		if name, ok := s.cfg.Techniques[id]; ok {
			tags = append(tags, struct{ name, colour string }{GalaxyTag(id, name), "#0088cc"})
		}
	}
	for _, t := range tags {
		tagID, err := s.tag(ctx, t.name, t.colour)
		if err != nil {
			return "", err
		}
		if err := s.c.TagEvent(ctx, ev.ID, tagID); err != nil {
			return "", err
		}
	}
	if _, err := s.c.AddAttribute(ctx, ev.ID, NewAttribute{
		Category: "Other", Type: "text", Value: a.RuleID, Distribution: "5",
		Comment: "STRATUS-mini detection rule: " + a.Title,
	}); err != nil {
		return "", err
	}
	s.nAttrs.Add(1)
	return ev.ID, nil
}

func (s *Sink) tag(ctx context.Context, name, colour string) (ID, error) {
	if id, ok := s.tags[name]; ok {
		return id, nil
	}
	id, err := s.c.EnsureTag(ctx, name, colour)
	if err != nil {
		return "", err
	}
	s.tags[name] = id
	return id, nil
}

type indicator struct {
	attr NewAttribute
	tag  string // extra attribute tag, or ""
}

func indicators(a event.Alert) []indicator {
	out := []indicator{{
		attr: NewAttribute{Category: "Network activity", Type: "text", Value: strconv.Itoa(a.SysID), Distribution: "5",
			Comment: "MAVLink system ID of the sender"},
		tag: TagSysID,
	}}
	if ip, err := netip.ParseAddr(a.SrcIP); err == nil && !ip.IsLoopback() && !ip.IsUnspecified() {
		out = append(out, indicator{attr: NewAttribute{Category: "Network activity", Type: "ip-src", Value: ip.Unmap().String(),
			Distribution: "5", Comment: "source address of the MAVLink frames"}})
	}
	return out
}

// indicator adds the attribute, or a sighting if the event already has it.
func (s *Sink) indicator(ctx context.Context, eventID ID, ind indicator) error {
	key := string(eventID) + "|" + ind.attr.Type + "|" + ind.attr.Value
	id, known := s.attrs[key]
	if !known {
		found, err := s.c.SearchAttributes(ctx, AttributeQuery{EventID: eventID, Type: ind.attr.Type, Value: ind.attr.Value, Limit: 1})
		if err != nil {
			return err
		}
		if len(found) > 0 {
			id, known = found[0].ID, true
			s.attrs[key] = id
		}
	}
	if known {
		if err := s.c.AddSighting(ctx, id); err != nil {
			return err
		}
		s.nSightings.Add(1)
		return nil
	}

	attr, err := s.c.AddAttribute(ctx, eventID, ind.attr)
	if err != nil {
		return err
	}
	s.nAttrs.Add(1)
	s.attrs[key] = attr.ID
	if ind.tag != "" {
		tagID, err := s.tag(ctx, ind.tag, "#666666")
		if err != nil {
			return err
		}
		if err := s.c.TagAttribute(ctx, attr.ID, tagID); err != nil {
			return err
		}
	}
	return nil
}
