package misp

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"stratus-mini/sensor/internal/intel"
)

// Blocklist returns the known-bad indicators: attributes with to_ids set
// that carry the blocklist tag, on the attribute or on its event. IP
// attributes (ip-src, ip-dst) become IP indicators; text attributes tagged
// stratus-mini:mavlink-sysid become sysid indicators. Other attributes are
// skipped and counted.
func (c *Client) Blocklist(ctx context.Context, tag string) (inds []intel.Indicator, skipped int, err error) {
	yes := true
	attrs, err := c.SearchAttributes(ctx, AttributeQuery{Tags: []string{tag}, ToIDs: &yes, IncludeEventTags: true})
	if err != nil {
		return nil, 0, err
	}
	for _, a := range attrs {
		if !a.ToIDs { // the filter should guarantee it; do not trust it blindly
			skipped++
			continue
		}
		ref := fmt.Sprintf("misp event %s attribute %s", a.EventID, a.UUID)
		comment := a.Comment
		if comment == "" && a.Event != nil {
			comment = a.Event.Info
		}
		var ind intel.Indicator
		var e error
		switch {
		case a.Type == "ip-src" || a.Type == "ip-dst":
			ind, e = intel.NewIP(a.Value, ref, comment)
		case a.Type == "text" && a.HasTag(TagSysID):
			ind, e = intel.NewSysID(a.Value, ref, comment)
		default:
			skipped++
			continue
		}
		if e != nil {
			skipped++
			continue
		}
		inds = append(inds, ind)
	}
	return inds, skipped, nil
}

// PullStats describe the pull side.
type PullStats struct {
	OK         uint64    `json:"ok"`
	Failed     uint64    `json:"failed"`
	Indicators int       `json:"indicators"`
	Skipped    int       `json:"skipped"`
	LastError  string    `json:"last_error,omitempty"`
	LastOK     time.Time `json:"last_ok,omitzero"`
}

// Puller refreshes the "misp" source of an intel.Store.
type Puller struct {
	Client *Client
	Store  *intel.Store
	Tag    string
	Every  time.Duration
	Log    *slog.Logger

	mu sync.Mutex
	st PullStats
}

// Once pulls one time. On failure the previous indicators stay in place:
// MISP being down must not empty the blocklist.
func (p *Puller) Once(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	inds, skipped, err := p.Client.Blocklist(ctx, p.Tag)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.st.Failed++
		p.st.LastError = err.Error()
		return err
	}
	p.Store.Replace("misp", inds)
	p.st.OK++
	p.st.Indicators, p.st.Skipped, p.st.LastOK, p.st.LastError = len(inds), skipped, time.Now().UTC(), ""
	return nil
}

// Run pulls at once and then every p.Every until ctx ends. Until the first
// success it retries every 10 s, because MISP takes minutes to start.
func (p *Puller) Run(ctx context.Context) {
	log := p.Log
	if log == nil {
		log = slog.Default()
	}
	every := p.Every
	if every <= 0 {
		every = time.Minute
	}
	ok := false
	for {
		if err := p.Once(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("misp pull failed; keeping the previous blocklist", "err", err)
		} else {
			if !ok {
				log.Info("misp blocklist loaded", "indicators", p.Stats().Indicators, "tag", p.Tag)
			}
			ok = true
		}
		wait := every
		if !ok {
			wait = min(every, 10*time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Stats returns the counters.
func (p *Puller) Stats() PullStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.st
}
