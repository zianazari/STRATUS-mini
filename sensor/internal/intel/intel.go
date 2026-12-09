// Package intel holds the known-bad indicators the sensor checks every frame
// against: source IPs and MAVLink system IDs.
//
// Indicators come from several sources, each replaced as a whole when it
// refreshes: the MISP pull ("misp") and an optional offline file ("file"),
// which keeps the known-bad rule testable without MISP. Lookups are
// lock-free reads of an immutable snapshot, because they happen on every frame.
package intel

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"stratus-mini/sensor/internal/event"
)

// Kind is what an indicator matches.
type Kind string

// Indicator kinds.
const (
	IP    Kind = "ip"
	SysID Kind = "sysid"
)

// Indicator is one known-bad value.
type Indicator struct {
	Kind    Kind
	Value   string // canonical: netip.Addr.String() or decimal sysid
	Ref     string // where it came from (MISP event/attribute, file name)
	Comment string
}

// NewIP validates and canonicalises an IP indicator.
func NewIP(s, ref, comment string) (Indicator, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return Indicator{}, fmt.Errorf("ip %q: %w", s, err)
	}
	return Indicator{Kind: IP, Value: a.Unmap().WithZone("").String(), Ref: ref, Comment: comment}, nil
}

// NewSysID validates a MAVLink system ID indicator (1-255).
func NewSysID(s, ref, comment string) (Indicator, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 255 {
		return Indicator{}, fmt.Errorf("sysid %q: must be 1-255", s)
	}
	return Indicator{Kind: SysID, Value: strconv.Itoa(n), Ref: ref, Comment: comment}, nil
}

type entry struct {
	source string
	ind    Indicator
}

type snapshot struct {
	ip    map[string]entry
	sysid map[string]entry
}

// SourceStats describes one source.
type SourceStats struct {
	Indicators int       `json:"indicators"`
	Updated    time.Time `json:"updated"`
}

// Store is safe for concurrent use.
type Store struct {
	mu      sync.Mutex // serialises writers
	sources map[string][]Indicator
	updated map[string]time.Time
	snap    atomic.Pointer[snapshot]
}

// NewStore returns an empty store.
func NewStore() *Store {
	s := &Store{sources: map[string][]Indicator{}, updated: map[string]time.Time{}}
	s.snap.Store(&snapshot{ip: map[string]entry{}, sysid: map[string]entry{}})
	return s
}

// Replace sets all indicators of one source.
func (s *Store) Replace(source string, inds []Indicator) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sources[source] = slices.Clone(inds)
	s.updated[source] = time.Now().UTC()

	next := &snapshot{ip: map[string]entry{}, sysid: map[string]entry{}}
	for _, src := range slices.Sorted(maps.Keys(s.sources)) { // deterministic winner on overlap
		for _, ind := range s.sources[src] {
			m := next.ip
			if ind.Kind == SysID {
				m = next.sysid
			}
			if _, dup := m[ind.Value]; !dup {
				m[ind.Value] = entry{src, ind}
			}
		}
	}
	s.snap.Store(next)
}

// Lookup returns what is known about a sender, or nil if it is not listed.
func (s *Store) Lookup(ip string, sysid int) *event.Intel {
	snap := s.snap.Load()
	e1, ipHit := snap.ip[ip]
	e2, idHit := snap.sysid[strconv.Itoa(sysid)]
	if !ipHit && !idHit {
		return nil
	}
	first := e1
	if !ipHit {
		first = e2
	}
	return &event.Intel{Listed: true, IPListed: ipHit, SysIDListed: idHit,
		Source: first.source, Ref: first.ind.Ref, Comment: first.ind.Comment}
}

// Stats returns per-source counts and refresh times.
func (s *Store) Stats() map[string]SourceStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]SourceStats{}
	for src, inds := range s.sources {
		out[src] = SourceStats{Indicators: len(inds), Updated: s.updated[src]}
	}
	return out
}

// File is the offline indicator list (config/intel-seed.yaml).
type File struct {
	Indicators []struct {
		IP      string `yaml:"ip"`
		SysID   int    `yaml:"sysid"`
		Comment string `yaml:"comment"`
	} `yaml:"indicators"`
}

// LoadFile reads an indicator file. Each entry has exactly one of ip or sysid.
func LoadFile(path string) ([]Indicator, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []Indicator
	for i, e := range f.Indicators {
		var ind Indicator
		switch {
		case e.IP != "" && e.SysID == 0:
			ind, err = NewIP(e.IP, path, e.Comment)
		case e.IP == "" && e.SysID != 0:
			ind, err = NewSysID(strconv.Itoa(e.SysID), path, e.Comment)
		default:
			err = fmt.Errorf("needs exactly one of ip or sysid")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: indicator %d: %w", path, i, err)
		}
		out = append(out, ind)
	}
	return out, nil
}
