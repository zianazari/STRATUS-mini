// Package ruletest runs every detection rule against its fixtures:
//
//	detections/tests/<rule-id>/should_fire/*.json
//	detections/tests/<rule-id>/should_not_fire/*.json
//
// Unlike falcon's single-event fixtures, a fixture here is a short sequence
// of frames, because most drone attacks only show against history. Each
// frame is encoded into a real MAVLink 2 packet and then goes through the
// same normalize -> enrich -> detect path as live UDP traffic. A should_fire
// fixture passes if the rule matches at least one frame; a should_not_fire
// fixture passes if it matches none.
//
// The runner also fails a rule that has no fixtures on either side, fixture
// folders for rules that do not exist, and ATT&CK IDs that are not active
// techniques in detections/attack-ics.tsv.
package ruletest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/enrich"
	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/intel"
	"stratus-mini/sensor/internal/mav"
	"stratus-mini/sensor/internal/normalize"
)

// Fixture is one test file.
type Fixture struct {
	Description string  `json:"description"`
	Frames      []Frame `json:"frames"`
}

// Frame is one MAVLink frame as a fixture author writes it.
type Frame struct {
	T      float64        `json:"t"`   // seconds after the fixture starts (receive time)
	Src    string         `json:"src"` // ip:port it came from
	SysID  int            `json:"sysid"`
	CompID int            `json:"compid"`
	Seq    int            `json:"seq"`
	Msg    string         `json:"msg"`
	Fields map[string]any `json:"fields"`
}

// Epoch is the receive time of t=0 in every fixture.
var Epoch = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// LoadFixture reads and checks a fixture. Unknown keys are errors.
func LoadFixture(path string) (*Fixture, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f Fixture
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if strings.TrimSpace(f.Description) == "" {
		return nil, fmt.Errorf("%s: description is required", path)
	}
	if len(f.Frames) == 0 {
		return nil, fmt.Errorf("%s: no frames", path)
	}
	return &f, nil
}

// Events encodes, decodes and enriches the fixture's frames in order, with
// a fresh Enricher, exactly as the live pipeline would.
// in may be nil (no threat intelligence).
func (f *Fixture) Events(m *config.Mission, in enrich.IntelSource) ([]event.Event, error) {
	en := enrich.New(m)
	en.Intel = in
	var out []event.Event
	for i, fr := range f.Frames {
		if fr.SysID < 1 || fr.SysID > 255 || fr.CompID < 0 || fr.CompID > 255 || fr.Seq < 0 || fr.Seq > 255 {
			return nil, fmt.Errorf("frame %d: sysid/compid/seq out of range", i)
		}
		src, err := netip.ParseAddrPort(fr.Src)
		if err != nil {
			return nil, fmt.Errorf("frame %d: src: %w", i, err)
		}
		data, err := mav.Encode(mav.Spec{SysID: uint8(fr.SysID), CompID: uint8(fr.CompID), Seq: uint8(fr.Seq), Msg: fr.Msg, Fields: fr.Fields})
		if err != nil {
			return nil, fmt.Errorf("frame %d: %w", i, err)
		}
		ts := Epoch.Add(time.Duration(fr.T * float64(time.Second)))
		evs, err := normalize.Normalize(event.Packet{TS: ts, Src: src, Data: data})
		if err != nil {
			return nil, fmt.Errorf("frame %d: decode: %w", i, err)
		}
		for _, ev := range evs {
			en.Enrich(&ev)
			out = append(out, ev)
		}
	}
	return out, nil
}

// Case is the result of one fixture against one rule.
type Case struct {
	RuleID   string
	Fixture  string
	Expect   bool // true = should fire
	Got      bool
	FirstHit int // index of the first matching frame, -1 if none
	Err      error
}

// Passed reports whether the fixture behaved as expected.
func (c Case) Passed() bool { return c.Err == nil && c.Expect == c.Got }

// Report is the full result of a run.
type Report struct {
	Cases    []Case
	Problems []string // structural problems, such as rules without fixtures
}

// Failed reports whether anything failed.
func (r Report) Failed() bool {
	if len(r.Problems) > 0 {
		return true
	}
	for _, c := range r.Cases {
		if !c.Passed() {
			return true
		}
	}
	return false
}

// Options are the inputs of a run.
type Options struct {
	RulesDir, TestsDir, MissionFile, AttackFile string
	// IntelFile is the offline indicator list fixtures run against
	// (config/intel-seed.yaml), standing in for MISP. Optional.
	IntelFile string
}

// Run loads everything and checks every rule against its fixtures.
func Run(o Options) (Report, error) {
	rules, err := detect.LoadDir(o.RulesDir)
	if err != nil {
		return Report{}, err
	}
	mission, err := config.Load(o.MissionFile)
	if err != nil {
		return Report{}, err
	}
	techniques, err := LoadTechniques(o.AttackFile)
	if err != nil {
		return Report{}, err
	}

	var in enrich.IntelSource
	if o.IntelFile != "" {
		inds, err := intel.LoadFile(o.IntelFile)
		if err != nil {
			return Report{}, err
		}
		st := intel.NewStore()
		st.Replace("file", inds)
		in = st
	}

	var rep Report
	ruleIDs := map[string]bool{}
	for _, r := range rules {
		ruleIDs[r.ID] = true
		for _, id := range r.Mitre {
			if _, ok := techniques[id]; !ok {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: mitre %s is not an active ATT&CK for ICS technique (see %s)", r.ID, id, o.AttackFile))
			}
		}
		for _, expect := range []bool{true, false} {
			sub := "should_not_fire"
			if expect {
				sub = "should_fire"
			}
			files, _ := filepath.Glob(filepath.Join(o.TestsDir, r.ID, sub, "*.json"))
			sort.Strings(files)
			if len(files) == 0 {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: no fixtures in %s/", r.ID, filepath.Join(o.TestsDir, r.ID, sub)))
			}
			for _, f := range files {
				rep.Cases = append(rep.Cases, runOne(r, mission, in, f, expect))
			}
		}
	}

	// Fixtures for a rule that no longer exists usually mean a rename went wrong.
	dirs, _ := os.ReadDir(o.TestsDir)
	for _, d := range dirs {
		if d.IsDir() && !ruleIDs[d.Name()] {
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s/: fixtures for unknown rule", filepath.Join(o.TestsDir, d.Name())))
		}
	}
	return rep, nil
}

func runOne(r *detect.Rule, m *config.Mission, in enrich.IntelSource, file string, expect bool) Case {
	c := Case{RuleID: r.ID, Fixture: file, Expect: expect, FirstHit: -1}
	fx, err := LoadFixture(file)
	if err != nil {
		c.Err = err
		return c
	}
	events, err := fx.Events(m, in)
	if err != nil {
		c.Err = err
		return c
	}
	for i, ev := range events {
		hit, err := detect.Matches(r, ev)
		if err != nil {
			c.Err = err
			return c
		}
		if hit {
			c.Got, c.FirstHit = true, i
			break
		}
	}
	return c
}

// LoadTechniques reads detections/attack-ics.tsv (id<TAB>name, # comments).
func LoadTechniques(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, name, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, fmt.Errorf("%s: bad line %q", path, line)
		}
		out[id] = name
	}
	return out, sc.Err()
}
