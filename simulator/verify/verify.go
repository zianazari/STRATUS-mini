// Package verify talks to the sensor's HTTP API and judges each scenario:
// every expected alert must appear (else MISS), nothing outside Expect and
// Allow may appear (else FALSE POSITIVE), malformed datagrams must be counted,
// and the sensor must still answer /healthz afterwards (else CRASH).
package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"stratus-mini/simulator/scenario"
)

// Client is a minimal client for the sensor API.
type Client struct {
	Base string
	HTTP *http.Client
}

// New returns a client with short timeouts: a hung sensor counts as down.
func New(base string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Timeout: 3 * time.Second}}
}

// Alert is the part of a sensor alert the harness needs.
type Alert struct {
	Seq    uint64 `json:"seq"`
	RuleID string `json:"rule_id"`
	SysID  int    `json:"sysid"`
	Msg    string `json:"msg"`
}

// Stats is the part of /stats the harness needs.
type Stats struct {
	Packets   uint64 `json:"packets"`
	Dropped   uint64 `json:"dropped"`
	Frames    uint64 `json:"frames"`
	Malformed uint64 `json:"malformed"`
	// Intel is the known-bad indicator count per source (misp, file).
	Intel map[string]struct {
		Indicators int `json:"indicators"`
	} `json:"intel"`
}

// IntelIndicators is the total known-bad indicator count.
func (s Stats) IntelIndicators() int {
	n := 0
	for _, v := range s.Intel {
		n += v.Indicators
	}
	return n
}

// Health returns nil if the sensor answers "ok".
func (c *Client) Health() error {
	resp, err := c.HTTP.Get(c.Base + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}

// Reset clears the sensor's per-drone state between scenarios.
func (c *Client) Reset() error {
	resp, err := c.HTTP.Post(c.Base+"/reset", "text/plain", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("reset: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

// Stats reads the counters.
func (c *Client) Stats() (Stats, error) {
	var s Stats
	return s, c.get("/stats", &s)
}

// AlertsAfter returns alerts newer than seq and the newest seq.
func (c *Client) AlertsAfter(seq uint64) ([]Alert, uint64, error) {
	var out struct {
		Last   uint64  `json:"last"`
		Alerts []Alert `json:"alerts"`
	}
	err := c.get(fmt.Sprintf("/alerts?after=%d", seq), &out)
	return out.Alerts, out.Last, err
}

func (c *Client) get(path string, v any) error {
	resp, err := c.HTTP.Get(c.Base + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// Result is the verdict for one scenario.
type Result struct {
	Scenario   *scenario.Scenario
	Got        []scenario.Expect // distinct (rule, sysid) pairs that fired
	Missing    []scenario.Expect
	Unexpected []scenario.Expect
	Malformed  uint64 // undecodable datagrams counted during the scenario
	Problems   []string
}

// OK reports whether the scenario passed.
func (r Result) OK() bool {
	return len(r.Missing) == 0 && len(r.Unexpected) == 0 && len(r.Problems) == 0
}

// Judge compares what fired with what the scenario expects.
func Judge(sc *scenario.Scenario, alerts []Alert, malformed uint64, healthErr error) Result {
	r := Result{Scenario: sc, Malformed: malformed}
	for _, a := range alerts {
		k := scenario.Expect{RuleID: a.RuleID, SysID: a.SysID}
		if !slices.Contains(r.Got, k) {
			r.Got = append(r.Got, k)
		}
	}
	for _, e := range sc.Expect {
		if !slices.Contains(r.Got, e) {
			r.Missing = append(r.Missing, e)
		}
	}
	for _, g := range r.Got {
		if !slices.Contains(sc.Expect, g) && !slices.Contains(sc.Allow, g) {
			r.Unexpected = append(r.Unexpected, g)
		}
	}
	if malformed < sc.MinMalformed {
		r.Problems = append(r.Problems, fmt.Sprintf("sensor counted %d malformed datagrams, want at least %d", malformed, sc.MinMalformed))
	}
	if healthErr != nil {
		r.Problems = append(r.Problems, "sensor not healthy afterwards: "+healthErr.Error())
	}
	return r
}

// Format renders a list of (rule, sysid) pairs.
func Format(list []scenario.Expect) string {
	if len(list) == 0 {
		return "none"
	}
	parts := make([]string, len(list))
	for i, e := range list {
		parts[i] = fmt.Sprintf("%s/%d", e.RuleID, e.SysID)
	}
	return strings.Join(parts, ", ")
}
