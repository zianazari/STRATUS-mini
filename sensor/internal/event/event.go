// Package event defines the records that flow through the pipeline:
// Packet (raw datagram) -> Event (one MAVLink frame, normalized, then
// enriched) -> Alert (a rule matched).
package event

import (
	"net/netip"
	"time"
)

// Packet is one UDP datagram as received.
type Packet struct {
	TS   time.Time
	Src  netip.AddrPort
	Data []byte
}

// Event is one MAVLink frame. normalize fills the top-level fields; enrich
// adds Src, Kin and later blocks. Rules address fields by their JSON names,
// e.g. "msg", "fields.command", "kin.drift_m".
type Event struct {
	ID      string         `json:"id"`
	TS      time.Time      `json:"ts"`
	SrcIP   string         `json:"src_ip"`
	SrcPort int            `json:"src_port"`
	Version int            `json:"mavlink_version"`
	Signed  bool           `json:"signed"`
	SysID   int            `json:"sysid"`
	CompID  int            `json:"compid"`
	Seq     int            `json:"seq"`
	MsgID   int            `json:"msg_id"`
	Msg     string         `json:"msg"`
	Fields  map[string]any `json:"fields,omitempty"`

	Src *Source     `json:"src,omitempty"`
	Kin *Kinematics `json:"kin,omitempty"`
}

// Source says who the sender claims to be, according to the mission config.
type Source struct {
	Role string `json:"role"` // swarm | gcs | unknown
	Name string `json:"name,omitempty"`
}

// Kinematics compares a drone's reported positions with its reported
// velocity. Set only on GLOBAL_POSITION_INT events that have a predecessor.
type Kinematics struct {
	DT            float64 `json:"dt_s"`              // time since the previous position, from the drone's clock
	StepM         float64 `json:"step_m"`            // distance moved since the previous position
	ImpliedSpeed  float64 `json:"implied_speed_mps"` // step_m / dt_s
	ReportedSpeed float64 `json:"reported_speed_mps"`
	DriftM        float64 `json:"drift_m"`  // reported displacement minus velocity-integrated displacement over the window
	WindowS       float64 `json:"window_s"` // how many seconds drift_m covers
}

// Alert is a rule match.
type Alert struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Mitre       []string  `json:"mitre,omitempty"`
	Description string    `json:"description"`
	DetectedAt  time.Time `json:"detected_at"`
	EventTime   time.Time `json:"event_time"`
	SysID       int       `json:"sysid"`
	SrcIP       string    `json:"src_ip"`
	SrcPort     int       `json:"src_port"`
	Msg         string    `json:"msg"`
	Event       Event     `json:"event"` // the evidence
}

// DeadLetter is a datagram that could not be fully decoded.
type DeadLetter struct {
	TS    time.Time `json:"ts"`
	Src   string    `json:"src"`
	Error string    `json:"error"`
	Len   int       `json:"len"`
	Hex   string    `json:"hex"` // first bytes only
}
