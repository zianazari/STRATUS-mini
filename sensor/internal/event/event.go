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

	Src   *Source     `json:"src,omitempty"`
	Link  *Link       `json:"link,omitempty"`
	Rate  *Rate       `json:"rate,omitempty"`
	Kin   *Kinematics `json:"kin,omitempty"`
	Geo   *Geo        `json:"geo,omitempty"`
	Swarm *Swarm      `json:"swarm,omitempty"`
	Intel *Intel      `json:"intel,omitempty"`
	Cmd   *Command    `json:"cmd,omitempty"`
}

// Intel is set when the sender matches a known-bad indicator: from MISP
// (analyst-curated, to_ids) or from the offline seed file. It is nil for
// senders that are not listed.
// Command says whom a command-type message is addressed to, compared with
// the sender's own system ID (a rule cannot compare two fields).
type Command struct {
	// Target is "self" (target_system == sender's sysid: the aircraft talks
	// to its own components, e.g. its gimbal), "broadcast" (target_system 0)
	// or "other".
	Target string `json:"target"`
}

type Intel struct {
	Listed      bool   `json:"listed"`
	IPListed    bool   `json:"ip_listed"`
	SysIDListed bool   `json:"sysid_listed"`
	Source      string `json:"source"`            // misp | file
	Ref         string `json:"ref,omitempty"`     // MISP event/attribute, or file name
	Comment     string `json:"comment,omitempty"` // why it is listed
}

// Link describes the frame's place in its sender's stream. MAVLink senders
// number their frames 0-255 and wrap; a replayed frame carries an old number,
// and a replayed position carries an old drone clock.
type Link struct {
	SeqDelta  int    `json:"seq_delta"`  // (seq - last seq) mod 256: 1 normal, 2+ lost frames
	SeqStatus string `json:"seq_status"` // first | ok | gap | duplicate | backward | resync
	// Duplicate or backward frames from this system/component in the anomaly window.
	SeqAnomalies int `json:"seq_anomalies"`
	// GLOBAL_POSITION_INT only: time_boot_ms is older than the newest seen
	// from this system, and how often that happened in the anomaly window.
	ClockRegressed   bool `json:"clock_regressed"`
	ClockRegressions int  `json:"clock_regressions"`
}

// Rate is HEARTBEAT frequency, set on HEARTBEAT events. A healthy system
// sends 1 Hz.
type Rate struct {
	HeartbeatSysID float64 `json:"heartbeat_per_s_sysid"`  // from this sysid
	HeartbeatSrcIP float64 `json:"heartbeat_per_s_src_ip"` // from this IP, any sysid
}

// Geo is the position against the geofence (swarm positions only).
type Geo struct {
	Inside        bool    `json:"inside"`
	OutsideM      float64 `json:"outside_m"` // distance outside the polygon, 0 inside
	AltRelM       float64 `json:"alt_rel_m"`
	AboveCeilingM float64 `json:"above_ceiling_m"` // 0 if below the ceiling or no ceiling
}

// Swarm compares a drone's reported position with where its neighbours and
// the planned formation put it.
type Swarm struct {
	Neighbours int     `json:"neighbours"`  // fresh neighbour positions used
	DeviationM float64 `json:"deviation_m"` // median distance from the neighbour-predicted positions
	HeadingDeg float64 `json:"heading_deg"` // formation direction of travel estimated from neighbours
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
