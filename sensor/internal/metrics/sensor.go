package metrics

import (
	"net/http"
	"slices"

	"stratus-mini/sensor/internal/ingest"
	"stratus-mini/sensor/internal/intel"
	"stratus-mini/sensor/internal/misp"
	"stratus-mini/sensor/internal/pipeline"
)

// Sources are what /metrics reads. Push, Pull and Intel may be nil.
type Sources struct {
	Listener *ingest.Listener
	Pipeline *pipeline.Pipeline
	Swarm    *Swarm
	Intel    *intel.Store
	Push     *misp.Sink
	Pull     *misp.Puller
}

// Handler serves GET /metrics.
func Handler(src Sources) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w := NewWriter(rw)
		Write(w, src)
		_ = w.Flush()
	})
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Write writes every family. Names follow Prometheus conventions: a
// stratus_ prefix, base units, _total on counters.
func Write(w *Writer, src Sources) {
	if l := src.Listener; l != nil {
		w.One("stratus_udp_packets_total", "counter", "UDP datagrams received.", float64(l.Stats.Packets.Load()))
		w.One("stratus_udp_bytes_total", "counter", "UDP bytes received.", float64(l.Stats.Bytes.Load()))
		w.One("stratus_udp_dropped_total", "counter", "Datagrams dropped because the pipeline was full.", float64(l.Stats.Dropped.Load()))
	}
	if p := src.Pipeline; p != nil {
		snap := p.Snapshot()
		var msgs []Sample
		for m, n := range snap.FramesPerMsg {
			msgs = append(msgs, Sample{L("msg", m), float64(n)})
		}
		w.Family("stratus_frames_total", "counter", "Decoded MAVLink frames by message type.", msgs...)
		w.One("stratus_malformed_datagrams_total", "counter", "Datagrams that did not decode as MAVLink (dead letters).", float64(snap.Malformed))
		w.One("stratus_sink_errors_total", "counter", "Alerts a sink failed to accept.", float64(snap.SinkErrors))
		var rules []Sample
		for _, r := range snap.RulesLoaded {
			rules = append(rules, Sample{L("rule", r), 1})
		}
		w.Family("stratus_rule_loaded", "gauge", "1 for each detection rule loaded.", rules...)
	}
	if s := src.Swarm; s != nil {
		s.Write(w)
	}
	if st := src.Intel; st != nil {
		var n, upd []Sample
		stats := st.Stats()
		srcs := make([]string, 0, len(stats))
		for k := range stats {
			srcs = append(srcs, k)
		}
		slices.Sort(srcs)
		for _, k := range srcs {
			n = append(n, Sample{L("source", k), float64(stats[k].Indicators)})
			upd = append(upd, Sample{L("source", k), float64(stats[k].Updated.UnixNano()) / 1e9})
		}
		w.Family("stratus_intel_indicators", "gauge", "Known-bad indicators loaded, by source (misp, file).", n...)
		w.Family("stratus_intel_updated_timestamp_seconds", "gauge", "Unix time the source was last loaded.", upd...)
	}
	w.One("stratus_misp_enabled", "gauge", "1 if alerts are pushed to MISP.", b2f(src.Push != nil))
	if s := src.Push; s != nil {
		st := s.Stats()
		w.Family("stratus_misp_push_total", "counter", "Alerts handed to MISP, by result: ok, failed (after retries), dropped (queue full).",
			Sample{L("result", "ok"), float64(st.Pushed)}, Sample{L("result", "failed"), float64(st.Failed)}, Sample{L("result", "dropped"), float64(st.Dropped)})
		w.One("stratus_misp_events_created_total", "counter", "MISP events created.", float64(st.Events))
		w.One("stratus_misp_attributes_added_total", "counter", "MISP attributes added.", float64(st.Attributes))
		w.One("stratus_misp_sightings_added_total", "counter", "MISP sightings added for repeated indicators.", float64(st.Sightings))
		w.One("stratus_misp_push_queue_length", "gauge", "Alerts waiting for the MISP worker.", float64(st.Queued))
	}
	if p := src.Pull; p != nil {
		st := p.Stats()
		w.Family("stratus_misp_pull_total", "counter", "Blocklist pulls from MISP, by result.",
			Sample{L("result", "ok"), float64(st.OK)}, Sample{L("result", "failed"), float64(st.Failed)})
		if !st.LastOK.IsZero() {
			w.One("stratus_misp_pull_last_success_timestamp_seconds", "gauge", "Unix time of the last successful blocklist pull.", float64(st.LastOK.UnixNano())/1e9)
		}
	}
}
