// Command sensor listens for MAVLink on UDP and runs the detection pipeline.
//
// Configuration comes from flags, each with an environment variable default
// so the same binary works locally and in Docker:
//
//	-listen   LISTEN    UDP address for MAVLink            (:14550)
//	-http     HTTP_ADDR health and stats endpoint          (:8080)
//	-sink     SINK      comma-separated: file, misp         (file)
//	-data     DATA_DIR  where the file sink writes          (.data)
//	-rules    RULES_DIR detection rules                     (detections/rules)
//	-mission  MISSION   mission config                      (config/mission.yaml)
//	-attack   ATTACK_FILE ATT&CK for ICS names, for MISP galaxy tags (detections/attack-ics.tsv)
//	-intel    INTEL_FILE  offline known-bad list, e.g. config/intel-seed.yaml (none)
//	-allow-reset ALLOW_RESET=1  enable POST /reset (test harness only)
//
// MISP (all optional; without MISP_URL the sensor never contacts MISP):
//
//	MISP_URL            e.g. https://misp-nginx:8443
//	MISP_KEY            API key (from .env, never from a file in the repo)
//	MISP_VERIFY_TLS     "false" for a local self-signed certificate (true)
//	MISP_TLP            tag on created events (tlp:amber)
//	MISP_BLOCKLIST_TAG  tag of the analyst-curated blocklist (stratus-mini:blocklist)
//	INTEL_REFRESH       how often to pull the blocklist (60s)
//
// With MISP_URL and MISP_KEY set the blocklist is pulled; SINK must also
// include "misp" for alerts to be pushed.
//
// HTTP API:
//
//	GET  /healthz          "ok" while the pipeline runs
//	GET  /stats            counters (packets, frames, malformed, alerts per rule and drone) as JSON
//	GET  /metrics          the same and per-drone swarm state, for Prometheus
//	GET  /alerts?after=N   alerts with sequence number > N, newest last
//	POST /reset            forget per-drone history and suppression (only with -allow-reset)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/enrich"
	"stratus-mini/sensor/internal/event"
	"stratus-mini/sensor/internal/ingest"
	"stratus-mini/sensor/internal/intel"
	"stratus-mini/sensor/internal/metrics"
	"stratus-mini/sensor/internal/misp"
	"stratus-mini/sensor/internal/notify"
	"stratus-mini/sensor/internal/pipeline"
	"stratus-mini/sensor/internal/ruletest"
	"stratus-mini/sensor/internal/sink"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", env("LISTEN", ":14550"), "UDP address for MAVLink")
	httpAddr := flag.String("http", env("HTTP_ADDR", ":8080"), "HTTP address for /healthz and /stats")
	sinks := flag.String("sink", env("SINK", "file"), "comma-separated sinks (file)")
	dataDir := flag.String("data", env("DATA_DIR", ".data"), "directory for the file sink")
	rulesDir := flag.String("rules", env("RULES_DIR", "detections/rules"), "rules directory")
	missionFile := flag.String("mission", env("MISSION", "config/mission.yaml"), "mission config")
	attackFile := flag.String("attack", env("ATTACK_FILE", "detections/attack-ics.tsv"), "ATT&CK for ICS technique names")
	intelFile := flag.String("intel", env("INTEL_FILE", ""), "offline known-bad indicator file")
	allowReset := flag.Bool("allow-reset", env("ALLOW_RESET", "") == "1", "enable POST /reset (test harness only)")
	flag.Parse()

	refresh, err := time.ParseDuration(env("INTEL_REFRESH", "60s"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "INTEL_REFRESH:", err)
		os.Exit(2)
	}
	o := options{listen: *listen, httpAddr: *httpAddr, sinks: *sinks, dataDir: *dataDir, rulesDir: *rulesDir,
		missionFile: *missionFile, attackFile: *attackFile, intelFile: *intelFile, allowReset: *allowReset,
		mispURL: os.Getenv("MISP_URL"), mispKey: os.Getenv("MISP_KEY"), mispVerifyTLS: env("MISP_VERIFY_TLS", "true") != "false",
		mispTLP: env("MISP_TLP", "tlp:amber"), blocklistTag: env("MISP_BLOCKLIST_TAG", misp.TagBlocklist), intelRefresh: refresh}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log, o); err != nil {
		log.Error("sensor stopped", "err", err)
		os.Exit(1)
	}
}

type options struct {
	listen, httpAddr, sinks, dataDir, rulesDir, missionFile, attackFile, intelFile string
	allowReset                                                                     bool
	mispURL, mispKey, mispTLP, blocklistTag                                        string
	mispVerifyTLS                                                                  bool
	intelRefresh                                                                   time.Duration
}

// services are the optional parts, for /stats.
type services struct {
	store  *intel.Store
	push   *misp.Sink
	puller *misp.Puller
}

func run(log *slog.Logger, o options) error {
	mission, err := config.Load(o.missionFile)
	if err != nil {
		return err
	}
	rules, err := detect.LoadDir(o.rulesDir)
	if err != nil {
		return err
	}

	svc := services{store: intel.NewStore()}
	if o.intelFile != "" {
		inds, err := intel.LoadFile(o.intelFile)
		if err != nil {
			return err
		}
		svc.store.Replace("file", inds)
		log.Info("offline intel loaded", "file", o.intelFile, "indicators", len(inds))
	}
	var client *misp.Client
	if o.mispURL != "" {
		if client, err = misp.New(o.mispURL, o.mispKey, !o.mispVerifyTLS); err != nil {
			return err
		}
		if !o.mispVerifyTLS {
			log.Warn("MISP TLS certificate is not verified (MISP_VERIFY_TLS=false); use only with a local instance")
		}
	}

	configured, err := buildSinks(log, o, client, &svc)
	if err != nil {
		return err
	}
	recent := sink.NewMemory(1000) // always on: backs GET /alerts
	out := sink.Multi{recent, configured}
	defer out.Close()

	l, err := ingest.Listen(o.listen)
	if err != nil {
		return err
	}
	enricher := enrich.New(mission)
	enricher.Intel = svc.store
	swarm := metrics.NewSwarm()
	p := &pipeline.Pipeline{
		Observer:  swarm,
		Enricher:  enricher,
		Engine:    detect.NewEngine(rules),
		Sink:      out,
		Notifiers: []notify.Notifier{&notify.Writer{W: os.Stdout}},
		Log:       log,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if client != nil {
		svc.puller = &misp.Puller{Client: client, Store: svc.store, Tag: o.blocklistTag, Every: o.intelRefresh, Log: log}
		go svc.puller.Run(ctx)
	}

	mux := handler(l, p, recent, &svc, o.allowReset, log)
	mux.Handle("GET /metrics", metrics.Handler(metrics.Sources{Listener: l, Pipeline: p, Swarm: swarm, Intel: svc.store, Push: svc.push, Pull: svc.puller}))
	srv := &http.Server{Addr: o.httpAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("http", "err", err)
		}
	}()

	packets := make(chan event.Packet, 4096)
	done := make(chan struct{})
	go func() { p.Run(packets); close(done) }()

	log.Info("sensor up", "udp", l.Addr().String(), "http", o.httpAddr, "rules", len(p.Engine.Rules()), "sink", o.sinks,
		"swarm", len(mission.Swarm), "ground_stations", len(mission.GroundStations), "misp", o.mispURL != "", "allow_reset", o.allowReset)
	if err := l.Run(ctx, packets); err != nil {
		return err
	}
	<-done // drain the pipeline before closing sinks
	shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	log.Info("sensor stopped cleanly")
	return nil
}

func buildSinks(log *slog.Logger, o options, client *misp.Client, svc *services) (sink.Sink, error) {
	var out sink.Multi
	for _, name := range strings.Split(o.sinks, ",") {
		switch strings.TrimSpace(name) {
		case "file":
			f, err := sink.NewFile(o.dataDir)
			if err != nil {
				return nil, err
			}
			out = append(out, f)
		case "misp":
			if client == nil {
				return nil, fmt.Errorf("SINK=misp needs MISP_URL and MISP_KEY (see .env.example)")
			}
			techniques, err := ruletest.LoadTechniques(o.attackFile)
			if err != nil {
				return nil, fmt.Errorf("galaxy names: %w", err)
			}
			svc.push = misp.NewSink(client, misp.SinkConfig{TLP: o.mispTLP, Techniques: techniques, Log: log})
			out = append(out, svc.push)
		default:
			return nil, fmt.Errorf("unknown sink %q (available: file, misp)", name)
		}
	}
	return out, nil
}

func handler(l *ingest.Listener, p *pipeline.Pipeline, recent *sink.Memory, svc *services, allowReset bool, log *slog.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		type mispStats struct {
			Push *misp.SinkStats `json:"push,omitempty"`
			Pull *misp.PullStats `json:"pull,omitempty"`
		}
		var ms *mispStats
		if svc.push != nil || svc.puller != nil {
			ms = &mispStats{}
			if svc.push != nil {
				st := svc.push.Stats()
				ms.Push = &st
			}
			if svc.puller != nil {
				st := svc.puller.Stats()
				ms.Pull = &st
			}
		}
		_ = json.NewEncoder(w).Encode(struct {
			Packets uint64 `json:"packets"`
			Dropped uint64 `json:"dropped"`
			pipeline.Snapshot
			Intel map[string]intel.SourceStats `json:"intel"`
			MISP  *mispStats                   `json:"misp,omitempty"`
		}{l.Stats.Packets.Load(), l.Stats.Dropped.Load(), p.Snapshot(), svc.store.Stats(), ms})
	})
	mux.HandleFunc("GET /alerts", func(w http.ResponseWriter, r *http.Request) {
		var after uint64
		if v := r.URL.Query().Get("after"); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				http.Error(w, "after must be a number", http.StatusBadRequest)
				return
			}
			after = n
		}
		alerts, last := recent.After(after)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Last   uint64          `json:"last"`
			Alerts []sink.Numbered `json:"alerts"`
		}{last, alerts})
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, _ *http.Request) {
		if !allowReset {
			http.Error(w, "reset is disabled; start the sensor with -allow-reset (test harness only)", http.StatusForbidden)
			return
		}
		p.Reset()
		log.Info("state reset by API")
		fmt.Fprintln(w, "ok")
	})
	return mux
}
