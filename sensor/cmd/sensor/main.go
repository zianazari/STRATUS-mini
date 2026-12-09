// Command sensor listens for MAVLink on UDP and runs the detection pipeline.
//
// Configuration comes from flags, each with an environment variable default
// so the same binary works locally and in Docker:
//
//	-listen   LISTEN    UDP address for MAVLink            (:14550)
//	-http     HTTP_ADDR health and stats endpoint          (:8080)
//	-sink     SINK      comma-separated sinks; "file" now   (file)
//	-data     DATA_DIR  where the file sink writes          (.data)
//	-rules    RULES_DIR detection rules                     (detections/rules)
//	-mission  MISSION   mission config                      (config/mission.yaml)
//	-allow-reset ALLOW_RESET=1  enable POST /reset (test harness only)
//
// HTTP API:
//
//	GET  /healthz          "ok" while the pipeline runs
//	GET  /stats            counters (packets, frames, malformed, alerts per rule and drone)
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
	"stratus-mini/sensor/internal/notify"
	"stratus-mini/sensor/internal/pipeline"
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
	allowReset := flag.Bool("allow-reset", env("ALLOW_RESET", "") == "1", "enable POST /reset (test harness only)")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log, *listen, *httpAddr, *sinks, *dataDir, *rulesDir, *missionFile, *allowReset); err != nil {
		log.Error("sensor stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, listen, httpAddr, sinkNames, dataDir, rulesDir, missionFile string, allowReset bool) error {
	mission, err := config.Load(missionFile)
	if err != nil {
		return err
	}
	rules, err := detect.LoadDir(rulesDir)
	if err != nil {
		return err
	}
	configured, err := buildSinks(sinkNames, dataDir)
	if err != nil {
		return err
	}
	recent := sink.NewMemory(1000) // always on: backs GET /alerts
	out := sink.Multi{recent, configured}
	defer out.Close()

	l, err := ingest.Listen(listen)
	if err != nil {
		return err
	}
	p := &pipeline.Pipeline{
		Enricher:  enrich.New(mission),
		Engine:    detect.NewEngine(rules),
		Sink:      out,
		Notifiers: []notify.Notifier{&notify.Writer{W: os.Stdout}},
		Log:       log,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{Addr: httpAddr, Handler: handler(l, p, recent, allowReset, log), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("http", "err", err)
		}
	}()

	packets := make(chan event.Packet, 4096)
	done := make(chan struct{})
	go func() { p.Run(packets); close(done) }()

	log.Info("sensor up", "udp", l.Addr().String(), "http", httpAddr, "rules", len(p.Engine.Rules()), "sink", sinkNames,
		"swarm", len(mission.Swarm), "ground_stations", len(mission.GroundStations), "allow_reset", allowReset)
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

func buildSinks(names, dataDir string) (sink.Sink, error) {
	var out sink.Multi
	for _, name := range strings.Split(names, ",") {
		switch strings.TrimSpace(name) {
		case "file":
			f, err := sink.NewFile(dataDir)
			if err != nil {
				return nil, err
			}
			out = append(out, f)
		default:
			return nil, fmt.Errorf("unknown sink %q (available: file)", name)
		}
	}
	return out, nil
}

func handler(l *ingest.Listener, p *pipeline.Pipeline, recent *sink.Memory, allowReset bool, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Packets uint64 `json:"packets"`
			Dropped uint64 `json:"dropped"`
			pipeline.Snapshot
		}{l.Stats.Packets.Load(), l.Stats.Dropped.Load(), p.Snapshot()})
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
