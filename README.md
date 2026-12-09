# STRATUS-mini

A small, runnable prototype of cyber-physical threat detection for a drone swarm: a Go
simulator flies four drones and sends MAVLink telemetry over UDP, mixed with attacks and
benign near-misses. A Go sensor decodes the traffic, enriches it with per-drone state and
runs YAML detection rules with test fixtures. Alerts go to a file and to MISP; MISP's
analyst-curated blocklist comes back into detection.

> **Status: milestone 3 of 4.** Done so far: the simulator, the sensor pipeline, seven rules
> (GPS spoofing, unauthorized command, telemetry replay, heartbeat flood, geofence, swarm
> consistency, known-bad sender), `make test`, `make attack`, and MISP push/pull in Docker.
> Still to come: Prometheus/Grafana, CI and the full README (M4).

```bash
make test                          # unit tests + detection fixtures, no Docker, no MISP
make attack                        # every attack + benign near-miss, live over UDP; fails on any miss,
                                   # false positive or sensor crash (about 3 minutes)
make sensor                        # terminal 1: the sensor on UDP :14550
make scenario NAME=gps-dragoff     # terminal 2: fly the swarm with one scenario (make scenarios lists them)
make alerts

make up                            # Docker: sensor + MISP (first start takes several minutes)
make attack                        # now runs against the Docker sensor and fills MISP
make misp-block SYSID=66           # an analyst lists a sender; the sensor pulls it within 30 s
make down
```

It needs Go 1.26 or newer. If your local Go is older, the `go` command downloads 1.26
automatically (`GOTOOLCHAIN=auto`, the default).

See [detections/README.md](detections/README.md) for the rule and fixture format and
[docs/misp.md](docs/misp.md) for the MISP integration.
