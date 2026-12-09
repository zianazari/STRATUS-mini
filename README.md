# STRATUS-mini

A small, runnable prototype of cyber-physical threat detection for a drone swarm: a Go
simulator flies four drones and sends MAVLink telemetry over UDP, mixed with attacks and
benign near-misses. A Go sensor decodes the traffic, enriches it with per-drone state and
runs YAML detection rules with test fixtures.

> **Status: milestone 2 of 4.** Done so far: the simulator, the sensor pipeline, six rules
> (GPS spoofing, unauthorized command, telemetry replay, heartbeat flood, geofence, swarm
> consistency), `make test` and `make attack`. Still to come: MISP push/pull (M3);
> Prometheus/Grafana, CI and the full README (M4).

```bash
make test                          # unit tests + detection fixtures, no Docker
make attack                        # every attack + benign near-miss, live over UDP; fails on any miss,
                                   # false positive or sensor crash (about 2.5 minutes)
make sensor                        # terminal 1: the sensor on UDP :14550
make scenario NAME=gps-dragoff     # terminal 2: fly the swarm with one scenario (make scenarios lists them)
make alerts
```

It needs Go 1.26 or newer. If your local Go is older, the `go` command downloads 1.26
automatically (`GOTOOLCHAIN=auto`, the default).

See [detections/README.md](detections/README.md) for the rule and fixture format.
