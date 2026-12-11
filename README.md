# <img src="docs/assets/stratus-mini-icon.svg" alt="" height="36" align="top"> STRATUS-mini

A small, runnable prototype of cyber-physical threat detection for a drone swarm.

A Go simulator flies a swarm of four drones and a ground station. They talk MAVLink over UDP,
and the simulator mixes nine attacks and five benign near-misses into the traffic. A Go sensor
decodes every frame and keeps per-drone state, including a cross-check of each drone against its
neighbours. It runs YAML detection rules that each come with test fixtures. Alerts go to:

- MISP, as threat intelligence;
- Prometheus and Grafana, as a live picture of the swarm;
- a JSON Lines file.

An analyst's MISP blocklist flows back into detection.

The same sensor also runs against four real PX4 autopilots in software-in-the-loop (SITL). PX4's
traffic exposed two false positives that the simulator never produced; both are fixed and kept
as fixtures. See [docs/sitl.md](docs/sitl.md).

It is a portfolio project for cyber defence of uncrewed systems, built around the three areas
of the EDF project STRATUS: Threat Sensing, Threat Intelligence and Situational Awareness. The
data is simulated and the project says so throughout; see [Limitations](#limitations).

## Technology

<p align="left">
  <img src="https://skillicons.dev/icons?i=go,docker,prometheus,grafana,githubactions,linux,bash&theme=dark" alt="Go, Docker, Prometheus, Grafana, GitHub Actions, Linux and Bash" />
  <img src="https://img.shields.io/badge/MAVLink%202-0B3D91?style=for-the-badge" alt="MAVLink 2" />
  <img src="https://img.shields.io/badge/PX4%20SITL-1.18-2E6DB4?style=for-the-badge" alt="PX4 SITL 1.18" />
  <img src="https://img.shields.io/badge/MISP%202.5-1F5D8C?style=for-the-badge" alt="MISP 2.5" />
  <img src="https://img.shields.io/badge/ATT%26CK%20for%20ICS-C8102E?style=for-the-badge" alt="MITRE ATT&CK for ICS" />
  <img src="https://img.shields.io/badge/YAML%20rules-CB171E?style=for-the-badge&logo=yaml&logoColor=white" alt="YAML rules" />
</p>

| Part | Built with |
|---|---|
| Sensor and swarm simulator | Go 1.27, standard library first; gomavlib for the MAVLink 2 common dialect; distroless Docker image |
| Detection rules | YAML rules with JSON fixtures, run by the Go engine; ATT&CK for ICS IDs checked against MITRE's STIX data |
| Threat intelligence | MISP 2.5.54 (official misp-docker images) over its REST API, client written in Go with the standard library |
| Situational awareness | Prometheus 3 (text exposition written with the standard library, alert rules) and a provisioned Grafana 13 dashboard |
| Real autopilots | PX4 v1.18.0 SITL (official `px4io/px4-sitl` image, SIH physics), flown in offboard mode by a Go ground station over a simulated broadcast radio channel |
| Stack and CI | Docker Compose, Make, GitHub Actions (gofmt, vet, race detector, fuzzing, live attack replay, promtool; PX4 SITL as a manual workflow) |

## How it maps to STRATUS

| Area | What STRATUS-mini does | Where |
|---|---|---|
| **Threat Sensing** | Decodes MAVLink 2 from UDP and survives malformed input (fuzzed). Enriches each frame with sequence/clock history, heartbeat rates, kinematics, the geofence, and a **swarm-consistency check of each drone against its neighbours**. Seven YAML rules, each with should-fire and should-not-fire fixtures, mapped to verified ATT&CK for ICS IDs. | [sensor/](sensor/), [detections/](detections/) |
| **Threat Intelligence** | Pushes each alert to MISP over its REST API, written in Go: one event per rule per day, TLP and ATT&CK galaxy tags, sysid and IP attributes, sightings on repeats. Pulls the analyst-curated blocklist back every 30 s and matches every frame against it. Observations and vetted indicators are kept apart, so the sensor cannot blocklist its own sender. | [sensor/internal/misp/](sensor/internal/misp/), [docs/misp.md](docs/misp.md) |
| **Situational Awareness** | `/metrics` for Prometheus: per-drone last seen, battery, swarm deviation, distance outside the fence, speed; alerts by rule, severity and sender; MISP push/pull health. A provisioned Grafana dashboard and Prometheus alert rules (detections, silent drones, MISP failures) show what is happening now. | [sensor/internal/metrics/](sensor/internal/metrics/), [deploy/](deploy/) |
| **Validation on PX4** | Four PX4 SITL autopilots fly the formation; nine network attacks and benign scenarios run against them, and PX4 really obeys an injected landing. Real PX4 frames are rule fixtures. | [docs/sitl.md](docs/sitl.md), [simulator/sitl/](simulator/sitl/) |
| **Integration** | Docker Compose: sensor, MISP (official images, pinned), Prometheus, Grafana. Secrets in `.env`, generated, never committed. `make` targets for everything; CI on GitHub Actions. | [docker-compose.yml](docker-compose.yml), [Makefile](Makefile) |

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" width="100%"
       alt="Animated architecture. A simulated drone swarm and an attacker send MAVLink 2 over UDP to the Go sensor (ingest, normalize, enrich, detect, sink). Blue telemetry passes without alerts. A red spoofed position is flagged by enrich with a 250 m swarm deviation, detect raises swarm-position-inconsistent, and the sink records it in MISP with a sighting while Grafana shows an active alert. An amber malformed datagram drops into the dead letters. Purple dots carry the MISP blocklist back into the sensor; grey dots are Prometheus scraping /metrics.">
</p>

Blue dots are ordinary telemetry: it is decoded and enriched, and no rule matches. A **red**
spoofed position is caught when enrich finds it 250 m away from where its neighbours put it;
detect raises an alert, and the sink records it in MISP and in `alerts.jsonl`, and Grafana
shows it. An **amber** malformed datagram is counted and kept as a dead letter instead of
crashing anything. **Purple** dots are the analyst's blocklist coming back from MISP; **grey**
dots are Prometheus scraping the sensor.

<details>
<summary>The same architecture as a Mermaid diagram</summary>

```mermaid
flowchart LR
  subgraph sim["simulator (Go)"]
    swarm["4 drones + ground station<br/>HEARTBEAT, GLOBAL_POSITION_INT,<br/>SYS_STATUS, COMMAND_LONG"]
    scen["attack and benign<br/>scenarios"]
  end
  subgraph sitl["or: PX4 SITL (make sitl)"]
    px4["4 × PX4 v1.18.0 (SIH)<br/>+ ground station (offboard)"]
    radio["radio channel<br/>(broadcast hub + tap)"]
    px4 <--> radio
  end
  swarm -- "MAVLink 2 / UDP" --> ingest
  scen -- "MAVLink 2 / UDP" --> ingest
  radio -- "copy of all traffic" --> ingest
  subgraph sensor["sensor (Go): pipes and filters"]
    ingest --> normalize --> enrich --> detect --> sinks
    rules[("YAML rules<br/>+ fixtures")] -.-> detect
    intel[("known-bad<br/>indicators")] -.-> enrich
  end
  sinks -- "events, attributes,<br/>tags, sightings" --> misp[("MISP")]
  misp -- "blocklist pull<br/>(to_ids, tagged)" --> intel
  sinks --> file[("alerts.jsonl")]
  sensor -- "/metrics" --> prom["Prometheus<br/>+ alert rules"] --> grafana["Grafana dashboard"]
  analyst(["analyst"]) -- "curates blocklist" --> misp
```

</details>

Each sensor stage is a goroutine joined to the next by a bounded channel. A slow sink (MISP
over HTTP) can slow only the tail of the pipeline. The UDP receive loop never blocks: when the
pipeline is full, it drops datagrams and counts them. `Sink` and `Notifier` are interfaces, so
file, MISP and memory sinks combine freely (`SINK=file,misp`).

## Run it

You need Go 1.27 or newer. With an older local Go, the `go` command downloads 1.27 by itself
(`GOTOOLCHAIN=auto`, the default). Docker is only needed for the full stack, which uses about
2 GB of RAM (measured: MariaDB and MISP take most of it).

```bash
make test        # go vet, unit tests, all 47 detection fixtures. No Docker, no MISP.
make attack      # 14 scenarios live over UDP. FAILS on any missed attack, any alert on benign
                 # traffic, or a sensor that crashes or stops answering (about 3 minutes).
```

Without a running stack, `make attack` starts a private sensor with `SINK=file`. The blocklist
then comes from the offline seed file [config/intel-seed.yaml](config/intel-seed.yaml).

The full stack:

```bash
make up          # sensor, MISP, Prometheus, Grafana; waits for MISP, then prepares it
                 # (first start: several minutes while MISP initialises its database)
make attack      # the same 14 scenarios, now against the Docker sensor
```

Then open:

- **Grafana:** http://127.0.0.1:3000. The dashboard opens without a login.
- **MISP:** http://localhost:8088. The login is `admin@stratus-mini.test`; the password is in
  `.env`.
- **Sensor:** http://127.0.0.1:8080/stats and `/metrics`, and `make alerts` for the latest
  alerts.

The analyst loop in MISP:

```bash
make misp-block SYSID=66                  # list the command injector in MISP
make scenario NAME=command-injection      # within 30 s, known-bad-sender fires too
make down                                 # stop (data kept); make nuke deletes the volumes
```

Real autopilots instead of the simulator. The four PX4 instances, the radio channel and the ground
station add about 70 MB of RAM to the stack (measured); the PX4 image is 173 MB:

```bash
make sitl          # the stack plus four PX4 SITL drones, the radio channel and the ground station
make sitl-status   # formed up after about a minute
make sitl-attack   # 9 scenarios against PX4; FAILS on a miss or a false positive (about 3 minutes)
```

Smaller pieces: `make sensor` and `make scenario NAME=gps-dragoff` run without Docker, and
`make help` lists every target.

### The dashboard

<p align="center">
  <img src="docs/img/dashboard.png" width="100%"
       alt="Grafana dashboard right after make attack: 4 drones reporting, 29 detections in 15 minutes, a drones table with last seen, battery, swarm deviation, distance outside the fence and alerts per drone, an active telemetry-replay alert, detections per minute by rule and by sender, swarm deviation per drone, frames per second, and MISP push and blocklist panels.">
</p>

Grafana right after `make attack`: the swarm is healthy again, the attacks show as detections per
rule and per sender, the 250 m spikes are the spoofed positions, and the purple frame-rate spike is
the heartbeat flood.

## What it detects

| Rule | Catches | ATT&CK for ICS |
|---|---|---|
| `gps-spoof-kinematic` | a position that jumps or drifts against the drone's own reported velocity | T1692.002 Unauthorized Message: Reporting Message |
| `swarm-position-inconsistent` | a drone whose position disagrees with its neighbours and the formation: catches the careful spoofer whose velocity follows the fake track | T1692.002 |
| `unauthorized-command` | `COMMAND_LONG`, `COMMAND_INT`, `SET_MODE` or `SET_POSITION_TARGET_*` from anything but the ground station | T1692.001 Unauthorized Message: Command Message |
| `telemetry-replay` | repeated or backwards sequence numbers or drone clock from one sender (counter wraparound handled) | T1692.002 |
| `heartbeat-flood` | HEARTBEAT rate per sysid or per source IP far above 1 Hz | T0814 Denial of Service |
| `geofence-violation` | a position outside the operating polygon or above the ceiling | none: an effect, not a technique |
| `known-bad-sender` | a source IP or sysid on the MISP blocklist | none: an indicator match |

Every ATT&CK ID is checked against MITRE's STIX data for ATT&CK for ICS v20.1
([detections/attack-ics.tsv](detections/attack-ics.tsv)). The fixture runner fails any rule
with an ID that is not on that list. Two of the obvious candidates, T0855 and T0856, were
revoked in v20 and replaced by T1692.001 and T1692.002, which is why those two are used.

The scenarios behind `make attack`:

- **Attacks:**
  - GPS jump, slow drift, and careful drag-off;
  - command injection (force-disarm);
  - telemetry replay;
  - heartbeat flood;
  - geofence breach;
  - 207 malformed datagrams;
  - a blocklisted sender.
- **Benign near-misses that must stay quiet:**
  - a fast but possible evasive manoeuvre;
  - a legitimate ground-station command;
  - a ground-station reconnect burst;
  - 5 % packet loss with a 1.5 s outage;
  - an unknown but unlisted visitor.

Rule format, fields and fixtures: [detections/README.md](detections/README.md). What to do when
each rule fires: [docs/runbooks.md](docs/runbooks.md).

## Layout

```
sensor/                 Go module: the sensor
  cmd/sensor            UDP in, pipeline, HTTP: /healthz /stats /alerts /metrics
  cmd/detect            fixture runner (make test), single-fixture explainer, live capture to fixture
  cmd/mispctl           MISP setup, blocklist, status
  internal/             ingest, mav, normalize, enrich, detect, sink, notify, pipeline,
                        intel, misp, metrics, config, ruletest
simulator/              Go module: swarm, scenarios, attack harness (make attack);
                        PX4 SITL radio channel, ground station and harness (make sitl-attack)
detections/             rules/*.yaml, tests/<rule>/should_fire|should_not_fire/*.json
config/                 mission (swarm, slots, geofence, thresholds) and offline intel seed
deploy/                 Dockerfiles, PX4 entrypoint, Prometheus config and alert rules, Grafana provisioning
docs/                   MISP integration, PX4 SITL findings, runbooks
```

The layout follows [falcon](https://github.com/zianazari/falcon), my earlier industrial
network detection project: a Go pipeline, YAML rules with fixtures, an attack simulator, a
Makefile and Docker.

## Testing and CI

- **Fixtures:** every rule has should-fire and should-not-fire fixtures. These are short
  sequences of frames, encoded to real MAVLink bytes and run through the real decoder and
  enricher.
- **Unit tests:** every package has them. The MISP client runs against an in-memory fake MISP;
  [docs/misp.md](docs/misp.md) lists what was also checked against a live MISP 2.5.54.
- **Fuzzing:** `make fuzz` fuzzes the MAVLink decoder.
- **Attack harness:** `make attack` tests the whole sensor from the outside. It is also a check
  on the tests themselves: switching a rule off makes it fail with MISSED, and loosening a
  threshold makes it fail with FALSE POSITIVE.
- **CI:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs a gofmt check, `make test`,
  the race detector, 30 s of fuzzing, `make attack`, `docker compose config`, `promtool check`
  and the sensor image build. CI never needs MISP or Docker Compose to be running.
- **PX4 SITL:** [.github/workflows/sitl.yml](.github/workflows/sitl.yml) runs `make sitl-attack`
  against four PX4 instances without MISP. It is started by hand, because it pulls the PX4
  image and takes several minutes.

Dependencies are kept small: the sensor imports
[gomavlib](https://github.com/bluenviron/gomavlib) (MAVLink dialect) and yaml.v3, nothing else.
The MISP client and the Prometheus exporter use the standard library.

## Limitations

This is a prototype built to show an approach. Before relying on any of it, read these:

- **No real drone, no real radio.** The sensor has run against four PX4 autopilots in SITL
  (simulated physics, a perfect UDP "radio"), never against a drone in flight, a real radio
  link or ArduPilot. On PX4 the rules kept a wide margin: the largest values seen were 9.5 m/s
  implied speed (threshold 30), 2.1 m drift (10) and 3.8 m swarm deviation (35). They are
  still not validated on real flight logs, with wind, multipath and real link loss.
- **GNSS spoofing is only tested in the Go simulator.** PX4 reports its EKF estimate, not the
  raw fix, so spoofing a PX4 drone needs a rule that compares `GPS_RAW_INT` with it
  ([docs/sitl.md](docs/sitl.md)).
- **Horizontal only.** Kinematic and swarm checks ignore altitude. The swarm check needs at
  least two fresh neighbours and a moving formation, and a planned formation change that is
  not in `config/mission.yaml` will look like an attack.
- **The sysid is trusted.** MAVLink 2 signing is not used or verified. An attacker who sends as
  the ground station (sysid 255) is not an unauthorized commander to this sensor. Signing is
  the real fix; detection here is a second layer.
- **Replay detection has blind spots:**
  - links with redundant radios that deliver each frame twice;
  - an attacker who silences the real drone for more than 3 s and then takes over its stream;
  - a drone that reboots in under 3 s looks like a replay.
- **One sensor, one link.** There is no sensor fusion, no RF-layer sensing (jamming, GNSS
  signal quality), and no multi-swarm or multi-site view.
- **The MISP setup is local:**
  - the sensor uses the admin API key;
  - plain HTTP on localhost;
  - events are never published;
  - the blocklist and sysid conventions (`stratus-mini:*` tags) are this project's own, not a
    published taxonomy.

  [docs/misp.md](docs/misp.md) says what production would change.
- **Situational awareness is a dashboard, not an operator console:**
  - Prometheus holds counts and gauges, not alert text. The details are in `/alerts`, the
    JSON Lines file and MISP.
  - There is no Alertmanager, so nobody is paged.
  - Grafana opens read-only without a login, which is right for a laptop demo only.
- **Docker Desktop specifics.** All senders reach the containerised sensor from the Docker
  gateway address. The UDP forwarder drops zero-length datagrams, so the malformed-packets
  scenario allows for that (explained in its code).

## Credits

- **MISP services:** [MISP/misp-docker](https://github.com/MISP/misp-docker), images pinned to
  v2.5.54. The compose file is trimmed from theirs; [docs/misp.md](docs/misp.md) lists the
  changes.
- **MAVLink:** [bluenviron/gomavlib](https://github.com/bluenviron/gomavlib).
- **ATT&CK:** technique IDs and names from [MITRE ATT&CK for ICS](https://attack.mitre.org/)
  v20.1. ATT&CK is a registered trademark of The MITRE Corporation.
- **Galaxy names:** MISP's `mitre-attack-pattern` galaxy (MISP/misp-galaxy).

## License

MIT, see [LICENSE](LICENSE). The MISP images, gomavlib and ATT&CK data keep their own licenses
and terms.
