# Writing detections

A detection is a YAML file in `rules/` plus fixtures in `tests/<rule-id>/should_fire/` and
`tests/<rule-id>/should_not_fire/`. `make detect-test` (part of `make test` and CI) fails if:

- a rule has no `should_fire` or no `should_not_fire` fixture
- a fixture behaves differently from what its directory says
- a fixture folder exists for a rule that does not
- a rule's `mitre` ID is not an active technique in [`attack-ics.tsv`](attack-ics.tsv)

## Rule format

```yaml
id: unauthorized-command          # kebab-case, unique; also the fixtures directory name
title: MAVLink command from a system that is not an authorized ground station
description: Why this matters, what it misses, and why this ATT&CK technique.
severity: high                    # low | medium | high | critical
mitre: [T1692.001]                # must be listed in attack-ics.tsv
runbook: docs/runbooks.md#unauthorized-command
suppress: 10s                     # optional: one alert per group per window
group_by: [sysid, fields.target_system]  # optional: what "the same incident" means; default [sysid]
enabled: true                     # optional, default true
match:
  all:
    - field: msg
      in: [COMMAND_LONG, COMMAND_INT]
    - not:
        field: src.role
        equals: gcs
```

Unknown keys are errors, so a typo such as `equal:` fails CI instead of silently never matching.
The format is the one used in falcon, with numeric comparisons, `suppress` and `group_by` added.
`mitre: []` is allowed when no technique fits honestly (see `geofence-violation`).

### Conditions

| Combinator | Meaning |
|---|---|
| `all: [...]` | every child matches |
| `any: [...]` | at least one child matches |
| `not: {...}` | the child does not match |
| `some: <list field>` + `where: {...}` | at least one list element matches `where` |

| Operator (with `field:`) | Meaning |
|---|---|
| `equals: v` | string form is equal (numbers and booleans work too) |
| `in: [a, b]` | equals any value in the list |
| `contains` / `starts_with` / `ends_with` | substring tests |
| `regex: '...'` | RE2 regular expression |
| `exists: true\|false` | the field is present and non-null |
| `gt` / `gte` / `lt` / `lte` | numeric comparison; a non-number never matches |

### Fields

Every event is one MAVLink frame.

| Field | From | Meaning |
|---|---|---|
| `ts` | sensor | receive time |
| `src_ip`, `src_port` | UDP | where the datagram came from |
| `mavlink_version`, `signed` | frame header | 1 or 2; whether a MAVLink 2 signature was present |
| `sysid`, `compid`, `seq` | frame header | sender system ID, component ID, sequence number (0-255, wraps) |
| `msg_id`, `msg` | frame header | message ID and name, e.g. `33` / `GLOBAL_POSITION_INT`; `UNKNOWN` if not in the common dialect |
| `fields.*` | payload | message fields by their MAVLink names; enums as names, e.g. `fields.command: MAV_CMD_NAV_LAND` |
| `src.role`, `src.name` | enrich | `swarm`, `gcs` or `unknown`, from [`config/mission.yaml`](../config/mission.yaml) |
| `link.seq_delta`, `link.seq_status` | enrich | `(seq - last) mod 256` and `first`/`ok`/`gap`/`duplicate`/`backward`/`resync`, per sysid+compid |
| `link.seq_anomalies` | enrich | duplicate or backward frames from that sender in `link.anomaly_window` |
| `link.clock_regressed`, `link.clock_regressions` | enrich | on `GLOBAL_POSITION_INT`: `time_boot_ms` older than the newest seen from that sysid, and how often in the window |
| `rate.heartbeat_per_s_sysid`, `rate.heartbeat_per_s_src_ip` | enrich | on `HEARTBEAT`: rate over `rates.window` |
| `kin.*` | enrich | on `GLOBAL_POSITION_INT` from a drone with a recent previous position: `dt_s`, `step_m`, `implied_speed_mps`, `reported_speed_mps`, `drift_m`, `window_s` |
| `geo.inside`, `geo.outside_m`, `geo.alt_rel_m`, `geo.above_ceiling_m` | enrich | swarm positions against `geofence` |
| `swarm.neighbours`, `swarm.deviation_m`, `swarm.heading_deg` | enrich | swarm positions against neighbours and formation slots (set with at least 2 fresh neighbours while moving) |
| `cmd.target` | enrich | on a command-type message: `self` (addressed to the sender's own sysid), `broadcast` (`target_system` 0) or `other` |
| `intel.listed`, `intel.ip_listed`, `intel.sysid_listed`, `intel.source`, `intel.ref`, `intel.comment` | enrich | every frame whose source IP or sysid is on the known-bad list (MISP pull or `INTEL_FILE`); absent otherwise. Fixtures run against `config/intel-seed.yaml` |

`kin.drift_m` is the distance between where the drone says it is and where its own reported
velocity, integrated over the last `drift_window` seconds, says it should be. A gap longer than
`max_gap` (link loss) starts a new history instead of looking like a jump.

`swarm.deviation_m` is the median, over fresh neighbours, of the distance between the reported
position and the position that neighbour plus the formation slots predict. The formation heading
comes from the neighbours' median velocity. A median means one lying neighbour cannot frame an
honest drone.

A position whose drone clock is older than one already seen (`link.clock_regressed`) gets no
`kin`, `geo` or `swarm` block: it is a replay or a reordered packet, not where the drone is now.
Sequence-number and clock baselines only move forward; after `link.resync_after` of silence
(a reboot) the next frame starts a new one.

## Fixture format

Drone attacks only show up against history, so a fixture is a short **sequence** of frames,
not a single event:

```json
{
  "description": "What happens and why it should (not) fire.",
  "frames": [
    {"t": 0.0, "src": "10.10.0.13:14551", "sysid": 3, "compid": 1, "seq": 40,
     "msg": "GLOBAL_POSITION_INT",
     "fields": {"time_boot_ms": 600000, "lat": 604380000, "lon": 221500000, "vx": 800, "vy": 0}}
  ]
}
```

The runner encodes each frame into a real MAVLink 2 packet with gomavlib, then runs it through
the same normalize, enrich and detect code as live UDP traffic, with fresh state per fixture.
A `should_fire` fixture passes if the rule matches **any** frame; a `should_not_fire` fixture
passes if it matches **none**. Unknown messages, fields or enum names are errors.

Fields you leave out are zero. Units are MAVLink's: `lat`/`lon` in degrees × 10⁷, `vx`/`vy`
in cm/s, `alt` in mm, `time_boot_ms` in ms.

## Workflow

```bash
# See every frame's enrichment and which rules fire on it
cd sensor && go run ./cmd/detect run ../detections/tests/gps-spoof-kinematic/should_fire/slow-drift.json
# Add -v to print each enriched event as JSON, or -summary for per-drone maxima against the thresholds
make detect-test

# Record real PX4 traffic as a fixture (needs make sitl; see docs/sitl.md)
make sitl-capture OUT=detections/tests/<rule>/should_not_fire/<name>.json SECONDS=5
```

Fixtures named `px4-*` hold frames recorded from PX4 v1.18.0 SITL, not hand-written ones.

Write the `should_not_fire` near-misses first: the benign traffic that looks most like the
attack (a hard but possible turn, a legitimate ground-station command, packet loss). They
set the thresholds.

## ATT&CK IDs

[`attack-ics.tsv`](attack-ics.tsv) lists the active techniques of ATT&CK for ICS v20.1,
generated from MITRE's official STIX bundle. In v20.1, **T0855** (Unauthorized Command
Message) and **T0856** (Spoof Reporting Message) are revoked and replaced by
**T1692.001** and **T1692.002**, so older material that cites them is out of date.
