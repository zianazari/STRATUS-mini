# MISP integration

The sensor talks to [MISP](https://www.misp-project.org/) in both directions, over MISP's REST
API, in Go with no PyMISP:

- **Push:** each alert is recorded in MISP as an observation: an event, attributes, tags and
  sightings.
- **Pull:** on startup, and then every `INTEL_REFRESH`, the sensor fetches the analyst-curated
  blocklist and checks every frame against it (the rule `known-bad-sender`).

MISP is optional. Without `MISP_URL` the sensor never contacts it, and `make test` and CI never
need it.

## MISP in five terms

| Term | What it is | Here |
|---|---|---|
| Event | A container for one incident or report | one per rule per UTC day, plus one blocklist event |
| Attribute | One indicator inside an event, with a type and category | `ip-src`, and `text` for the MAVLink sysid |
| `to_ids` | "Use this attribute for detection" | `false` on everything the sensor pushes; `true` on the blocklist |
| Tag / taxonomy | Labels; a taxonomy is a curated tag set, such as TLP | `tlp:amber`, `stratus-mini:*` |
| Galaxy cluster | A knowledge-base entry attached as a tag, such as an ATT&CK technique | `misp-galaxy:mitre-attack-pattern="Command Message - T1692.001"` |
| Sighting | "This attribute was seen again, now" | added when an indicator repeats |

## What the sensor pushes

```
Event  "STRATUS-mini 2026-12-09: MAVLink command from a system that is not an authorized
        ground station [unauthorized-command]"
  tags      tlp:amber, stratus-mini:observation,
            misp-galaxy:mitre-attack-pattern="Command Message - T1692.001"
  threat    high (from the rule's severity), distribution: your organisation only, unpublished
  attributes (all to_ids=false)
    text    unauthorized-command                 the rule
    text    66        tag stratus-mini:mavlink-sysid       + a sighting on every repeat
    ip-src  172.22.0.1                                     + a sighting on every repeat
```

- **One event per rule per day.** A busy link produces hundreds of alerts, and the analyst wants
  one event to triage, not hundreds. After a restart, the sensor finds that day's event again by
  its info line.
- **The sysid as a `text` attribute with a tag.** MISP has no attribute type for a MAVLink system
  ID. Its `uav` and `drone-rid-observation` objects do not have a sysid field either.
- **Loopback addresses are not pushed.** In Docker, every simulated sender appears as the Docker
  gateway (`172.x.0.1`). That is honest, but it is not an attacker address.
- **Event tags:** the ATT&CK galaxy tags come from the rule's `mitre:` IDs and the names in
  `detections/attack-ics.tsv`. Rules without a technique (`geofence-violation`,
  `known-bad-sender`) get only the TLP tag and `stratus-mini:observation`.
- **Push runs in the background.** It runs on a worker goroutine with a bounded queue (256), a
  timeout and two retries, so a slow or unreachable MISP never slows detection. `/stats` →
  `misp.push` shows pushed, failed and dropped counts and the last error.

## What the sensor pulls, and why it is not a loop

The sensor pulls through `POST /attributes/restSearch` with the filter
`tags: ["stratus-mini:blocklist"], to_ids: true`:

- `ip-src` and `ip-dst` attributes become IP indicators.
- `text` attributes tagged `stratus-mini:mavlink-sysid` become sysid indicators.
- Anything else is skipped and counted.

If MISP is down, the last list stays in place.

The sensor's own observations are `to_ids=false` and never carry the blocklist tag, so they are
never pulled back. Without that split, the first alert on a sender would put the sender on the
blocklist, and from then on every frame from it would alert again. Only a person puts something
on the blocklist: in the MISP UI, or with `make misp-block`.

`make test`, and `make attack` without Docker, use `config/intel-seed.yaml` in MISP's place.
`make up` publishes the same file into MISP as the first blocklist event. The Docker sensor does
not read the file, so in Docker the known-bad scenario only passes if the MISP pull works.

## Run and verify

```bash
make up            # sensor + MISP; waits for MISP, then runs mispctl setup (first start: minutes)
make misp-status   # the blocklist as the sensor will pull it: sysid 99, 203.0.113.66
curl -s localhost:8080/stats | jq '.intel, .misp'
make attack        # 14 scenarios against the Docker sensor; MISP fills up
```

Then open MISP at `BASE_URL` from `.env` (http://localhost:8088). Log in with `ADMIN_EMAIL` and
the `ADMIN_PASSWORD` from `.env`. The event list shows one blocklist event and one event per rule
that fired. On the `unauthorized-command` event, check:

- the tags and the "Command Message - T1692.001" galaxy cluster in the Galaxies box;
- the sysid attribute with its tag;
- the sightings counter on the attributes.

The analyst loop:

```bash
make misp-block SYSID=66                 # an analyst lists the command injector
# wait up to INTEL_REFRESH (30 s in docker-compose.yml)
curl -s localhost:8080/stats | jq .intel # misp: 3 indicators
make scenario NAME=command-injection     # now also fires known-bad-sender for sysid 66
make alerts                              # the alert's event.intel.ref names the MISP attribute
```

To start over: `make nuke`, which deletes MISP's database volume.

## The MISP stack

`docker-compose.yml` uses the official
[misp-docker](https://github.com/MISP/misp-docker) images, pinned to `v2.5.54`. The services are
copied from upstream's compose file and trimmed:

| Upstream service | Here | Why |
|---|---|---|
| `db` (MariaDB), `redis` (Valkey), `misp-core-init`, `misp-core`, `misp-nginx` | kept | MISP needs them |
| `mail` | dropped | no e-mail notifications |
| `misp-modules` | dropped | enrichment and import modules are not used; MISP logs that they are unreachable |
| `misp-guard` | dropped | optional egress filter for sync |

Other changes from upstream:

- named volumes instead of bind mounts;
- an InnoDB buffer of 512 MB instead of 2 GB;
- only localhost ports;
- no TLS certificate, so `misp-nginx` serves plain HTTP. Upstream's nginx enables TLS only when
  you mount a certificate.

The secrets (admin key and password, DB and Redis passwords, encryption key) come from `.env`,
which `make env` generates with random values. `.env` is git-ignored and has mode 600.

## API endpoints used, and what was checked

Every endpoint is in MISP's OpenAPI spec (`app/webroot/doc/openapi.yaml`, tag v2.5.54).
`sensor/internal/misp` lists them. The unit tests run against an in-memory fake MISP that returns
the spec's response shapes, and the whole flow was run against a live v2.5.54. That live run
showed three things the spec does not tell you:

1. **`GET /tags/search/{term}` finds nothing for an exact name.** It needs SQL wildcards: for
   example `%tlp:amber%` finds the tag, but `tlp:amber` does not. `EnsureTag` searches with
   wildcards and then picks the exact match.
2. **`POST /tags/add` with an existing name returns the existing tag (HTTP 200).** It is not an
   error.
3. **MISP ships with every taxonomy disabled,** including TLP. `mispctl setup` enables `tlp`
   (`POST /taxonomies/enable/{id}`), so `tlp:amber` shows as a taxonomy tag.

These were also checked live:

- A galaxy tag attached with `events/addTag` resolves to the real cluster once
  `galaxies/update` has run. `events/view` lists it under `Galaxy`.
- The `tags` filter of `attributes/restSearch` matches the blocklist tag.
- `to_ids: true` excludes the sensor's observations.

Docker Desktop's UDP port forwarding drops zero-length datagrams. So against the Docker sensor,
the malformed-packets scenario's empty datagram never arrives, and the scenario requires only
the 206 non-empty ones.

## Limitations

- **The sensor uses the admin API key.** In production it would have its own MISP user with the
  "User" role, and a key restricted to the sensor's IP. `mispctl setup` already creates every
  tag the sensor uses, so the sensor does not need tag-editor rights.
- **Events are never published,** so MISP does not sync them to other instances. Publishing is
  an analyst's decision.
- **Plain HTTP on localhost.** For anything beyond a laptop, mount a certificate into
  `misp-nginx`. If the certificate is self-signed, set `MISP_VERIFY_TLS=false` on the sensor.
- **Hard-coded mapping.** The blocklist is identified by a tag and the sysid by a tag
  convention (`stratus-mini:*`). These are not a published MISP taxonomy.
- **No misp-modules,** so there is no enrichment of pushed attributes.
