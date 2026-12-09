# Runbooks

What an operator does when a rule fires. Every alert carries the triggering event under
`event`, including the enrichment (`src`, `kin`) that made the rule match.

## gps-spoof-kinematic

**Meaning:** a swarm drone's reported position disagrees with its own reported velocity:
either a jump (`kin.implied_speed_mps` above 30) or a drift (`kin.drift_m` above 10 m over
about 5 s).

1. Check whether more than one drone is affected. Several drones shifting together points to a
   spoofer covering an area; a single drone can also mean a failing receiver.
2. Compare with the drone's neighbours (the swarm-consistency rule, M2) and with any
   independent source: visual line of sight, ground radar, Remote ID.
3. If spoofing is plausible, switch the drone to a GNSS-independent mode (attitude or optical
   flow hold) or bring it home on a known heading, and log the area and time for the
   threat-intelligence record.
4. False-positive check: a GPS cold start, a multipath-heavy area (near buildings or water),
   or a firmware update that changed `time_boot_ms` behaviour.

## unauthorized-command

**Meaning:** a command-type message came from a system ID the mission does not list as a
ground station.

1. Look at `fields.command`, `fields.target_system` and the sender's `src_ip`/`src_port`.
   A force-disarm (`MAV_CMD_COMPONENT_ARM_DISARM` with `param2: 21196`), a land or a reposition
   on a flying drone is urgent.
2. Check whether the target drone obeyed: its next HEARTBEAT `base_mode` (armed flag) and
   position track.
3. Contain: block the source at the radio bridge or router, and if the link supports it enable
   MAVLink 2 signing so unsigned commands are rejected.
4. False-positive check: a second ground station or a companion computer that was not added to
   `config/mission.yaml`.

## telemetry-replay

**Meaning:** frames claiming to be from a swarm drone carry sequence numbers it already used,
or positions with an old drone clock, at least three times in ten seconds.

1. Compare `src_ip`/`src_port` of the anomalous frames with the drone's normal source. A second
   source sending the same sysid is a strong sign of an injector on the link.
2. Treat the drone's recent telemetry as unreliable until the anomalies stop; cross-check its
   position with the swarm-consistency rule and visual or radar observation.
3. Contain: block the second source; with MAVLink 2 signing, replayed frames fail the
   signature timestamp check.
4. False-positive check: a redundant second radio or a misconfigured router that duplicates
   every frame (then every frame is a duplicate, not just a burst).

## heartbeat-flood

**Meaning:** far more than one HEARTBEAT per second from one sysid (over 10/s) or from one IP
(over 50/s).

1. Check `rate.*` on the alert and whether real drones' telemetry is being delayed or dropped
   (`/stats` `dropped`, ground station link quality).
2. Rate-limit or block the source IP at the radio bridge or router.
3. Note whether the flood used one sysid or rotated many: rotation means a deliberate attempt
   to avoid per-system limits.
4. False-positive check: a misbehaving component stuck in a loop, or a much larger swarm behind
   one router than the per-IP threshold assumes.

## geofence-violation

**Meaning:** a swarm drone is more than 3 m outside the geofence polygon or above the ceiling.

1. Look at the alerts just before it: an `unauthorized-command` (hijack) or a GPS alert at the
   same moment (a spoofed position that only looks outside).
2. If the drone really is outside, command return-to-launch or land from the ground station and
   notify airspace control as the operating procedure requires.
3. False-positive check: the geofence in `config/mission.yaml` does not match the approved
   area, or a drone is hugging the edge with worse-than-usual GPS.

## swarm-position-inconsistent

**Meaning:** a drone's reported position is more than 35 m from where its neighbours and the
planned formation put it.

1. If `gps-spoof-kinematic` fired too, the position jumped or drifted against the drone's own
   velocity: a crude spoof or a failing receiver.
2. If only this rule fired, the drone's own reports are self-consistent: either a careful spoof
   that moves velocity along with position, or the drone really left the formation. Visual or
   radar confirmation decides which.
3. For a spoof, switch the drone to a GNSS-independent mode or position it relative to its
   neighbours, and record the time and area for the threat-intelligence event.
4. False-positive check: a planned formation change that was not loaded into the mission
   config, or a neighbour whose own position is wrong (then the alert would move to that
   neighbour once more drones are reporting).

## known-bad-sender

**Meaning:** a frame came from a source IP or MAVLink sysid on the known-bad list. In the
Docker stack the list is the MISP blocklist (`intel.source: misp`); `intel.ref` names the MISP
event and attribute, and `intel.comment` says why it was listed.

1. Open the attribute in MISP (`intel.ref`) and read who listed it and why. Old or weakly
   sourced entries are a common false positive.
2. Check what else the sender did: an `unauthorized-command` alert from the same sysid is the
   dangerous case; HEARTBEATs only mean it is present and listening.
3. Tell the operator. A listed sysid on the link usually means a captured airframe or a
   cloned radio, so consider rotating link keys and enabling MAVLink 2 signing.
4. Add a sighting to the blocklist attribute in MISP, so other analysts see it is active
   again. (The sensor adds sightings only to its own observation events, not to the
   curated blocklist.)
5. False-positive check: a sysid reused by a new airframe after the old one was listed, or a
   documentation-range IP that leaked into a real config.
