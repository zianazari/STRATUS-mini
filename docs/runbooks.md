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
