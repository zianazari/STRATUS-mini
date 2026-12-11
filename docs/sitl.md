# PX4 SITL: the sensor against real autopilots

The Go simulator writes its own telemetry, so it can only test the sensor against traffic that
the simulator's author imagined. This profile replaces the simulated drones with four real PX4
autopilots (software-in-the-loop) and checks two things:

- the rules stay quiet on everything real PX4 sends;
- the network-level attacks are still caught when real autopilots answer them.

```bash
make sitl          # make up, then four PX4 instances, the radio channel and the ground station
make sitl-status   # mode, altitude and formation slot error per drone (formed up after about a minute)
make sitl-attack   # 9 scenarios against the PX4 swarm; FAILS on a miss, a false positive or a crash
make down          # stops everything, PX4 included
```

`make sitl-attack` takes about 3 minutes. After each scenario it waits until the ground station
has the formation back in its slots, and alerts raised during that recovery count too. A
manual GitHub Actions workflow ([sitl.yml](../.github/workflows/sitl.yml)) runs the same thing
without MISP.

## How it is put together

```
px4-1..4 (PX4 v1.18.0, SIH) ─┐
gcs  (sysid 255)              ├─► radio channel (simulator radio) ──► sensor ──► MISP / Prometheus / Grafana
attacker stations             ┘          every station hears every other one; the sensor gets a copy
```

- **PX4:** the official `px4io/px4-sitl:v1.18.0` image (173 MB, amd64 and arm64). It uses
  SIH, PX4's built-in physics, so there is no Gazebo and nothing to compile. Instance *i*
  gets sysid *i*+1, so the four drones are sysids 1 to 4, as in
  [config/mission.yaml](../config/mission.yaml). Each one starts at its formation slot
  (`PX4_HOME_LAT/LON`, printed by `go run ./simulator homes`).
  [deploy/px4/entrypoint.sh](../deploy/px4/entrypoint.sh) points PX4's ground-station link at
  the radio channel.
- **Radio channel** ([simulator/radio](../simulator/radio/)): MAVLink telemetry radios are a
  broadcast medium, and the hub reproduces that over UDP. It also solves a PX4 detail found in
  its source (`mavlink_receiver.cpp`): PX4 latches onto one UDP partner and sends its telemetry
  only there. If the ground station were that partner, the sensor would see nothing. With the
  hub as the partner, the sensor gets a copy of everything, like a tap on the radio link.
- **Ground station** ([simulator/gcs](../simulator/gcs/)): flies the drones in PX4's offboard
  mode. It streams `SET_POSITION_TARGET_GLOBAL_INT` at 10 Hz per drone, giving each drone its
  slot on the moving diamond plus the formation velocity as feed-forward. It flies the same
  circular route as the Go simulator. It switches each drone to offboard and arms it, and if a
  drone leaves offboard or is disarmed, it recovers it after 3 s, as an operator would.
  `GET :8090/status` shows what it sees.
- **Harness** ([simulator/sitl](../simulator/sitl/)): each attacker is a separate station on
  the channel. A passive "ears" station records what the drones send, for the replay, and
  prints how PX4 answered the attacker.

## What PX4 taught the sensor

These were found by running the sensor against PX4. None of them showed up with the Go
simulator.

1. **PX4 sends commands itself, and the command rule flagged them.** On the first flight,
   `unauthorized-command` fired for all four drones:
   - At boot, PX4 broadcasts `MAV_CMD_DO_GRIPPER` (GRAB, target 0/0) to its own payload.
   - At boot and on every mode change, PX4 sends `MAV_CMD_DO_GIMBAL_MANAGER_CONFIGURE` to its
     own system ID. This includes the `auto.land` caused by an injected `NAV_LAND`.

   The rule now allows exactly these two cases from a swarm member: the boot-time GRAB, and
   the gimbal claim when addressed to the drone itself. For the second case, enrich gained
   `cmd.target` (`self` / `broadcast` / `other`), because a rule cannot compare two fields. The
   real frames are fixtures now, and so are the dangerous variants, which must still fire: a
   broadcast RELEASE, and a drone claiming a neighbour's gimbal.
2. **PX4's clock runs at about 0.8× real time** under Docker Desktop on an Apple-silicon Mac.
   This was measured from `time_boot_ms` against the wall clock, with each PX4 using about 17%
   of one CPU, so it is not CPU load. A route timed by the wall clock asked the drones for 24%
   more speed than they had in their own time, and the outer drone fell 55 m behind its slot.
   The sensor rightly raised `swarm-position-inconsistent`: that was a real distortion of the
   formation, caused by my ground station. The ground station now runs the route on the
   drones' clock, and the slot error stays around 1 m.
3. **PX4 traffic is far heavier than the simulator's.** It sends about 260 frames per second
   per drone in 29 message types (`GLOBAL_POSITION_INT` at about 40 Hz wall time, plus attitude,
   servo output, Open Drone ID and more), against 6 frames per second in 3 types. On this
   traffic, during 15 s of formation flight with turns:

   | Rule input | Largest value seen | Threshold |
   |---|---|---|
   | implied speed between position reports | 9.5 m/s | 30 m/s |
   | position vs integrated velocity (drift) | 2.1 m | 10 m |
   | swarm deviation (median over neighbours) | 3.8 m | 35 m |
   | sequence anomalies | 0 | 3 |

   Two recordings of this flight are now `should_not_fire` fixtures
   (`px4-sitl-formation-turn.json` for the kinematic and swarm rules). `make test` and CI
   therefore check the rules against real PX4 frames without Docker. Tightening the swarm
   threshold to 3 m makes the PX4 fixture fail, so it does test something.
4. **PX4 obeys anyone, but not blindly.** An unauthenticated `NAV_LAND` from sysid 66 is
   `ACCEPTED` and delta starts landing; the ground station takes it back 3 s later. A
   non-forced disarm in flight is `TEMPORARILY_REJECTED`. The sensor raises
   `unauthorized-command` for both, and the harness prints PX4's answers:

   ```
   t= 0.00s sysid 66 -> bravo: COMMAND_LONG ARM_DISARM (disarm)
            bravo answered sysid 66: MAV_CMD_COMPONENT_ARM_DISARM MAV_RESULT_TEMPORARILY_REJECTED
   t= 2.00s sysid 66 -> delta: COMMAND_LONG NAV_LAND
            delta answered sysid 66: MAV_CMD_NAV_LAND MAV_RESULT_ACCEPTED
            delta: offboard -> auto.land
            delta: auto.land -> offboard
   ```
5. **PX4 refuses to arm until its estimator has a heading.** The first arm attempts are
   `TEMPORARILY_REJECTED` ("Preflight Fail: no heading reference"), so the ground station
   retries once per second.

## Scenarios

| Scenario | Kind | What happens | Must fire |
|---|---|---|---|
| command-injection | attack | sysid 66 tells bravo to disarm (refused) and delta to land (obeyed) | `unauthorized-command` |
| telemetry-replay | attack | an eavesdropper re-sends 24 of bravo's recorded datagrams | `telemetry-replay` |
| heartbeat-flood | attack | sysid 77 sends 300 HEARTBEATs per second for 3 s | `heartbeat-flood` |
| known-bad-sender | attack | sysid 99, on the MISP blocklist, appears on the channel | `known-bad-sender` |
| malformed-packets | attack | 207 undecodable datagrams; the sensor must count them and keep running. The hub forwards them to PX4 too | none (count checked) |
| formation-flight | benign | 40 s of the swarm flying its turning route | nothing |
| gcs-command | benign | a second console (sysid 255, new port) broadcasts `DO_CHANGE_SPEED`; PX4 answers | nothing |
| gcs-reconnect | benign | the ground station sends six HEARTBEATs in half a second | nothing |
| unlisted-visitor | benign | sysid 98, not in the mission and not blocklisted, sends HEARTBEATs | nothing |

Result on the development machine: all 9 pass. The first run failed `command-injection` with a
false positive (finding 1), which led to the rule change above.

## What this does not cover

- **GNSS spoofing.** In PX4, `GLOBAL_POSITION_INT` is the EKF estimate, not the raw receiver
  fix. PX4's own fault injection (`failure gps wrong`) shifts the fix by a whole degree,
  which the EKF is likely to reject. Testing spoofing properly needs a gradual spoofer at the
  sensor level and a rule that compares `GPS_RAW_INT` with the EKF output. The GPS scenarios
  stay in the Go simulator.
- **The radio itself.** The channel is a perfect UDP hub: no loss, no latency, no range and no
  jamming. The packet-loss scenario stays in the Go simulator.
- **SIH is simple physics.** There is no wind or sensor noise model comparable to Gazebo, and
  the thresholds are still not validated on real flight logs.
- **One source IP.** The sensor sees every station at the hub's address, on a separate port per
  station, so `src_ip` attributes in MISP are not the attacker's address.
- **Offboard only.** The drones fly by streamed setpoints, not missions; a mission upload would
  bring more message types (`MISSION_*`) that the rules have not seen.
- **ArduPilot is not tested.** It sends a different mix of messages and commands.
