#!/usr/bin/env bash
# make attack: replay every attack and benign scenario and fail on any missed
# attack, any false positive, or a sensor that stops answering or dies.
#
# If a sensor already answers on SENSOR_API (make sensor, or the Docker stack
# from make up), it is used, so its dashboards and sinks see the attacks.
# Otherwise a private sensor is started for the run (SINK=file, no Docker),
# with config/intel-seed.yaml standing in for the MISP blocklist.
set -euo pipefail

API="${SENSOR_API:-http://127.0.0.1:8080}"
UDP="${SENSOR_UDP:-127.0.0.1:14550}"

if curl -sf "$API/healthz" >/dev/null 2>&1; then
  echo "using the running sensor at $API (it must run with ALLOW_RESET=1)"
  exec go run ./simulator attack -target "$UDP" -api "$API" "$@"
fi

PORT_HTTP=18080
PORT_UDP=14650
API="http://127.0.0.1:$PORT_HTTP"
UDP="127.0.0.1:$PORT_UDP"
DATA=.data/attack
mkdir -p "$DATA" bin
go build -o bin/sensor ./sensor/cmd/sensor
go build -o bin/simulator ./simulator

echo "no sensor at ${SENSOR_API:-http://127.0.0.1:8080}: starting a private one on $UDP (alerts in $DATA/, log in $DATA/sensor.log)"
SINK=file MISP_URL= bin/sensor -listen "$UDP" -http "127.0.0.1:$PORT_HTTP" -data "$DATA" -intel config/intel-seed.yaml -allow-reset >"$DATA/sensor.log" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true' EXIT

for _ in $(seq 50); do
  curl -sf "$API/healthz" >/dev/null 2>&1 && break
  kill -0 "$PID" 2>/dev/null || { echo "FAIL: sensor did not start"; cat "$DATA/sensor.log"; exit 1; }
  sleep 0.1
done

status=0
bin/simulator attack -target "$UDP" -api "$API" "$@" || status=$?

if ! kill -0 "$PID" 2>/dev/null; then
  echo "FAIL: the sensor process died during the run; last log lines:"
  tail -20 "$DATA/sensor.log"
  exit 1
fi
exit "$status"
