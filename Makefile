# STRATUS-mini: one entry point for building, testing and demoing everything.
# Run `make help` for the list.

SHELL := /bin/bash
SENSOR_UDP ?= 127.0.0.1:14550
NAME ?=

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

## ---- Tests (no Docker, no MISP) ----
.PHONY: test test-go detect-test fuzz
test: test-go detect-test ## Run every unit test and every detection fixture

test-go: ## go vet + unit tests for the sensor and the simulator
	cd sensor && go vet ./... && go test ./...
	cd simulator && go vet ./... && go test ./...

detect-test: ## Check every rule fires on its should_fire fixtures and stays quiet on should_not_fire
	cd sensor && go run ./cmd/detect test

fuzz: ## Fuzz the MAVLink decoder for 60 s (it must never panic)
	cd sensor && go test -run='^$$' -fuzz=FuzzDecode -fuzztime=60s ./internal/mav

## ---- Attack replay (no Docker needed) ----
.PHONY: attack
attack: ## Replay every attack + benign near-miss; FAIL on a miss, a false positive or a sensor crash
	@scripts/attack.sh $(if $(ONLY),-only $(ONLY))

## ---- Docker stack: sensor + MISP + Prometheus + Grafana ----
.PHONY: env up down nuke logs misp-wait misp-setup misp-status misp-block
MISPCTL = set -a && . ./.env && set +a && MISP_URL=http://127.0.0.1:$${MISP_HTTP_PORT:-8088} MISP_KEY=$$ADMIN_KEY go run ./sensor/cmd/mispctl

env: ## Create .env with random secrets (once)
	@scripts/make-env.sh

up: env ## Start the stack, wait for MISP, then set it up (first start takes several minutes)
	docker compose up -d --build
	@$(MISPCTL) wait
	@$(MISPCTL) setup
	@echo; echo "MISP:   $$(grep '^BASE_URL=' .env | cut -d= -f2)  (login $$(grep '^ADMIN_EMAIL=' .env | cut -d= -f2), password in .env)"
	@echo "Grafana: http://127.0.0.1:3000  (dashboard opens without login)"
	@echo "sensor:  http://127.0.0.1:8080/stats and /metrics   Prometheus: http://127.0.0.1:9090"
	@echo "next:    make attack"

down: ## Stop the stack, PX4 SITL included (keeps MISP's data)
	docker compose --profile sitl down

nuke: ## Stop the stack and DELETE its volumes (MISP database, sensor data)
	docker compose --profile sitl down --volumes

logs: ## Follow the sensor's log (all services: docker compose logs -f)
	docker compose logs -f sensor

misp-wait: ## Wait until MISP answers the API
	@$(MISPCTL) wait

misp-setup: ## Load galaxies, create tags, publish config/intel-seed.yaml as the blocklist
	@$(MISPCTL) setup

misp-status: ## Show the blocklist the sensor pulls from MISP
	@$(MISPCTL) status

misp-block: ## Put a sender on the MISP blocklist: make misp-block SYSID=66 (or IP=a.b.c.d)
	@$(MISPCTL) block $(if $(SYSID),-sysid $(SYSID)) $(if $(IP),-ip $(IP)) -comment "listed by an analyst with make misp-block"

## ---- PX4 SITL: four real PX4 autopilots instead of the Go simulator (docs/sitl.md) ----
.PHONY: sitl sitl-attack sitl-status sitl-capture
sitl: up ## make up + four PX4 SITL drones, the radio channel and the ground station that flies them
	docker compose --profile sitl up -d --build
	@echo "PX4 SITL: the ground station takes off and forms up in about a minute: make sitl-status"
	@echo "next:     make sitl-attack"

sitl-attack: ## Attack and benign scenarios against the PX4 swarm; FAIL on a miss, a false positive or a crash
	go run ./simulator sitl $(if $(ONLY),-only $(ONLY))

sitl-status: ## What the ground station sees: mode, altitude and slot error per drone
	@curl -sf http://127.0.0.1:8090/status | jq -r '"phase \(.phase), formation ready: \(.ready), route \(.route_s) s at \(.formation_speed_mps) m/s", (.drones[] | "  \(.sysid) \(.name)\t\(.mode)\tarmed=\(.armed)\talt=\(.alt_rel_m) m\tslot error=\(.slot_error_m) m\tspeed=\(.speed_mps) m/s\tclock=\(.clock_rate)")' \
		|| echo "no ground station on :8090: run make sitl"

sitl-capture: ## Record live PX4 traffic as a fixture: make sitl-capture OUT=file.json [SECONDS=10]
	@test -n "$(OUT)" || { echo "usage: make sitl-capture OUT=detections/tests/<rule>/should_not_fire/<name>.json"; exit 2; }
	cd sensor && go run ./cmd/detect capture -duration $(or $(SECONDS),10)s -description "PX4 v1.18.0 SITL swarm in formation flight, recorded with make sitl-capture" -o $(abspath $(OUT))

## ---- Local demo (no Docker) ----
.PHONY: sensor sim scenario scenarios alerts
sensor: ## Run the sensor here: UDP :14550, http://127.0.0.1:8080/stats, alerts in .data/
	ALLOW_RESET=1 INTEL_FILE=config/intel-seed.yaml go run ./sensor/cmd/sensor

sim: ## Fly the swarm with benign traffic only (Ctrl-C to stop)
	go run ./simulator run -target $(SENSOR_UDP)

scenario: ## Fly one scenario: make scenario NAME=gps-jump  (see make scenarios)
	@test -n "$(NAME)" || { echo "usage: make scenario NAME=<name>; names: make scenarios"; exit 2; }
	go run ./simulator scenario -target $(SENSOR_UDP) $(NAME)

scenarios: ## List the attack and benign scenarios
	@go run ./simulator list

alerts: ## Pretty-print the alerts the sensor has written
	@test -s .data/alerts.jsonl || { echo "no alerts yet: run make sensor, then make scenario NAME=gps-jump"; exit 0; }
	@jq -r '"\(.detected_at)  [\(.severity|ascii_upcase)] \(.rule_id)  sysid=\(.sysid)  src=\(.src_ip):\(.src_port)  mitre=\(.mitre|join(","))"' .data/alerts.jsonl 2>/dev/null \
		|| cat .data/alerts.jsonl

.PHONY: clean
clean: ## Delete local alert files and built binaries
	rm -rf .data bin
