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

## ---- Local demo (no Docker) ----
.PHONY: sensor sim scenario scenarios alerts
sensor: ## Run the sensor here: UDP :14550, http://127.0.0.1:8080/stats, alerts in .data/
	ALLOW_RESET=1 go run ./sensor/cmd/sensor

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
