// Command simulator flies four simulated drones and sends their MAVLink
// telemetry to the sensor, optionally mixed with an attack or a benign
// near-miss.
//
//	simulator list                        list scenarios
//	simulator run      [-target ADDR] [-duration D]           benign traffic only
//	simulator scenario [-target ADDR] [-duration D] NAME      benign traffic + one scenario
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"stratus-mini/simulator/scenario"
	"stratus-mini/simulator/sim"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "list":
		for _, s := range scenario.All() {
			fmt.Printf("%-18s %-6s %s\n", s.Name, s.Kind, s.Description)
		}
	case "run":
		err = cmdRun(ctx, os.Args[2:], false)
	case "scenario":
		err = cmdRun(ctx, os.Args[2:], true)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  simulator list
  simulator run      [-target 127.0.0.1:14550] [-duration 0]
  simulator scenario [-target 127.0.0.1:14550] [-duration 25s] [-start 8s] NAME`)
	os.Exit(2)
}

func cmdRun(ctx context.Context, args []string, withScenario bool) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	target := fs.String("target", envOr("SENSOR_UDP", "127.0.0.1:14550"), "sensor UDP address")
	defDur := time.Duration(0)
	if withScenario {
		defDur = 25 * time.Second
	}
	duration := fs.Duration("duration", defDur, "how long to fly (0 = until Ctrl-C)")
	start := fs.Duration("start", 8*time.Second, "when the scenario starts (after the sensor has a baseline)")
	seed := fs.Uint64("seed", uint64(time.Now().UnixNano()), "random seed (noise, packet loss)")
	_ = fs.Parse(args)

	o := sim.Options{Target: *target, Duration: *duration, Start: *start, Seed: *seed, Log: os.Stdout}
	if withScenario {
		if fs.NArg() != 1 {
			usage()
		}
		o.Scenario = scenario.ByName(fs.Arg(0))
		if o.Scenario == nil {
			return fmt.Errorf("unknown scenario %q (try: simulator list)", fs.Arg(0))
		}
	}
	fmt.Printf("flying 4 drones -> %s (seed %d)\n", *target, *seed)
	return sim.Run(ctx, o)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
