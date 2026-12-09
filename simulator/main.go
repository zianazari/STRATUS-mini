// Command simulator flies four simulated drones and sends their MAVLink
// telemetry to the sensor, optionally mixed with an attack or a benign
// near-miss.
//
//	simulator list                                       list scenarios
//	simulator run      [-target ADDR] [-duration D]      benign traffic only
//	simulator scenario [-target ADDR] [-duration D] NAME benign traffic + one scenario
//	simulator attack   [-target ADDR] [-api URL] [-only a,b]
//	                   every scenario against a running sensor; exit 1 on any
//	                   missed attack, false positive or sensor crash
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"stratus-mini/simulator/scenario"
	"stratus-mini/simulator/sim"
	"stratus-mini/simulator/verify"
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
	case "attack":
		err = cmdAttack(ctx, os.Args[2:])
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
  simulator scenario [-target 127.0.0.1:14550] [-duration 25s] [-start 8s] NAME
  simulator attack   [-target 127.0.0.1:14550] [-api http://127.0.0.1:8080] [-only name,name]`)
	os.Exit(2)
}

func cmdRun(ctx context.Context, args []string, withScenario bool) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	target := fs.String("target", envOr("SENSOR_UDP", "127.0.0.1:14550"), "sensor UDP address")
	defDur := time.Duration(0)
	duration := fs.Duration("duration", defDur, "how long to fly (0 = until Ctrl-C; scenario default: warm-up + its own length)")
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
		if !setByUser(fs, "duration") {
			o.Duration = *start + o.Scenario.Duration + 2*time.Second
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

func setByUser(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}

// warmup gives the sensor a baseline (positions, neighbours, sequence
// numbers) before the scenario starts.
const warmup = 5 * time.Second

func cmdAttack(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("attack", flag.ExitOnError)
	target := fs.String("target", envOr("SENSOR_UDP", "127.0.0.1:14550"), "sensor UDP address")
	api := fs.String("api", envOr("SENSOR_API", "http://127.0.0.1:8080"), "sensor HTTP API")
	onlyFlag := fs.String("only", "", "comma-separated scenario names (default: all)")
	seed := fs.Uint64("seed", 1, "random seed (fixed by default so runs are repeatable)")
	_ = fs.Parse(args)

	var scenarios []*scenario.Scenario
	if *onlyFlag == "" {
		scenarios = scenario.All()
	} else {
		for _, name := range strings.Split(*onlyFlag, ",") {
			s := scenario.ByName(strings.TrimSpace(name))
			if s == nil {
				return fmt.Errorf("unknown scenario %q", name)
			}
			scenarios = append(scenarios, s)
		}
	}

	c := verify.New(*api)
	if err := c.Health(); err != nil {
		return fmt.Errorf("sensor API %s is not answering (%v); start it with make sensor or use make attack", *api, err)
	}
	if st, err := c.Stats(); err == nil && st.IntelIndicators() == 0 {
		fmt.Println("warning: the sensor has no threat intelligence loaded, so known-bad-sender will be missed.")
		fmt.Println("         Docker stack: run make misp-setup and wait for the pull; local: INTEL_FILE=config/intel-seed.yaml")
		fmt.Println()
	}
	var total time.Duration
	for _, s := range scenarios {
		total += warmup + s.Duration + 2*time.Second
	}
	fmt.Printf("running %d scenarios against %s (about %s)\n\n", len(scenarios), *target, total.Round(time.Second))

	var results []verify.Result
	for i, s := range scenarios {
		fmt.Printf("[%d/%d] %s\n", i+1, len(scenarios), s.Name)
		if err := c.Reset(); err != nil {
			return err
		}
		before, err := c.Stats()
		if err != nil {
			return err
		}
		_, cursor, err := c.AlertsAfter(0)
		if err != nil {
			return err
		}
		err = sim.Run(ctx, sim.Options{Target: *target, Scenario: s, Start: warmup,
			Duration: warmup + s.Duration, Seed: *seed + uint64(i), Log: os.Stdout})
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(1500 * time.Millisecond) // let the pipeline drain

		healthErr := c.Health()
		var alerts []verify.Alert
		var after verify.Stats
		if healthErr == nil {
			if alerts, _, err = c.AlertsAfter(cursor); err != nil {
				healthErr = err
			} else if after, err = c.Stats(); err != nil {
				healthErr = err
			}
		}
		r := verify.Judge(s, alerts, after.Malformed-before.Malformed, healthErr)
		results = append(results, r)
		status := "PASS"
		if !r.OK() {
			status = "FAIL"
		}
		fmt.Printf("  %s  fired: %s\n\n", status, verify.Format(r.Got))
		if healthErr != nil {
			break // a dead sensor makes every later result meaningless
		}
	}

	fmt.Println("summary")
	failed := 0
	for _, r := range results {
		status := "PASS"
		if !r.OK() {
			status = "FAIL"
			failed++
		}
		fmt.Printf("  %s  %-18s %-6s expected: %s\n", status, r.Scenario.Name, r.Scenario.Kind, verify.Format(r.Scenario.Expect))
		if len(r.Missing) > 0 {
			fmt.Printf("        MISSED: %s\n", verify.Format(r.Missing))
		}
		if len(r.Unexpected) > 0 {
			fmt.Printf("        FALSE POSITIVE: %s\n", verify.Format(r.Unexpected))
		}
		if r.Scenario.MinMalformed > 0 {
			fmt.Printf("        malformed datagrams counted: %d (required: at least %d)\n", r.Malformed, r.Scenario.MinMalformed)
		}
		for _, p := range r.Problems {
			fmt.Printf("        %s\n", p)
		}
	}
	if len(results) < len(scenarios) {
		failed += len(scenarios) - len(results)
		fmt.Printf("  FAIL  %d scenarios not run: the sensor stopped answering\n", len(scenarios)-len(results))
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d scenarios failed", failed, len(scenarios))
	}
	fmt.Printf("\nall %d scenarios passed: every attack detected, no false positives, sensor healthy\n", len(scenarios))
	return nil
}
