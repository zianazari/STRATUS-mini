// Command detect is the detection-as-code CLI.
//
//	detect test [flags]           run every rule against its fixtures (the CI gate)
//	detect run  [flags] FILE.json  replay one fixture and show each frame's enrichment and alerts
//	detect capture [flags] -o FILE.json
//	                               record live MAVLink traffic as a fixture (e.g. from PX4 SITL)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/enrich"
	"stratus-mini/sensor/internal/intel"
	"stratus-mini/sensor/internal/notify"
	"stratus-mini/sensor/internal/ruletest"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "test":
		err = cmdTest(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "capture":
		err = cmdCapture(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: detect test [-rules DIR] [-tests DIR] [-mission FILE] [-attack FILE] [-intel FILE]
       detect run [-rules DIR] [-mission FILE] [-intel FILE] [-v | -summary] FIXTURE.json
       detect capture [-join 127.0.0.1:14560] [-duration 10s] [-msgs A,B] [-description TEXT] -o FIXTURE.json`)
	os.Exit(2)
}

func cmdTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	o := ruletest.Options{}
	fs.StringVar(&o.RulesDir, "rules", "../detections/rules", "rules directory")
	fs.StringVar(&o.TestsDir, "tests", "../detections/tests", "fixtures directory")
	fs.StringVar(&o.MissionFile, "mission", "../config/mission.yaml", "mission config")
	fs.StringVar(&o.AttackFile, "attack", "../detections/attack-ics.tsv", "active ATT&CK for ICS technique list")
	fs.StringVar(&o.IntelFile, "intel", "../config/intel-seed.yaml", "known-bad indicators (stands in for MISP); empty for none")
	_ = fs.Parse(args)

	rep, err := ruletest.Run(o)
	if err != nil {
		return err
	}
	pass, fail := 0, 0
	for _, c := range rep.Cases {
		want := "fire"
		if !c.Expect {
			want = "no-fire"
		}
		status, detail := "PASS", ""
		if c.Got {
			detail = fmt.Sprintf(" (fired at frame %d)", c.FirstHit)
		}
		if !c.Passed() {
			status, fail = "FAIL", fail+1
			if c.Err != nil {
				detail = " error: " + c.Err.Error()
			} else if !c.Got {
				detail = " (never fired)"
			}
		} else {
			pass++
		}
		fmt.Printf("%s  %-28s %-8s %s%s\n", status, c.RuleID, want, filepath.Base(c.Fixture), detail)
	}
	for _, p := range rep.Problems {
		fmt.Println("FAIL  " + p)
		fail++
	}
	fmt.Printf("\n%d passed, %d failed\n", pass, fail)
	if rep.Failed() {
		return fmt.Errorf("detection tests failed")
	}
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	rulesDir := fs.String("rules", "../detections/rules", "rules directory")
	missionFile := fs.String("mission", "../config/mission.yaml", "mission config")
	intelFile := fs.String("intel", "../config/intel-seed.yaml", "known-bad indicators; empty for none")
	verbose := fs.Bool("v", false, "print every enriched event as JSON")
	summary := fs.Bool("summary", false, "print per-drone maxima and the alerts instead of every frame")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		usage()
	}
	fx, err := ruletest.LoadFixture(fs.Arg(0))
	if err != nil {
		return err
	}
	mission, err := config.Load(*missionFile)
	if err != nil {
		return err
	}
	rules, err := detect.LoadDir(*rulesDir)
	if err != nil {
		return err
	}
	var in enrich.IntelSource
	if *intelFile != "" {
		inds, err := intel.LoadFile(*intelFile)
		if err != nil {
			return err
		}
		st := intel.NewStore()
		st.Replace("file", inds)
		in = st
	}
	events, err := fx.Events(mission, in)
	if err != nil {
		return err
	}
	fmt.Println(fx.Description)
	fmt.Println()
	eng := detect.NewEngine(rules)
	if *summary {
		return printSummary(eng, events)
	}
	for i, ev := range events {
		line := fmt.Sprintf("#%-3d t=%-6.2f sysid=%-3d seq=%-3d %-20s role=%s", i, ev.TS.Sub(ruletest.Epoch).Seconds(), ev.SysID, ev.Seq, ev.Msg, ev.Src.Role)
		if k := ev.Kin; k != nil {
			line += fmt.Sprintf("  implied=%.1fm/s drift=%.1fm/%.1fs", k.ImpliedSpeed, k.DriftM, k.WindowS)
		}
		if ev.Intel != nil {
			line += fmt.Sprintf("  intel: listed (ip=%v sysid=%v)", ev.Intel.IPListed, ev.Intel.SysIDListed)
		}
		fmt.Println(line)
		if *verbose {
			b, _ := json.MarshalIndent(ev, "     ", "  ")
			fmt.Println("     " + string(b))
		}
		alerts, err := eng.Evaluate(ev, time.Now())
		if err != nil {
			return err
		}
		for _, a := range alerts {
			fmt.Println("     ALERT " + notify.Format(a))
		}
	}
	return nil
}
