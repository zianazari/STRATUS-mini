// Command mispctl prepares a MISP instance for STRATUS-mini and plays the
// analyst's part of the loop: putting a sender on the blocklist.
//
//	mispctl wait   [-timeout 15m]         wait until MISP answers the API
//	mispctl setup  [-seed FILE]           load galaxies, create the tags, publish the seed blocklist
//	mispctl block  -sysid N | -ip ADDR [-comment TEXT]   add an indicator to the blocklist
//	mispctl status                        show the blocklist as the sensor will pull it
//
// It reads MISP_URL and MISP_KEY from the environment (make targets take them
// from .env) and never prints the key.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"time"

	"stratus-mini/sensor/internal/detect"
	"stratus-mini/sensor/internal/intel"
	"stratus-mini/sensor/internal/misp"
	"stratus-mini/sensor/internal/ruletest"
)

// BlocklistInfo is the info line of the analyst-curated blocklist event.
const BlocklistInfo = "STRATUS-mini blocklist (analyst-curated known-bad senders)"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	c, err := misp.New(os.Getenv("MISP_URL"), os.Getenv("MISP_KEY"), os.Getenv("MISP_VERIFY_TLS") == "false")
	if err != nil {
		fail(err)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "wait":
		err = cmdWait(ctx, c, args)
	case "setup":
		err = cmdSetup(ctx, c, args)
	case "block":
		err = cmdBlock(ctx, c, args)
	case "status":
		err = cmdStatus(ctx, c)
	default:
		usage()
	}
	if err != nil {
		fail(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: mispctl wait|setup|block|status (MISP_URL and MISP_KEY from the environment)")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "mispctl:", err)
	os.Exit(1)
}

func cmdWait(ctx context.Context, c *misp.Client, args []string) error {
	fs := flag.NewFlagSet("wait", flag.ExitOnError)
	timeout := fs.Duration("timeout", 15*time.Minute, "give up after")
	_ = fs.Parse(args)
	deadline := time.Now().Add(*timeout)
	start := time.Now()
	for {
		v, err := c.Version(ctx)
		if err == nil {
			fmt.Printf("MISP %s is up (waited %s)\n", v, time.Since(start).Round(time.Second))
			return nil
		}
		if ae, ok := err.(*misp.APIError); ok && ae.Status == 403 {
			return fmt.Errorf("MISP answers but refuses the key (HTTP 403): is MISP_KEY the ADMIN_KEY from .env? %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("MISP not ready after %s: %w", *timeout, err)
		}
		fmt.Printf("waiting for MISP (%s): %v\n", time.Since(start).Round(time.Second), shorten(err))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
}

func shorten(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120] + "..."
	}
	return s
}

func cmdSetup(ctx context.Context, c *misp.Client, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	seed := fs.String("seed", "config/intel-seed.yaml", "indicators for the first blocklist event")
	rulesDir := fs.String("rules", "detections/rules", "rules, for the galaxy tags they need")
	attackFile := fs.String("attack", "detections/attack-ics.tsv", "ATT&CK for ICS technique names")
	tlp := fs.String("tlp", "tlp:amber", "TLP tag for the blocklist event")
	_ = fs.Parse(args)

	fmt.Println("loading MISP's bundled galaxies (includes mitre-attack-pattern; takes a while)...")
	if err := c.UpdateGalaxies(ctx); err != nil {
		return err
	}

	if already, err := c.EnableTaxonomy(ctx, "tlp"); err != nil {
		return err
	} else if !already {
		fmt.Println("enabled the TLP taxonomy")
	}

	// Create every tag the sensor uses now, with this (admin) key, so the
	// sensor itself does not need tag-editor rights.
	rules, err := detect.LoadDir(*rulesDir)
	if err != nil {
		return err
	}
	techniques, err := ruletest.LoadTechniques(*attackFile)
	if err != nil {
		return err
	}
	tags := map[string]string{*tlp: "#FFC000", misp.TagObservation: "#336699", misp.TagSysID: "#666666", misp.TagBlocklist: "#000000"}
	for _, r := range rules {
		for _, id := range r.Mitre {
			tags[misp.GalaxyTag(id, techniques[id])] = "#0088cc"
		}
	}
	ids := map[string]misp.ID{}
	names := make([]string, 0, len(tags))
	for n := range tags {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		id, err := c.EnsureTag(ctx, n, tags[n])
		if err != nil {
			return err
		}
		ids[n] = id
		fmt.Printf("tag %-70s id %s\n", n, id)
	}

	ev, err := c.FindEvent(ctx, BlocklistInfo)
	if err != nil {
		return err
	}
	if ev == nil {
		ev, err = c.AddEvent(ctx, misp.NewEvent{Info: BlocklistInfo, Date: time.Now().UTC().Format(time.DateOnly),
			ThreatLevelID: "1", Analysis: "2", Distribution: "0"})
		if err != nil {
			return err
		}
		fmt.Printf("created blocklist event %s\n", ev.ID)
	} else {
		fmt.Printf("blocklist event %s already exists\n", ev.ID)
	}
	for _, t := range []string{*tlp, misp.TagBlocklist} {
		if err := c.TagEvent(ctx, ev.ID, ids[t]); err != nil {
			return err
		}
	}

	inds, err := intel.LoadFile(*seed)
	if err != nil {
		return err
	}
	for _, ind := range inds {
		if err := addIndicator(ctx, c, ev.ID, ind, ids); err != nil {
			return err
		}
	}
	return cmdStatus(ctx, c)
}

// addIndicator adds one to_ids attribute to the blocklist event, unless the
// event already has it.
func addIndicator(ctx context.Context, c *misp.Client, eventID misp.ID, ind intel.Indicator, ids map[string]misp.ID) error {
	typ := "ip-src"
	if ind.Kind == intel.SysID {
		typ = "text"
	}
	found, err := c.SearchAttributes(ctx, misp.AttributeQuery{EventID: eventID, Type: typ, Value: ind.Value, Limit: 1})
	if err != nil {
		return err
	}
	if len(found) > 0 {
		fmt.Printf("  %s %s already listed\n", ind.Kind, ind.Value)
		return nil
	}
	a, err := c.AddAttribute(ctx, eventID, misp.NewAttribute{Category: "Network activity", Type: typ, Value: ind.Value,
		ToIDs: true, Comment: ind.Comment, Distribution: "5"})
	if err != nil {
		return err
	}
	tags := []string{misp.TagBlocklist}
	if ind.Kind == intel.SysID {
		tags = append(tags, misp.TagSysID)
	}
	for _, t := range tags {
		id, ok := ids[t]
		if !ok {
			if id, err = c.EnsureTag(ctx, t, "#666666"); err != nil {
				return err
			}
		}
		if err := c.TagAttribute(ctx, a.ID, id); err != nil {
			return err
		}
	}
	fmt.Printf("  listed %s %s (attribute %s, to_ids)\n", ind.Kind, ind.Value, a.ID)
	return nil
}

func cmdBlock(ctx context.Context, c *misp.Client, args []string) error {
	fs := flag.NewFlagSet("block", flag.ExitOnError)
	sysid := fs.Int("sysid", 0, "MAVLink system ID to list")
	ip := fs.String("ip", "", "IP address to list")
	comment := fs.String("comment", "listed with mispctl block", "why")
	_ = fs.Parse(args)
	var ind intel.Indicator
	var err error
	switch {
	case *sysid != 0 && *ip == "":
		ind, err = intel.NewSysID(strconv.Itoa(*sysid), "", *comment)
	case *ip != "" && *sysid == 0:
		ind, err = intel.NewIP(*ip, "", *comment)
	default:
		return fmt.Errorf("give exactly one of -sysid or -ip")
	}
	if err != nil {
		return err
	}
	ev, err := c.FindEvent(ctx, BlocklistInfo)
	if err != nil {
		return err
	}
	if ev == nil {
		return fmt.Errorf("no blocklist event; run mispctl setup first")
	}
	ids := map[string]misp.ID{}
	for _, t := range []string{misp.TagBlocklist, misp.TagSysID} {
		if ids[t], err = c.EnsureTag(ctx, t, "#666666"); err != nil {
			return err
		}
	}
	if err := addIndicator(ctx, c, ev.ID, ind, ids); err != nil {
		return err
	}
	fmt.Println("the sensor picks it up at its next pull (INTEL_REFRESH, 60 s by default)")
	return nil
}

func cmdStatus(ctx context.Context, c *misp.Client) error {
	v, err := c.Version(ctx)
	if err != nil {
		return err
	}
	inds, skipped, err := c.Blocklist(ctx, misp.TagBlocklist)
	if err != nil {
		return err
	}
	fmt.Printf("\nMISP %s: the sensor will pull %d indicator(s) tagged %s (skipped %d)\n", v, len(inds), misp.TagBlocklist, skipped)
	for _, ind := range inds {
		fmt.Printf("  %-5s %-15s %s\n", ind.Kind, ind.Value, ind.Ref)
	}
	return nil
}
