package ruletest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const repo = "../../.."

func repoOptions() Options {
	return Options{
		RulesDir:    filepath.Join(repo, "detections/rules"),
		TestsDir:    filepath.Join(repo, "detections/tests"),
		MissionFile: filepath.Join(repo, "config/mission.yaml"),
		AttackFile:  filepath.Join(repo, "detections/attack-ics.tsv"),
		IntelFile:   filepath.Join(repo, "config/intel-seed.yaml"),
	}
}

func TestRepoRulesPass(t *testing.T) {
	rep, err := Run(repoOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Problems {
		t.Error(p)
	}
	for _, c := range rep.Cases {
		if !c.Passed() {
			t.Errorf("%s %s: expect=%v got=%v err=%v", c.RuleID, filepath.Base(c.Fixture), c.Expect, c.Got, c.Err)
		}
	}
	if len(rep.Cases) == 0 {
		t.Fatal("no cases ran")
	}
}

func TestStructuralProblems(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	tests := filepath.Join(dir, "tests")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(rules, 0o755))
	must(os.MkdirAll(filepath.Join(tests, "renamed-rule", "should_fire"), 0o755))
	// T0856 was revoked in ATT&CK for ICS; the runner must refuse it.
	must(os.WriteFile(filepath.Join(rules, "r.yaml"), []byte(
		"id: lonely\ntitle: t\ndescription: d\nseverity: low\nmitre: [T0856]\nmatch:\n  field: msg\n  equals: X\n"), 0o644))

	o := repoOptions()
	o.RulesDir, o.TestsDir = rules, tests
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(rep.Problems, "\n")
	for _, want := range []string{"T0856 is not an active", "no fixtures in", "fixtures for unknown rule"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing problem %q in:\n%s", want, joined)
		}
	}
	if !rep.Failed() {
		t.Fatal("report should fail")
	}
}

func TestFixtureTypoFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.json")
	_ = os.WriteFile(p, []byte(`{"description":"x","frames":[{"t":0,"src":"10.0.0.1:1","sysid":1,"compid":1,"seq":0,"msg":"HEARTBEAT","feilds":{}}]}`), 0o644)
	if _, err := LoadFixture(p); err == nil {
		t.Fatal("unknown key should fail")
	}
}
