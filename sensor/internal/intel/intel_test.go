package intel

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func must(ind Indicator, err error) Indicator {
	if err != nil {
		panic(err)
	}
	return ind
}

func TestLookup(t *testing.T) {
	s := NewStore()
	if s.Lookup("10.0.0.1", 99) != nil {
		t.Fatal("empty store matched")
	}
	s.Replace("misp", []Indicator{
		must(NewIP("::ffff:203.0.113.66", "event 7", "hostile gcs")),
		must(NewSysID("99", "event 7", "decommissioned")),
	})

	got := s.Lookup("203.0.113.66", 1)
	if got == nil || !got.IPListed || got.SysIDListed || got.Source != "misp" || got.Comment != "hostile gcs" {
		t.Fatalf("ip lookup: %+v", got)
	}
	got = s.Lookup("10.0.0.1", 99)
	if got == nil || got.IPListed || !got.SysIDListed {
		t.Fatalf("sysid lookup: %+v", got)
	}
	if got = s.Lookup("203.0.113.66", 99); !got.IPListed || !got.SysIDListed {
		t.Fatalf("both: %+v", got)
	}
	if s.Lookup("203.0.113.67", 98) != nil {
		t.Fatal("unlisted sender matched")
	}

	// A refresh replaces the source as a whole.
	s.Replace("misp", nil)
	if s.Lookup("203.0.113.66", 99) != nil {
		t.Fatal("indicator survived a refresh that removed it")
	}
}

func TestSourcesMerge(t *testing.T) {
	s := NewStore()
	s.Replace("file", []Indicator{must(NewSysID("99", "seed", "from file"))})
	s.Replace("misp", []Indicator{must(NewSysID("98", "e1", "from misp"))})
	if s.Lookup("", 99) == nil || s.Lookup("", 98) == nil {
		t.Fatal("sources must add up")
	}
	st := s.Stats()
	if st["file"].Indicators != 1 || st["misp"].Indicators != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestValidation(t *testing.T) {
	for _, bad := range []string{"0", "256", "x", ""} {
		if _, err := NewSysID(bad, "", ""); err == nil {
			t.Errorf("sysid %q accepted", bad)
		}
	}
	if _, err := NewIP("300.1.1.1", "", ""); err == nil {
		t.Error("bad ip accepted")
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "seed.yaml")
	os.WriteFile(p, []byte("indicators:\n  - sysid: 99\n    comment: c\n  - ip: 203.0.113.66\n"), 0o644)
	inds, err := LoadFile(p)
	if err != nil || len(inds) != 2 || inds[0].Kind != SysID || inds[1].Value != "203.0.113.66" {
		t.Fatalf("%v %+v", err, inds)
	}
	os.WriteFile(p, []byte("indicators:\n  - sysid: 99\n    ip: 1.2.3.4\n"), 0o644)
	if _, err := LoadFile(p); err == nil {
		t.Fatal("entry with both ip and sysid accepted")
	}
}

func TestConcurrent(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for range 1000 {
				if i == 0 {
					s.Replace("misp", []Indicator{{Kind: SysID, Value: "99"}})
				} else {
					s.Lookup("1.2.3.4", 99)
				}
			}
		})
	}
	wg.Wait()
}
