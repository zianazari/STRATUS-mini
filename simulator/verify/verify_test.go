package verify

import (
	"errors"
	"testing"

	"stratus-mini/simulator/scenario"
)

func TestJudge(t *testing.T) {
	sc := &scenario.Scenario{Name: "x",
		Expect: []scenario.Expect{{RuleID: "a", SysID: 3}},
		Allow:  []scenario.Expect{{RuleID: "b", SysID: 3}},
	}
	cases := []struct {
		name   string
		alerts []Alert
		ok     bool
	}{
		{"exact", []Alert{{RuleID: "a", SysID: 3}, {RuleID: "a", SysID: 3}}, true},
		{"allowed extra", []Alert{{RuleID: "a", SysID: 3}, {RuleID: "b", SysID: 3}}, true},
		{"miss", nil, false},
		{"wrong drone", []Alert{{RuleID: "a", SysID: 2}}, false},
		{"false positive", []Alert{{RuleID: "a", SysID: 3}, {RuleID: "c", SysID: 1}}, false},
	}
	for _, c := range cases {
		if got := Judge(sc, c.alerts, 0, nil).OK(); got != c.ok {
			t.Errorf("%s: ok=%v want %v", c.name, got, c.ok)
		}
	}
	if Judge(sc, []Alert{{RuleID: "a", SysID: 3}}, 0, errors.New("down")).OK() {
		t.Error("an unhealthy sensor must fail")
	}
	sc.MinMalformed = 5
	if Judge(sc, []Alert{{RuleID: "a", SysID: 3}}, 4, nil).OK() {
		t.Error("too few malformed datagrams counted must fail")
	}
}
