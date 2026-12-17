package check

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var today = time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

func opts() Options { return Options{Tag: "tag:copilot-agent", Today: today, WarnDays: 14} }

func codes(r Report) map[string]Level {
	m := map[string]Level{}
	for _, f := range r.Findings {
		m[f.Code] = f.Level
	}
	return m
}

func TestStandardize(t *testing.T) {
	in := []byte(`// head
{
	"a": "x // not a comment", /* block */
	"b": ["y", "z\"//",],
}`)
	out, err := Standardize(in)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if v["a"] != "x // not a comment" {
		t.Fatalf("string with // was altered: %q", v["a"])
	}
	if b := v["b"].([]any); len(b) != 2 || b[1] != `z"//` {
		t.Fatalf("bad array: %v", b)
	}
	if _, err := Standardize([]byte(`{"a": /* open`)); err == nil {
		t.Fatal("expected error for unterminated comment")
	}
}

func TestMissingACLsIsAllowAll(t *testing.T) {
	r, err := Run([]byte(`{"tagOwners": {"tag:copilot-agent": []}}`), nil, opts())
	if err != nil {
		t.Fatal(err)
	}
	if codes(r)["allow-all"] != Fail || !r.Failed() {
		t.Fatalf("want allow-all FAIL, got %+v", r.Findings)
	}
}

func TestEmptyACLsReachNothing(t *testing.T) {
	r, err := Run([]byte(`{"acls": [], "tagOwners": {"tag:copilot-agent": []}}`), nil, opts())
	if err != nil {
		t.Fatal(err)
	}
	if codes(r)["no-reach"] != Info || len(r.Reach) != 0 {
		t.Fatalf("want no-reach, got %+v", r)
	}
}

func TestStarSourceAndAllPorts(t *testing.T) {
	p := `{"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:web:*", "10.0.0.5:443"]}]}`
	r, err := Run([]byte(p), nil, opts())
	if err != nil {
		t.Fatal(err)
	}
	c := codes(r)
	if c["all-ports"] != Warn || c["broad-source"] != Warn || c["tag-owners"] != Warn {
		t.Fatalf("got %+v", r.Findings)
	}
	if len(r.Reach) != 2 || r.Reach[0].Dst != "tag:web" || r.Reach[1].Ports != "443" {
		t.Fatalf("bad reach %+v", r.Reach)
	}
}

func TestGrantsScopedAndOtherSourcesIgnored(t *testing.T) {
	p := `{
	  "tagOwners": {"tag:copilot-agent": []},
	  "grants": [
	    {"src": ["autogroup:member"], "dst": ["*"], "ip": ["*"]},
	    {"src": ["tag:copilot-agent"], "dst": ["tag:registry"], "ip": ["tcp:443"]},
	    {"src": ["autogroup:tagged"], "dst": ["autogroup:internet"], "ip": ["tcp:443"]}
	  ],
	  "ssh": [{"action": "accept", "src": ["tag:copilot-agent"], "dst": ["tag:staging"], "users": ["root"]}],
	  "tests": [{"src": "tag:copilot-agent", "accept": ["tag:registry:443"]}]
	}`
	r, err := Run([]byte(p), nil, opts())
	if err != nil {
		t.Fatal(err)
	}
	c := codes(r)
	if len(r.Reach) != 2 {
		t.Fatalf("member rule must not count: %+v", r.Reach)
	}
	if c["internet"] != Warn || c["ssh"] != Warn || c["no-deny-test"] != Warn || c["every-device"] != "" {
		t.Fatalf("got %+v", r.Findings)
	}
	if r.Failed() {
		t.Fatal("no FAIL expected")
	}
}

func TestEveryDeviceFails(t *testing.T) {
	p := `{"grants": [{"src": ["tag:copilot-agent"], "dst": ["*"], "ip": ["tcp:443"]}]}`
	r, _ := Run([]byte(p), nil, opts())
	if codes(r)["every-device"] != Fail {
		t.Fatalf("got %+v", r.Findings)
	}
}

func TestDenyRulesIgnoredAndBadTag(t *testing.T) {
	p := `{"acls": [{"action": "drop", "src": ["*"], "dst": ["*:*"]}]}`
	r, _ := Run([]byte(p), nil, opts())
	if len(r.Reach) != 0 {
		t.Fatalf("non-accept rule counted: %+v", r.Reach)
	}
	if _, err := Run([]byte(`{}`), nil, Options{Tag: "copilot"}); err == nil {
		t.Fatal("expected error for tag without tag: prefix")
	}
}

func TestKeyChecks(t *testing.T) {
	pol := []byte(`{"grants": [], "tagOwners": {"tag:copilot-agent": []}}`)
	cases := []struct {
		key  string
		code string
		want Level
	}{
		{`{"id":"k1","expires":"2027-03-01T00:00:00Z","capabilities":{"devices":{"create":{"ephemeral":true}}}}`, "untagged-key", Fail},
		{`{"id":"k2","expires":"2027-03-01T00:00:00Z","capabilities":{"devices":{"create":{"tags":["tag:ci"]}}}}`, "tag-mismatch", Fail},
		{`{"id":"k3","expires":"2027-03-01T00:00:00Z","capabilities":{"devices":{"create":{"tags":["tag:copilot-agent","tag:ci"]}}}}`, "extra-tags", Warn},
		{`{"id":"k4","expires":"2026-12-10T00:00:00Z","capabilities":{"devices":{"create":{"tags":["tag:copilot-agent"]}}}}`, "key-expired", Fail},
		{`{"id":"k5","expires":"2026-12-27T00:00:00Z","capabilities":{"devices":{"create":{"tags":["tag:copilot-agent"]}}}}`, "key-expiring", Warn},
		{`{"id":"k6","expires":"2027-03-01T00:00:00Z","capabilities":{"devices":{"create":{"tags":["tag:copilot-agent"],"ephemeral":true}}}}`, "ephemeral", OK},
		{`{"id":"k7","expires":"2027-03-01T00:00:00Z","capabilities":{"devices":{"create":{"tags":["tag:copilot-agent"]}}}}`, "not-ephemeral", Warn},
	}
	for _, tc := range cases {
		r, err := Run(pol, []byte(tc.key), opts())
		if err != nil {
			t.Fatal(err)
		}
		if got := codes(r)[tc.code]; got != tc.want {
			t.Errorf("%s: %s = %q, want %q (%+v)", tc.key, tc.code, got, tc.want, r.Findings)
		}
	}
	if _, err := Run(pol, []byte(`not json`), opts()); err == nil || !strings.Contains(err.Error(), "key") {
		t.Fatal("expected key error")
	}
}

func TestFindingsSortedFailFirst(t *testing.T) {
	r, _ := Run([]byte(`{}`), []byte(`{"id":"k","capabilities":{"devices":{"create":{}}}}`), opts())
	if r.Findings[0].Level != Fail {
		t.Fatalf("first finding %+v", r.Findings[0])
	}
}
