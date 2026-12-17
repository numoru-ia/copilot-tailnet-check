// Package check reviews, offline, what a Tailscale tag used by Copilot cloud
// agent sessions can reach according to a tailnet policy file, and how the
// auth key stored in COPILOT_TAILSCALE_AUTH_KEY was created.
package check

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Level of a finding.
type Level string

const (
	Fail Level = "FAIL"
	Warn Level = "WARN"
	OK   Level = "OK"
	Info Level = "INFO"
)

// Finding is one result line.
type Finding struct {
	Level   Level  `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Reach is one destination the agent tag can open, and the rule that allows it.
type Reach struct {
	Dst   string `json:"dst"`
	Ports string `json:"ports"`
	Rule  string `json:"rule"`
	Via   string `json:"via"`
}

// Report is the full result.
type Report struct {
	Tag      string    `json:"tag"`
	Reach    []Reach   `json:"reach"`
	Findings []Finding `json:"findings"`
}

// Failed reports whether any finding is FAIL.
func (r Report) Failed() bool {
	for _, f := range r.Findings {
		if f.Level == Fail {
			return true
		}
	}
	return false
}

type aclRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
}

type grant struct {
	Src []string        `json:"src"`
	Dst []string        `json:"dst"`
	IP  []string        `json:"ip"`
	App json.RawMessage `json:"app"`
}

type sshRule struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
	Users  []string `json:"users"`
}

type policyTest struct {
	Src    string   `json:"src"`
	Accept []string `json:"accept"`
	Deny   []string `json:"deny"`
}

type policy struct {
	ACLs      *[]aclRule          `json:"acls"`
	Grants    *[]grant            `json:"grants"`
	SSH       []sshRule           `json:"ssh"`
	TagOwners map[string][]string `json:"tagOwners"`
	Tests     []policyTest        `json:"tests"`
}

// Key mirrors the auth key object returned by
// GET /api/v2/tailnet/{tailnet}/keys/{keyId} (fields as in the Tailscale Go client).
type Key struct {
	ID           string    `json:"id"`
	Created      time.Time `json:"created"`
	Expires      time.Time `json:"expires"`
	Capabilities struct {
		Devices struct {
			Create struct {
				Reusable      bool     `json:"reusable"`
				Ephemeral     bool     `json:"ephemeral"`
				Preauthorized bool     `json:"preauthorized"`
				Tags          []string `json:"tags"`
			} `json:"create"`
		} `json:"devices"`
	} `json:"capabilities"`
}

// Options for a run.
type Options struct {
	Tag      string
	Today    time.Time
	WarnDays int
}

// sourceMatch says whether a src selector covers devices with the agent tag.
// "*" is treated as covering it: the policy-syntax reference defines it as all
// sources in the tailnet.
func sourceMatch(sel, tag string) (bool, string) {
	switch sel {
	case tag:
		return true, tag
	case "*":
		return true, `"*"`
	case "autogroup:tagged":
		return true, "autogroup:tagged"
	}
	return false, ""
}

func matchesAny(src []string, tag string) (bool, string) {
	for _, s := range src {
		if ok, via := sourceMatch(s, tag); ok {
			return true, via
		}
	}
	return false, ""
}

// splitACLDst splits "host:ports" at the last colon ("tag:web:443" -> "tag:web", "443").
func splitACLDst(d string) (string, string) {
	i := strings.LastIndex(d, ":")
	if i < 0 {
		return d, "*"
	}
	return d[:i], d[i+1:]
}

// Run checks a policy file (HuJSON or JSON) and, optionally, an exported key.
func Run(policyBytes []byte, keyBytes []byte, opt Options) (Report, error) {
	rep := Report{Tag: opt.Tag}
	add := func(l Level, code, format string, a ...any) {
		rep.Findings = append(rep.Findings, Finding{l, code, fmt.Sprintf(format, a...)})
	}
	if !strings.HasPrefix(opt.Tag, "tag:") {
		return rep, fmt.Errorf("tag must look like tag:name, got %q", opt.Tag)
	}

	std, err := Standardize(policyBytes)
	if err != nil {
		return rep, fmt.Errorf("policy: %w", err)
	}
	var p policy
	if err := json.Unmarshal(std, &p); err != nil {
		return rep, fmt.Errorf("policy: %w", err)
	}

	if p.ACLs == nil && p.Grants == nil {
		add(Fail, "allow-all", `the policy has no "acls" and no "grants": Tailscale treats that as allow-all, so %s reaches every device on every port`, opt.Tag)
		rep.Reach = append(rep.Reach, Reach{Dst: "*", Ports: "*", Rule: "implicit allow-all", Via: "missing acls"})
	}

	if p.ACLs != nil {
		for i, r := range *p.ACLs {
			if r.Action != "" && r.Action != "accept" {
				continue
			}
			ok, via := matchesAny(r.Src, opt.Tag)
			if !ok {
				continue
			}
			for _, d := range r.Dst {
				host, ports := splitACLDst(d)
				rep.Reach = append(rep.Reach, Reach{Dst: host, Ports: ports, Rule: fmt.Sprintf("acls[%d]", i), Via: via})
			}
		}
	}
	if p.Grants != nil {
		for i, g := range *p.Grants {
			ok, via := matchesAny(g.Src, opt.Tag)
			if !ok {
				continue
			}
			ports := strings.Join(g.IP, ",")
			if len(g.IP) == 0 {
				ports = "(app only)"
			}
			for _, d := range g.Dst {
				rep.Reach = append(rep.Reach, Reach{Dst: d, Ports: ports, Rule: fmt.Sprintf("grants[%d]", i), Via: via})
			}
		}
	}

	everyDevice, allPorts := false, false
	for _, r := range rep.Reach {
		if r.Rule == "implicit allow-all" {
			continue
		}
		if r.Dst == "*" {
			everyDevice = true
			add(Fail, "every-device", "%s lets %s reach every device (dst %q, ports %s, matched through %s)", r.Rule, opt.Tag, r.Dst, r.Ports, r.Via)
			continue
		}
		if r.Dst == "autogroup:internet" {
			add(Warn, "internet", "%s lets %s use exit nodes to the internet (matched through %s)", r.Rule, opt.Tag, r.Via)
		}
		if r.Ports == "*" || strings.Contains(","+r.Ports+",", ",*,") {
			allPorts = true
			add(Warn, "all-ports", "%s opens every port of %s to %s (matched through %s); list only the ports the agent needs", r.Rule, r.Dst, opt.Tag, r.Via)
		}
		if r.Via != opt.Tag {
			add(Warn, "broad-source", "%s reaches %s because the rule's src is %s, not %s: anything you add to that rule also reaches the agent", r.Rule, r.Dst, r.Via, opt.Tag)
		}
	}
	if len(rep.Reach) == 0 {
		add(Info, "no-reach", "no rule gives %s any destination: agent sessions will join the tailnet but reach nothing", opt.Tag)
	} else if implicitAllowAll := p.ACLs == nil && p.Grants == nil; !implicitAllowAll && !everyDevice && !allPorts {
		add(OK, "scoped", "%s reaches %d destination(s), each on named ports", opt.Tag, len(rep.Reach))
	}

	for i, s := range p.SSH {
		if ok, via := matchesAny(s.Src, opt.Tag); ok {
			add(Warn, "ssh", "ssh[%d] lets %s open Tailscale SSH sessions to %s as %s (matched through %s)", i, opt.Tag, strings.Join(s.Dst, ","), strings.Join(s.Users, ","), via)
		}
	}

	if _, ok := p.TagOwners[opt.Tag]; !ok {
		add(Warn, "tag-owners", "%s is not declared in tagOwners", opt.Tag)
	}

	hasTest, hasDeny := false, false
	for _, t := range p.Tests {
		if t.Src == opt.Tag {
			hasTest = true
			if len(t.Deny) > 0 {
				hasDeny = true
			}
		}
	}
	switch {
	case !hasTest:
		add(Warn, "no-test", `no entry in "tests" has src %s: add one with "deny" for what the agent must never reach, so Tailscale rejects a policy edit that opens it`, opt.Tag)
	case !hasDeny:
		add(Warn, "no-deny-test", `the tests for %s only assert "accept": add "deny" entries for production hosts`, opt.Tag)
	default:
		add(OK, "tests", "the policy has tests for %s with deny assertions", opt.Tag)
	}

	if keyBytes != nil {
		var k Key
		if err := json.Unmarshal(keyBytes, &k); err != nil {
			return rep, fmt.Errorf("key: %w", err)
		}
		c := k.Capabilities.Devices.Create
		switch {
		case len(c.Tags) == 0:
			add(Fail, "untagged-key", "key %s has no tags: every sandbox it registers authenticates as the user who generated the key, with that user's access", k.ID)
		case !contains(c.Tags, opt.Tag):
			add(Fail, "tag-mismatch", "key %s applies %s, not %s: this report does not describe the key you use", k.ID, strings.Join(c.Tags, ","), opt.Tag)
		case len(c.Tags) > 1:
			add(Warn, "extra-tags", "key %s applies %s: the sandbox gets the access of every one of those tags", k.ID, strings.Join(c.Tags, ","))
		default:
			add(OK, "tagged-key", "key %s applies only %s", k.ID, opt.Tag)
		}
		if !c.Ephemeral {
			add(Warn, "not-ephemeral", "key %s is not ephemeral: finished sandboxes stay listed as devices instead of being removed 30-60 minutes after going offline", k.ID)
		} else {
			add(OK, "ephemeral", "key %s is ephemeral", k.ID)
		}
		add(Info, "key-flags", "key %s: reusable=%t preauthorized=%t", k.ID, c.Reusable, c.Preauthorized)
		if !k.Expires.IsZero() {
			days := int(k.Expires.Sub(opt.Today).Hours() / 24)
			switch {
			case !k.Expires.After(opt.Today):
				add(Fail, "key-expired", "key %s expired on %s: new agent sessions cannot join the tailnet", k.ID, k.Expires.Format("2006-01-02"))
			case days <= opt.WarnDays:
				add(Warn, "key-expiring", "key %s expires on %s (%d days): rotate the secret before then", k.ID, k.Expires.Format("2006-01-02"), days)
			default:
				add(OK, "key-expiry", "key %s expires on %s (%d days)", k.ID, k.Expires.Format("2006-01-02"), days)
			}
		}
	}

	order := map[Level]int{Fail: 0, Warn: 1, OK: 2, Info: 3}
	sort.SliceStable(rep.Findings, func(i, j int) bool { return order[rep.Findings[i].Level] < order[rep.Findings[j].Level] })
	return rep, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
