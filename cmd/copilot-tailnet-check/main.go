// Command copilot-tailnet-check reports, offline, what the Tailscale tag used by
// Copilot cloud agent sessions can reach in a tailnet policy file, and checks the
// exported metadata of the auth key stored in COPILOT_TAILSCALE_AUTH_KEY.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/numoru-ia/copilot-tailnet-check/internal/check"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("copilot-tailnet-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "tailnet policy file (HuJSON or JSON), as exported from the admin console or GET /api/v2/tailnet/-/acl")
	keyPath := fs.String("key", "", "optional: auth key metadata saved from GET /api/v2/tailnet/-/keys/{keyId} (never the secret itself)")
	tag := fs.String("tag", "tag:copilot-agent", "tag your COPILOT_TAILSCALE_AUTH_KEY applies")
	today := fs.String("today", "", "date used for expiry checks (YYYY-MM-DD); default: now")
	warn := fs.Int("warn", 14, "warn when the key expires within this many days")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	ci := fs.Bool("ci", false, "exit 2 when any finding is FAIL")
	if err := fs.Parse(args); err != nil {
		return 64
	}
	if *policyPath == "" {
		fmt.Fprintln(stderr, "usage: copilot-tailnet-check -policy policy.hujson [-key key.json] [-tag tag:copilot-agent]")
		return 64
	}
	now := time.Now().UTC()
	if *today != "" {
		t, err := time.Parse("2006-01-02", *today)
		if err != nil {
			fmt.Fprintln(stderr, "bad -today:", err)
			return 64
		}
		now = t
	}
	pb, err := os.ReadFile(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var kb []byte
	if *keyPath != "" {
		if kb, err = os.ReadFile(*keyPath); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	rep, err := check.Run(pb, kb, check.Options{Tag: *tag, Today: now, WarnDays: *warn})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "What %s can reach\n", rep.Tag)
		if len(rep.Reach) == 0 {
			fmt.Fprintln(stdout, "  (nothing)")
		}
		for _, r := range rep.Reach {
			fmt.Fprintf(stdout, "  %-28s %-16s %-20s via %s\n", r.Dst, r.Ports, r.Rule, r.Via)
		}
		fmt.Fprintln(stdout)
		for _, f := range rep.Findings {
			fmt.Fprintf(stdout, "%-4s  %-14s %s\n", f.Level, f.Code, f.Message)
		}
	}
	if *ci && rep.Failed() {
		return 2
	}
	return 0
}
