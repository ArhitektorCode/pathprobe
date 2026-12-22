package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/report"
)

func TestParseSelectedProbes(t *testing.T) {
	all, err := parseSelectedProbes(nil)
	if err != nil {
		t.Fatalf("parseSelectedProbes(nil) error: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("len(all) = %d, want 3", len(all))
	}

	sub, err := parseSelectedProbes([]string{"QUIC", "dns", "quic"})
	if err != nil {
		t.Fatalf("parseSelectedProbes(subset) error: %v", err)
	}
	if len(sub) != 2 || sub[0] != "quic" || sub[1] != "dns" {
		t.Fatalf("unexpected subset: %v", sub)
	}

	if _, err := parseSelectedProbes([]string{"unknown"}); err == nil {
		t.Fatal("expected error for unknown probe name")
	}
}

func TestVersionAndCLIFlagValidation(t *testing.T) {
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	if !strings.Contains(out.String(), "pathprobe") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	badInvocations := [][]string{
		{"sni"},
		{"sni", "example.com", "--concurrency", "0"},
		{"sni", "example.com", "--timeout", "0s"},
		{"sni", "example.com", "--min-bytes", "-1"},
		{"sni", "example.com", "--top", "-5"},
		{"diag", "--timeout", "0s"},
		{"diag", "--chunk-timeout", "-1s"},
		{"diag", "--target-bytes", "0"},
		{"diag", "--only", "bogus"},
		{"diag", "--only", "tls16k", "--tls-targets", "http://example.com"},
		{"diag", "--only", "tls16k", "--tls-targets", " , "},
		{"diag", "unexpected-arg"},
		{"diag", "--json", "--md"},
		{"sni", "example.com", "--json", "--md"},
		{"serve", "--idle-timeout", "-1s"},
		{"serve", "--max-payload", "1024"},
		{"serve", "--max-udp-pps", "0"},
		{"serve", "unexpected-arg"},
		{"check"},
		{"check", "127.0.0.1"},
		{"check", "127.0.0.1", "--token", "tok", "--min-mtu", "1500", "--max-mtu", "1200"},
		{"check", "127.0.0.1", "--token", "tok", "--max-mtu", "1601"},
		{"check", "127.0.0.1", "--token", "tok", "--payload-bytes", "512"},
		{"check", "127.0.0.1", "--token", "tok", "--udp-duration", "0s"},
		{"check", "127.0.0.1", "--token", "tok", "--only", "bogus"},
		{"check", "https://127.0.0.1:47900", "--token", "tok"},
		{"check", "127.0.0.1", "--token", "tok", "--json", "--md"},
		{"version", "unexpected-arg"},
	}
	for _, args := range badInvocations {
		c := newRootCmd()
		c.SetArgs(args)
		if err := c.Execute(); err == nil {
			t.Fatalf("expected error for args %v, got nil", args)
		}
	}
}

func TestNormalizeCheckAddr(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"1.2.3.4", "1.2.3.4:47900"},
		{"1.2.3.4:9000", "1.2.3.4:9000"},
		{"vps.example.com", "vps.example.com:47900"},
		{"vps.example.com:8443", "vps.example.com:8443"},
		{"2001:db8::1", "[2001:db8::1]:47900"},
		{"[2001:db8::1]", "[2001:db8::1]:47900"},
		{"[2001:db8::1]:9443", "[2001:db8::1]:9443"},
	}
	for _, tc := range cases {
		got, err := normalizeCheckAddr(tc.raw, 47900)
		if err != nil {
			t.Fatalf("normalizeCheckAddr(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("normalizeCheckAddr(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"", "1.2.3.4:0", "1.2.3.4:99999", "https://1.2.3.4", ":47900", "bad:host:port"} {
		if _, err := normalizeCheckAddr(bad, 47900); err == nil {
			t.Fatalf("normalizeCheckAddr(%q) expected error, got nil", bad)
		}
	}
}

func TestCheckEndToEndAgainstLocalAgent(t *testing.T) {
	srv, err := agent.NewServer(agent.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Token:      "e2e-cli-token",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Fast pre-flight rejection on wrong token.
	badTokCmd := newRootCmd()
	badTokCmd.SetArgs([]string{
		"check", srv.Addr(),
		"--token", "wrong-token",
		"--pin", srv.CertFingerprint(),
		"--udp-duration", "200ms",
	})
	if err := badTokCmd.Execute(); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected fast 401 auth failure, got: %v", err)
	}

	// Fast pre-flight rejection on wrong --pin even when --only udp is requested.
	badPinCmd := newRootCmd()
	badPinCmd.SetArgs([]string{
		"check", srv.Addr(),
		"--token", srv.Token(),
		"--pin", strings.Repeat("c", 64),
		"--only", "udp",
		"--udp-duration", "200ms",
	})
	if err := badPinCmd.Execute(); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fast pin mismatch failure, got: %v", err)
	}

	// Valid full JSON check.
	var jsonOut bytes.Buffer
	okCmd := newRootCmd()
	okCmd.SetOut(&jsonOut)
	okCmd.SetArgs([]string{
		"check", srv.Addr(),
		"--token", srv.Token(),
		"--pin", srv.CertFingerprint(),
		"--udp-duration", "400ms",
		"--udp-interval", "50ms",
		"--payload-bytes", "65536",
		"--json",
	})
	if err := okCmd.Execute(); err != nil {
		t.Fatalf("check --json failed: %v", err)
	}
	var rep report.CheckReport
	if err := json.Unmarshal(jsonOut.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal CheckReport: %v\noutput:\n%s", err, jsonOut.String())
	}
	if len(rep.Results) != 3 {
		t.Fatalf("len(Results) = %d, want 3", len(rep.Results))
	}

	// Valid Markdown output.
	var mdOut bytes.Buffer
	mdCmd := newRootCmd()
	mdCmd.SetOut(&mdOut)
	mdCmd.SetArgs([]string{
		"check", srv.Addr(),
		"--token", srv.Token(),
		"--pin", srv.CertFingerprint(),
		"--only", "tcppayload",
		"--payload-bytes", "65536",
		"--md",
		"--verbose",
	})
	if err := mdCmd.Execute(); err != nil {
		t.Fatalf("check --md failed: %v", err)
	}
	if !strings.Contains(mdOut.String(), "## pathprobe check") || !strings.Contains(mdOut.String(), "#### Details: `tcppayload`") {
		t.Fatalf("unexpected markdown output:\n%s", mdOut.String())
	}
}
