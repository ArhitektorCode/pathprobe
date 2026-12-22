package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
	"github.com/ArhitektorCode/pathprobe/internal/probe"
	"github.com/ArhitektorCode/pathprobe/internal/probes/pmtu"
	"github.com/ArhitektorCode/pathprobe/internal/probes/tcppayload"
	"github.com/ArhitektorCode/pathprobe/internal/probes/udp"
	"github.com/ArhitektorCode/pathprobe/internal/report"
)

var validCheckProbes = []string{"pmtu", "udp", "tcppayload"}

func newCheckCmd(global *globalOptions) *cobra.Command {
	var (
		token         string
		certPin       string
		defaultPort   int
		only          []string
		timeout       time.Duration
		chunkTO       time.Duration
		minMTU        int
		maxMTU        int
		udpDuration   time.Duration
		udpInterval   time.Duration
		payloadBytes  int
		concurrent    bool
		skipPreflight bool
	)

	cmd := &cobra.Command{
		Use:   "check <host[:port]>",
		Args:  cobra.ExactArgs(1),
		Short: "Run paired end-to-end diagnostics against a remote 'pathprobe serve' agent",
		Long: `Measure Path MTU (DF binary search), time-windowed UDP loss/jitter/delayed DPI shaping,
and direct TLS/TCP payload transfer against a remote host running 'pathprobe serve'.`,
		Example: `  pathprobe check 203.0.113.10:47900 --token <TOKEN> --pin <SHA256>
  pathprobe check vps.example.com --token <TOKEN> --only pmtu,udp
  PATHPROBE_TOKEN=<TOKEN> pathprobe check 203.0.113.10 --md`,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedToken := strings.TrimSpace(token)
			if resolvedToken == "" {
				resolvedToken = strings.TrimSpace(os.Getenv("PATHPROBE_TOKEN"))
			}
			if resolvedToken == "" {
				return fmt.Errorf("--token (or PATHPROBE_TOKEN environment variable) is required")
			}
			if defaultPort < 1 || defaultPort > 65535 {
				return fmt.Errorf("--port must be in range 1..65535 (got %d)", defaultPort)
			}
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be positive (got %v)", timeout)
			}
			if chunkTO <= 0 {
				return fmt.Errorf("--chunk-timeout must be positive (got %v)", chunkTO)
			}
			if minMTU < pmtu.MinSupportedMTU || maxMTU > pmtu.MaxSupportedMTU || minMTU > maxMTU {
				return fmt.Errorf("invalid MTU bounds: --min-mtu=%d --max-mtu=%d (require %d <= min <= max <= %d)",
					minMTU, maxMTU, pmtu.MinSupportedMTU, pmtu.MaxSupportedMTU)
			}
			if udpDuration <= 0 {
				return fmt.Errorf("--udp-duration must be positive (got %v)", udpDuration)
			}
			if udpInterval <= 0 || udpInterval > udpDuration {
				return fmt.Errorf("--udp-interval must be positive and <= --udp-duration (got %v)", udpInterval)
			}
			if payloadBytes < 1024 || payloadBytes > 64*1024*1024 {
				return fmt.Errorf("--payload-bytes must be between 1024 and 67108864 (got %d)", payloadBytes)
			}

			addr, err := normalizeCheckAddr(args[0], defaultPort)
			if err != nil {
				return err
			}

			selected, err := parseSelectedFrom(only, validCheckProbes)
			if err != nil {
				return err
			}

			// Fast pre-flight: fail immediately on wrong token or bad --pin rather than waiting on UDP.
			// Transport/TCP reachability errors are intentionally ignored here so UDP/PMTU can still run.
			if !skipPreflight && (slices.Contains(selected, "tcppayload") || strings.TrimSpace(certPin) != "") {
				if _, healthErr := tcppayload.CheckHealth(cmd.Context(), addr, resolvedToken, certPin, timeout); healthErr != nil {
					if errors.Is(healthErr, tcppayload.ErrAuthFailed) || errors.Is(healthErr, tcppayload.ErrPinMismatch) {
						return healthErr
					}
					if strings.Contains(healthErr.Error(), "invalid --pin") {
						return healthErr
					}
				}
			}

			if strings.TrimSpace(certPin) == "" && slices.Contains(selected, "tcppayload") && !global.jsonOutput && !global.mdOutput {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: --pin not set; TLS certificate of the agent is not pinned (pass --pin from 'pathprobe serve' output to prevent MITM)")
			}

			probes := make([]probe.Probe, 0, len(selected))
			for _, name := range selected {
				switch name {
				case "pmtu":
					probes = append(probes, pmtu.New(pmtu.Config{
						Addr:   addr,
						Token:  resolvedToken,
						MinMTU: minMTU,
						MaxMTU: maxMTU,
					}))
				case "udp":
					probes = append(probes, udp.New(udp.Config{
						Addr:     addr,
						Token:    resolvedToken,
						Duration: udpDuration,
						Interval: udpInterval,
					}))
				case "tcppayload":
					probes = append(probes, tcppayload.New(tcppayload.Config{
						Addr:           addr,
						Token:          resolvedToken,
						CertPin:        certPin,
						TargetBytes:    payloadBytes,
						ConnectTimeout: timeout,
						ChunkTimeout:   chunkTO,
					}))
				}
			}

			results, err := probe.RunAll(cmd.Context(), probes, concurrent)
			if err != nil {
				return err
			}

			rep := report.BuildCheckReport(Version, addr, results)
			if global.jsonOutput {
				return report.WriteJSON(cmd.OutOrStdout(), rep)
			}
			if global.mdOutput {
				return report.RenderCheckMarkdown(cmd.OutOrStdout(), rep, report.TerminalOptions{
					Verbose: global.verbose,
				})
			}
			return report.RenderCheckTerminal(cmd.OutOrStdout(), rep, report.TerminalOptions{
				Color:   report.ShouldUseColor(cmd.OutOrStdout(), global.noColor),
				Verbose: global.verbose,
			})
		},
	}

	cmd.Flags().StringVar(&token, "token", "", "shared authentication token printed by 'pathprobe serve' (or PATHPROBE_TOKEN env)")
	cmd.Flags().StringVar(&certPin, "pin", "", "expected SHA-256 hex fingerprint of the agent's TLS certificate")
	cmd.Flags().IntVar(&defaultPort, "port", agent.DefaultPort, "default port when target omits :port")
	cmd.Flags().StringSliceVar(&only, "only", nil, "comma-separated subset of probes to run (pmtu,udp,tcppayload)")
	cmd.Flags().DurationVar(&timeout, "timeout", tcppayload.DefaultConnectTimeout, "connect/handshake timeout for TCP/TLS probe")
	cmd.Flags().DurationVar(&chunkTO, "chunk-timeout", tcppayload.DefaultChunkTimeout, "per-chunk read timeout for TLS stall detection")
	cmd.Flags().IntVar(&minMTU, "min-mtu", pmtu.DefaultMinMTU, "minimum MTU bound for PMTU binary search")
	cmd.Flags().IntVar(&maxMTU, "max-mtu", pmtu.DefaultMaxMTU, "maximum MTU bound for PMTU binary search")
	cmd.Flags().DurationVar(&udpDuration, "udp-duration", udp.DefaultDuration, "duration of the time-windowed UDP loss/shaping probe")
	cmd.Flags().DurationVar(&udpInterval, "udp-interval", udp.DefaultInterval, "interval between UDP probe packets")
	cmd.Flags().IntVar(&payloadBytes, "payload-bytes", tcppayload.DefaultTargetBytes, "number of payload bytes to stream in tcppayload probe")
	cmd.Flags().BoolVar(&concurrent, "concurrent", false, "run paired probes concurrently (disabled by default to avoid cross-probe interference)")
	cmd.Flags().BoolVar(&skipPreflight, "skip-preflight", false, "skip the fast /v1/health auth/pin check before running probes")

	return cmd
}

func normalizeCheckAddr(raw string, defaultPort int) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("target host is required")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/ \t\r\n") {
		return "", fmt.Errorf("invalid target %q: expected host or host:port (without scheme or path)", raw)
	}

	// Bracketed IPv6 without port: [2001:db8::1]
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		if host == "" {
			return "", fmt.Errorf("invalid target %q", raw)
		}
		return net.JoinHostPort(host, strconv.Itoa(defaultPort)), nil
	}

	// Bare IPv6 literal without brackets: 2001:db8::1
	if ip := net.ParseIP(s); ip != nil {
		return net.JoinHostPort(ip.String(), strconv.Itoa(defaultPort)), nil
	}

	// Explicit host:port or [ipv6]:port
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		if host == "" {
			return "", fmt.Errorf("invalid target %q: missing host", raw)
		}
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q in target %q", portStr, raw)
		}
		return net.JoinHostPort(host, strconv.Itoa(p)), nil
	}

	// Reject malformed strings that still contain ':' (e.g. bad host:port).
	if strings.Contains(s, ":") {
		return "", fmt.Errorf("invalid target %q: expected host or host:port", raw)
	}
	return net.JoinHostPort(s, strconv.Itoa(defaultPort)), nil
}
