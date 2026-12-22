package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ArhitektorCode/pathprobe/internal/probe"
	"github.com/ArhitektorCode/pathprobe/internal/probes/dns"
	"github.com/ArhitektorCode/pathprobe/internal/probes/quic"
	"github.com/ArhitektorCode/pathprobe/internal/probes/tls16k"
	"github.com/ArhitektorCode/pathprobe/internal/report"
)

var validDiagProbes = []string{"tls16k", "dns", "quic"}

func newDiagCmd(global *globalOptions) *cobra.Command {
	var (
		only        []string
		timeout     time.Duration
		chunkTO     time.Duration
		targetBytes int
		tlsURLs     []string
		dnsDomains  []string
		dohURLs     []string
		quicURLs    []string
		sequential  bool
	)

	cmd := &cobra.Command{
		Use:   "diag",
		Args:  cobra.NoArgs,
		Short: "Run client-side network diagnostics (TLS 16KB cutoff, DNS integrity, QUIC/HTTP3)",
		Example: `  pathprobe diag
  pathprobe diag --verbose
  pathprobe diag --only tls16k,quic --json
  pathprobe diag --dns-domains example.com,github.com`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be positive (got %v)", timeout)
			}
			if chunkTO <= 0 {
				return fmt.Errorf("--chunk-timeout must be positive (got %v)", chunkTO)
			}
			if targetBytes <= 0 {
				return fmt.Errorf("--target-bytes must be positive (got %d)", targetBytes)
			}

			selected, err := parseSelectedProbes(only)
			if err != nil {
				return err
			}

			probes := make([]probe.Probe, 0, len(selected))
			for _, name := range selected {
				switch name {
				case "tls16k":
					cfg := tls16k.Config{
						TargetBytes:    targetBytes,
						ConnectTimeout: timeout,
						ChunkTimeout:   chunkTO,
					}
					if cmd.Flags().Changed("tls-targets") {
						cleanedTLS := trimNonEmpty(tlsURLs)
						if len(cleanedTLS) == 0 {
							return fmt.Errorf("--tls-targets must contain at least one non-empty URL")
						}
						cfg.Targets = make([]tls16k.Target, 0, len(cleanedTLS))
						for _, u := range cleanedTLS {
							cfg.Targets = append(cfg.Targets, tls16k.Target{Label: u, URL: u})
						}
					}
					probes = append(probes, tls16k.New(cfg))

				case "dns":
					cleanedDomains := trimNonEmpty(dnsDomains)
					if cmd.Flags().Changed("dns-domains") && len(cleanedDomains) == 0 {
						return fmt.Errorf("--dns-domains must contain at least one non-empty domain")
					}
					cleanedDoH := trimNonEmpty(dohURLs)
					if cmd.Flags().Changed("doh-url") && len(cleanedDoH) == 0 {
						return fmt.Errorf("--doh-url must contain at least one non-empty URL")
					}
					probes = append(probes, dns.New(dns.Config{
						Domains:      cleanedDomains,
						DoHEndpoints: cleanedDoH,
						Timeout:      timeout,
					}))

				case "quic":
					cfg := quic.Config{Timeout: timeout}
					if cmd.Flags().Changed("quic-targets") {
						cleanedQUIC := trimNonEmpty(quicURLs)
						if len(cleanedQUIC) == 0 {
							return fmt.Errorf("--quic-targets must contain at least one non-empty URL")
						}
						cfg.Targets = make([]quic.Target, 0, len(cleanedQUIC))
						for _, u := range cleanedQUIC {
							cfg.Targets = append(cfg.Targets, quic.Target{Label: u, URL: u})
						}
					}
					probes = append(probes, quic.New(cfg))
				}
			}

			results, err := probe.RunAll(cmd.Context(), probes, !sequential)
			if err != nil {
				return err
			}

			rep := report.BuildDiagReport(Version, results)
			if global.jsonOutput {
				return report.WriteJSON(cmd.OutOrStdout(), rep)
			}
			if global.mdOutput {
				return report.RenderDiagMarkdown(cmd.OutOrStdout(), rep, report.TerminalOptions{
					Verbose: global.verbose,
				})
			}
			return report.RenderDiagTerminal(cmd.OutOrStdout(), rep, report.TerminalOptions{
				Color:   report.ShouldUseColor(cmd.OutOrStdout(), global.noColor),
				Verbose: global.verbose,
			})
		},
	}

	cmd.Flags().StringSliceVar(&only, "only", nil, "comma-separated subset of probes to run (tls16k,dns,quic)")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "per-target connect/request timeout")
	cmd.Flags().DurationVar(&chunkTO, "chunk-timeout", tls16k.DefaultChunkTimeout, "per-chunk read timeout for TLS stall detection")
	cmd.Flags().IntVar(&targetBytes, "target-bytes", tls16k.DefaultTargetBytes, "number of payload bytes to stream in tls16k probe")
	cmd.Flags().StringSliceVar(&tlsURLs, "tls-targets", nil, "custom HTTPS URLs for tls16k probe")
	cmd.Flags().StringSliceVar(&dnsDomains, "dns-domains", nil, "custom domains for system DNS vs DoH comparison")
	cmd.Flags().StringSliceVar(&dohURLs, "doh-url", nil, "custom RFC 8484 DoH endpoint URLs")
	cmd.Flags().StringSliceVar(&quicURLs, "quic-targets", nil, "custom HTTPS URLs for QUIC/HTTP3 probe")
	cmd.Flags().BoolVar(&sequential, "sequential", false, "run probes sequentially instead of concurrently")

	return cmd
}

func trimNonEmpty(items []string) []string {
	var out []string
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseSelectedProbes(only []string) ([]string, error) {
	return parseSelectedFrom(only, validDiagProbes)
}

func parseSelectedFrom(only, valid []string) ([]string, error) {
	if len(only) == 0 {
		return append([]string(nil), valid...), nil
	}

	var selected []string
	for _, raw := range only {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if !slices.Contains(valid, name) {
			return nil, fmt.Errorf("unknown probe %q (valid probes: %s)", name, strings.Join(valid, ", "))
		}
		if !slices.Contains(selected, name) {
			selected = append(selected, name)
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no probes selected (valid probes: %s)", strings.Join(valid, ", "))
	}
	return selected, nil
}
