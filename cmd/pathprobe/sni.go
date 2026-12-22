package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/ArhitektorCode/pathprobe/internal/probes/sni"
	"github.com/ArhitektorCode/pathprobe/internal/report"
)

func newSNICmd(global *globalOptions) *cobra.Command {
	var (
		filePath    string
		port        int
		concurrency int
		timeout     time.Duration
		chunkTO     time.Duration
		minBytes    int
		maxHosts    int
		top         int
		showAll     bool
	)

	cmd := &cobra.Command{
		Use:   "sni [target...]",
		Short: "Scan domains, IPs, or CIDRs for Reality-compatible TLS 1.3 + H2 SNI candidates",
		Long: `Scan one or more domains, IPs, host:port targets, or CIDR subnets (e.g. 1.2.3.0/24).
For each target, pathprobe checks TLS 1.3, ALPN h2, certificate chain validity and expiry,
TCP+TLS latency, redirect behavior, and streams payload bytes to catch 16-32KB middlebox cutoffs.`,
		Example: `  pathprobe sni www.microsoft.com www.apple.com
  pathprobe sni 1.1.1.0/28 --top 10
  pathprobe sni -f candidates.txt --json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if concurrency <= 0 {
				return fmt.Errorf("--concurrency must be positive (got %d)", concurrency)
			}
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be positive (got %v)", timeout)
			}
			if chunkTO <= 0 {
				return fmt.Errorf("--chunk-timeout must be positive (got %v)", chunkTO)
			}
			if minBytes <= 0 {
				return fmt.Errorf("--min-bytes must be positive (got %d)", minBytes)
			}
			if maxHosts <= 0 {
				return fmt.Errorf("--max-hosts must be positive (got %d)", maxHosts)
			}
			if top < 0 {
				return fmt.Errorf("--top must be non-negative (got %d)", top)
			}

			rawInputs := append([]string(nil), args...)
			if filePath != "" {
				fromFile, err := sni.LoadTargetsFromFile(filePath)
				if err != nil {
					return err
				}
				rawInputs = append(rawInputs, fromFile...)
			}
			if len(rawInputs) == 0 {
				return fmt.Errorf("provide at least one target argument (domain, IP, CIDR) or -f/--file")
			}

			targets, err := sni.ParseTargets(rawInputs, port, maxHosts)
			if err != nil {
				return err
			}

			scanner := sni.NewScanner(sni.Config{
				Concurrency:     concurrency,
				Timeout:         timeout,
				ChunkTimeout:    chunkTO,
				MinPayloadBytes: minBytes,
			})

			summary, err := scanner.Scan(cmd.Context(), targets)
			if err != nil {
				return err
			}

			rep := report.BuildSNIReport(Version, summary)
			if global.jsonOutput {
				return report.WriteJSON(cmd.OutOrStdout(), rep)
			}
			if global.mdOutput {
				return report.RenderSNIMarkdown(cmd.OutOrStdout(), rep, report.TerminalOptions{
					Verbose: global.verbose,
					Top:     top,
					ShowAll: showAll,
				})
			}
			return report.RenderSNITerminal(cmd.OutOrStdout(), rep, report.TerminalOptions{
				Color:   report.ShouldUseColor(cmd.OutOrStdout(), global.noColor),
				Verbose: global.verbose,
				Top:     top,
				ShowAll: showAll,
			})
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "file with target domains, IPs, or CIDRs (one per line)")
	cmd.Flags().IntVar(&port, "port", sni.DefaultPort, "default TCP port when target does not include one")
	cmd.Flags().IntVar(&concurrency, "concurrency", sni.DefaultConcurrency, "maximum concurrent probes")
	cmd.Flags().DurationVar(&timeout, "timeout", sni.DefaultTimeout, "per-target connect and TLS handshake timeout")
	cmd.Flags().DurationVar(&chunkTO, "chunk-timeout", sni.DefaultChunkTimeout, "per-chunk read timeout during payload verification")
	cmd.Flags().IntVar(&minBytes, "min-bytes", sni.DefaultMinPayloadBytes, "minimum payload bytes to stream to rule out 16KB cutoff")
	cmd.Flags().IntVar(&maxHosts, "max-hosts", sni.DefaultMaxHosts, "maximum expanded targets allowed across all inputs/CIDRs")
	cmd.Flags().IntVar(&top, "top", 10, "maximum number of top-ranked suitable candidates to display (ignored with --all)")
	cmd.Flags().BoolVar(&showAll, "all", false, "show all scanned targets, including rejected ones")

	return cmd
}
