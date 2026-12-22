package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

type globalOptions struct {
	jsonOutput bool
	mdOutput   bool
	noColor    bool
	verbose    bool
}

func newRootCmd() *cobra.Command {
	opts := &globalOptions{}

	cmd := &cobra.Command{
		Use:           "pathprobe",
		Short:         "Network path, PMTU, UDP shaping, TLS/16KB cutoff, DNS, QUIC, and Reality SNI diagnostics",
		Long:          "pathprobe is a single-binary Go CLI for diagnosing middlebox interference, TLS payload cutoffs, DNS spoofing, QUIC/UDP shaping, Path MTU bottlenecks, and Reality-compatible SNI endpoints.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			if opts.jsonOutput && opts.mdOutput {
				return fmt.Errorf("--json and --md cannot be used together")
			}
			return nil
		},
	}

	cmd.PersistentFlags().BoolVar(&opts.jsonOutput, "json", false, "output structured JSON instead of terminal tables")
	cmd.PersistentFlags().BoolVar(&opts.mdOutput, "md", false, "output GitHub-Flavored Markdown tables instead of terminal output")
	cmd.PersistentFlags().BoolVar(&opts.noColor, "no-color", false, "disable ANSI colors in terminal output")
	cmd.PersistentFlags().BoolVarP(&opts.verbose, "verbose", "v", false, "show per-target details even for passing probes")

	cmd.AddCommand(
		newDiagCmd(opts),
		newSNICmd(opts),
		newServeCmd(),
		newCheckCmd(opts),
		newVersionCmd(),
	)
	return cmd
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := newRootCmd()
	if err := cmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
