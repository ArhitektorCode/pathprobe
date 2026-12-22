package main

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/spf13/cobra"

	"github.com/ArhitektorCode/pathprobe/internal/agent"
)

func newServeCmd() *cobra.Command {
	var (
		listenAddr  string
		token       string
		idleTimeout time.Duration
		maxPayload  int
		maxUDPPPS   int
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Args:  cobra.NoArgs,
		Short: "Run the ephemeral paired diagnostic agent on a remote VPS",
		Long: `Start an authenticated TCP/TLS + UDP diagnostic server on the same port.
Use this on a remote VPS when running 'pathprobe check' from your local machine
to measure real Path MTU, time-windowed UDP loss/shaping, and TCP/TLS payload cutoffs.`,
		Example: `  pathprobe serve
  pathprobe serve --listen :47900 --idle-timeout 15m
  pathprobe serve --token my-secret-token --idle-timeout 0`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if idleTimeout < 0 {
				return fmt.Errorf("--idle-timeout must be non-negative (got %v)", idleTimeout)
			}
			if maxPayload < 65536 {
				return fmt.Errorf("--max-payload must be at least 65536 bytes (got %d)", maxPayload)
			}
			if maxUDPPPS <= 0 {
				return fmt.Errorf("--max-udp-pps must be positive (got %d)", maxUDPPPS)
			}

			srv, err := agent.NewServer(agent.ServerConfig{
				ListenAddr:   listenAddr,
				Token:        token,
				Version:      Version,
				IdleTimeout:  idleTimeout,
				MaxPayload:   maxPayload,
				MaxUDPPerSec: maxUDPPPS,
			})
			if err != nil {
				return err
			}
			if err := srv.Listen(); err != nil {
				return err
			}

			_, port, err := net.SplitHostPort(srv.Addr())
			if err != nil {
				return fmt.Errorf("parse bound agent address %q: %w", srv.Addr(), err)
			}
			idleLabel := "disabled"
			if idleTimeout > 0 {
				idleLabel = idleTimeout.String()
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "pathprobe serve v%s\n", Version)
			fmt.Fprintf(out, "  Listen (TCP/TLS + UDP): %s\n", srv.Addr())
			fmt.Fprintf(out, "  Token:                  %s\n", srv.Token())
			fmt.Fprintf(out, "  TLS SHA-256 Pin:        %s\n", srv.CertFingerprint())
			fmt.Fprintf(out, "  Idle auto-shutdown:     %s\n\n", idleLabel)
			fmt.Fprintf(out, "Run on your client:\n")
			fmt.Fprintf(out, "  pathprobe check <SERVER_IP>:%s --token %s --pin %s\n\n", port, srv.Token(), srv.CertFingerprint())
			fmt.Fprintf(out, "Press Ctrl+C to stop.\n")

			err = srv.Serve(cmd.Context())
			if errors.Is(err, agent.ErrIdleTimeout) {
				fmt.Fprintf(out, "agent stopped cleanly after %s of inactivity.\n", idleTimeout)
				return nil
			}
			return err
		},
	}

	cmd.Flags().StringVar(&listenAddr, "listen", agent.DefaultListenAddr, "TCP/UDP listen address (host:port)")
	cmd.Flags().StringVar(&token, "token", "", "shared authentication token (auto-generated if omitted)")
	cmd.Flags().DurationVar(&idleTimeout, "idle-timeout", agent.DefaultIdleTimeout, "auto-exit after inactivity (0 disables auto-exit)")
	cmd.Flags().IntVar(&maxPayload, "max-payload", agent.DefaultMaxPayload, "maximum /v1/payload size in bytes")
	cmd.Flags().IntVar(&maxUDPPPS, "max-udp-pps", agent.DefaultMaxUDPPerSec, "maximum UDP replies per second")

	return cmd
}
