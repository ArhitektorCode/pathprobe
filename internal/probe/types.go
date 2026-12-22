package probe

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Status represents the diagnostic outcome of a probe.
type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

// Severity returns an ordering rank for aggregating multiple probe statuses.
func (s Status) Severity() int {
	switch s {
	case StatusFail:
		return 3
	case StatusWarn:
		return 2
	case StatusOK:
		return 1
	default:
		return 0
	}
}

// Valid reports whether s is a known status value.
func (s Status) Valid() bool {
	switch s {
	case StatusOK, StatusWarn, StatusFail, StatusSkip:
		return true
	default:
		return false
	}
}

// WorstStatus returns the highest-severity status across all results.
func WorstStatus(results []Result) Status {
	worst := StatusSkip
	for _, r := range results {
		if r.Status.Severity() > worst.Severity() {
			worst = r.Status
		}
	}
	return worst
}

// Result holds structured diagnostic output from a single probe run.
// Network failures, timeouts, and middlebox interference are encoded as
// StatusWarn/StatusFail inside Result rather than returned as errors.
type Result struct {
	Name            string         `json:"name"`
	Status          Status         `json:"status"`
	Summary         string         `json:"summary"`
	Duration        time.Duration  `json:"-"`
	DurationMs      int64          `json:"duration_ms"`
	Metrics         map[string]any `json:"metrics,omitempty"`
	Details         any            `json:"details,omitempty"`
	Recommendations []string       `json:"recommendations,omitempty"`
}

// Probe executes a single diagnostic check.
// Returning a non-nil error is reserved for invalid configuration or caller cancellation.
type Probe interface {
	Name() string
	Run(ctx context.Context) (Result, error)
}

// RunAll executes probes either sequentially or concurrently while preserving input order.
func RunAll(ctx context.Context, probes []Probe, concurrent bool) ([]Result, error) {
	if len(probes) == 0 {
		return nil, nil
	}

	results := make([]Result, len(probes))
	if !concurrent {
		for i, p := range probes {
			if p == nil {
				return nil, fmt.Errorf("probe at index %d is nil", i)
			}
			res, err := executeOne(ctx, p)
			if err != nil {
				return nil, err
			}
			results[i] = res
		}
		return results, nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)

	for i, p := range probes {
		if p == nil {
			cancel()
			wg.Wait()
			return nil, fmt.Errorf("probe at index %d is nil", i)
		}
		wg.Add(1)
		go func(idx int, pr Probe) {
			defer wg.Done()
			res, err := executeOne(runCtx, pr)
			if err != nil {
				errOnce.Do(func() {
					firstErr = err
					cancel()
				})
				return
			}
			results[idx] = res
		}(i, p)
	}

	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

func executeOne(ctx context.Context, p Probe) (Result, error) {
	start := time.Now()
	res, err := p.Run(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("probe %s: %w", p.Name(), err)
	}
	if res.Name == "" {
		res.Name = p.Name()
	}
	if res.Duration == 0 {
		res.Duration = time.Since(start)
	}
	if res.DurationMs == 0 {
		res.DurationMs = res.Duration.Milliseconds()
	}
	if !res.Status.Valid() {
		return Result{}, fmt.Errorf("probe %s returned invalid status %q", res.Name, res.Status)
	}
	return res, nil
}
