package probe

import (
	"context"
	"errors"
	"testing"
	"time"
)

type stubProbe struct {
	name string
	fn   func(ctx context.Context) (Result, error)
}

func (s stubProbe) Name() string { return s.name }
func (s stubProbe) Run(ctx context.Context) (Result, error) {
	return s.fn(ctx)
}

func TestWorstStatus(t *testing.T) {
	tests := []struct {
		name     string
		statuses []Status
		want     Status
	}{
		{"empty", nil, StatusSkip},
		{"only skip", []Status{StatusSkip}, StatusSkip},
		{"ok over skip", []Status{StatusSkip, StatusOK}, StatusOK},
		{"warn over ok", []Status{StatusOK, StatusWarn, StatusSkip}, StatusWarn},
		{"fail over all", []Status{StatusOK, StatusWarn, StatusFail}, StatusFail},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			results := make([]Result, len(tc.statuses))
			for i, st := range tc.statuses {
				results[i] = Result{Status: st}
			}
			if got := WorstStatus(results); got != tc.want {
				t.Fatalf("WorstStatus() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunAllPreservesOrderConcurrently(t *testing.T) {
	probes := []Probe{
		stubProbe{
			name: "first",
			fn: func(ctx context.Context) (Result, error) {
				time.Sleep(20 * time.Millisecond)
				return Result{Status: StatusOK, Summary: "one"}, nil
			},
		},
		stubProbe{
			name: "second",
			fn: func(ctx context.Context) (Result, error) {
				return Result{Status: StatusWarn, Summary: "two"}, nil
			},
		},
	}

	got, err := RunAll(context.Background(), probes, true)
	if err != nil {
		t.Fatalf("RunAll() unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	if got[0].Name != "first" || got[1].Name != "second" {
		t.Fatalf("order not preserved: got [%s, %s]", got[0].Name, got[1].Name)
	}
}

func TestRunAllPropagatesErrorAndCancelsSiblings(t *testing.T) {
	wantErr := errors.New("bad config")
	siblingCanceled := make(chan struct{})

	probes := []Probe{
		stubProbe{
			name: "failing",
			fn: func(ctx context.Context) (Result, error) {
				return Result{}, wantErr
			},
		},
		stubProbe{
			name: "blocking",
			fn: func(ctx context.Context) (Result, error) {
				<-ctx.Done()
				close(siblingCanceled)
				return Result{}, ctx.Err()
			},
		},
	}

	_, err := RunAll(context.Background(), probes, true)
	if !errors.Is(err, wantErr) {
		t.Fatalf("RunAll() err = %v, want %v", err, wantErr)
	}
	select {
	case <-siblingCanceled:
	case <-time.After(time.Second):
		t.Fatal("sibling probe was not canceled on error")
	}
}

func TestRunAllRejectsInvalidStatusAndNilProbe(t *testing.T) {
	if _, err := RunAll(context.Background(), []Probe{nil}, false); err == nil {
		t.Fatal("expected error for nil probe")
	}

	bad := stubProbe{
		name: "bad",
		fn: func(ctx context.Context) (Result, error) {
			return Result{Status: Status("bogus")}, nil
		},
	}
	if _, err := RunAll(context.Background(), []Probe{bad}, false); err == nil {
		t.Fatal("expected error for invalid status")
	}
}
