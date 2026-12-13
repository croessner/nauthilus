package main

import (
	"context"
	"math/rand/v2"
	"time"
)

const (
	asnRetryInitial = time.Minute
	asnRetryMaximum = 15 * time.Minute

	// asnRefreshErrorAfter is the consecutive failure count from which a retried refresh failure is logged as an
	// error; earlier failures are warnings, because a transient start-up failure usually recovers on its retry.
	asnRefreshErrorAfter = 3
)

// asnRefreshReport receives one failed refresh with its consecutive failure count and the delay to the retry.
type asnRefreshReport func(ctx context.Context, err error, failures int, retryIn time.Duration)

type asnRefreshSchedule struct {
	interval time.Duration
	retry    time.Duration
	failures int
}

// next resets after success and bounds failure retries independently of the regular refresh interval.
func (s *asnRefreshSchedule) next(err error) time.Duration {
	if err == nil {
		s.retry = 0
		s.failures = 0

		return s.interval
	}

	s.failures++

	if s.retry == 0 {
		s.retry = min(asnRetryInitial, s.interval)
	} else {
		s.retry = min(s.retry*2, asnRetryMaximum, s.interval)
	}

	// Half-to-full jitter avoids synchronized retries across replicas without exceeding the cap.
	return s.retry/2 + time.Duration(rand.Int64N(int64(s.retry-s.retry/2)))
}

// runASNRefresh retries transactional downloads until cancellation; only success restores the regular cadence.
// Every failure that is not caused by the cancellation itself is reported with its retry delay.
func runASNRefresh(ctx context.Context, interval time.Duration, refresh func(context.Context) error, report asnRefreshReport) error {
	schedule := asnRefreshSchedule{interval: interval}

	for ctx.Err() == nil {
		err := refresh(ctx)
		delay := schedule.next(err)

		if err != nil && ctx.Err() == nil {
			report(ctx, err, schedule.failures, delay)
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}

	return nil
}
