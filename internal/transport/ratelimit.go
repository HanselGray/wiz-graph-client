// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HanselGray/wiz-graph-ql-client/internal/config"
	"github.com/HanselGray/wiz-graph-ql-client/internal/securefs"
)

// maxHorizon bounds how far in the future a recorded slot is believed.  A larger value means the state file is
// corrupt or the clock moved, and the slot is discarded.
const maxHorizon = 10 * time.Minute

const maxStateBytes = 256

var (
	limiterLocks      = map[string]*sync.Mutex{}
	limiterLocksGuard sync.Mutex
)

// FileLimiter is the cross-process rate limit.  Every bridge call is a separate process, so the
// budget lives in a state file (private-file rules) beside the token cache, ~/.wiz/ratelimit-<profile>.state.  A caller takes
// the flock, reads the next free slot, writes the following slot, releases the lock, and then sleeps until its slot.
//
// Clock handling: the state records the wall-clock time it was written.  If the clock is earlier than that, it moved
// backwards, and the recorded slot is discarded, so a backwards jump cannot stall a caller for more than one
// interval.  A recorded slot more than maxHorizon ahead is discarded for the same reason.
type FileLimiter struct {
	path     string
	interval time.Duration
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) error
	timeout  time.Duration
}

// NewFileLimiter returns the limiter for a profile from WIZ_RATE_LIMIT_RPS (default 2).  It returns nil when the
// limiter is disabled (WIZ_RATE_LIMIT_RPS=0); a nil Limiter means no pacing.
func NewFileLimiter(profile string) (Limiter, error) {
	rps, err := config.RateLimitRPS()
	if err != nil {
		return nil, err
	}
	if rps == 0 {
		return nil, nil
	}
	path, err := config.RateStatePath(profile)
	if err != nil {
		return nil, err
	}
	return &FileLimiter{path: path, interval: time.Duration(float64(time.Second) / rps), now: time.Now, sleep: SleepCtx,
		timeout: config.LockTimeout}, nil
}

func parseState(data []byte) (next, written time.Time) {
	f := strings.Fields(string(data))
	if len(f) != 2 {
		return time.Time{}, time.Time{}
	}
	n, err1 := strconv.ParseInt(f[0], 10, 64)
	w, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil {
		return time.Time{}, time.Time{}
	}
	return time.Unix(0, n), time.Unix(0, w)
}

// Wait takes the next free slot and sleeps until it.
func (l *FileLimiter) Wait(ctx context.Context) error {
	limiterLocksGuard.Lock()
	mu := limiterLocks[l.path]
	if mu == nil {
		mu = &sync.Mutex{}
		limiterLocks[l.path] = mu
	}
	limiterLocksGuard.Unlock()

	var slot, now time.Time
	mu.Lock()
	err := securefs.WithFileLock(ctx, l.path+".lock", l.timeout, func() error {
		data, _, rerr := securefs.ReadPrivateFile(l.path, maxStateBytes, "rate limit state")
		if rerr != nil {
			return rerr
		}
		next, written := parseState(data)
		now = l.now()
		if now.Before(written) || next.Sub(now) > maxHorizon {
			next = time.Time{} // the clock went backwards, or the state is implausible
		}
		slot = now
		if next.After(slot) {
			slot = next
		}
		state := strconv.FormatInt(slot.Add(l.interval).UnixNano(), 10) + " " + strconv.FormatInt(now.UnixNano(), 10) + "\n"
		return securefs.WritePrivateFile(l.path, []byte(state), "rate limit state")
	})
	mu.Unlock()
	if err != nil {
		return err
	}
	return l.sleep(ctx, slot.Sub(now))
}
