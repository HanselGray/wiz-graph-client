// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	wizerr "github.com/HanselGray/wiz-graph-client/internal/errors"
	"github.com/HanselGray/wiz-graph-client/internal/securefs"
	"github.com/HanselGray/wiz-graph-client/internal/testutil"
)

func rateRig(t *testing.T, rps string) (*FileLimiter, *[]time.Duration, *time.Time) {
	t.Helper()
	testutil.NewHome(t)
	t.Setenv("WIZ_RATE_LIMIT_RPS", rps)
	l, err := NewFileLimiter("")
	if err != nil || l == nil {
		t.Fatalf("%v %v", l, err)
	}
	fl := l.(*FileLimiter)
	now := time.Unix(1_800_000_000, 0)
	var sleeps []time.Duration
	fl.now = func() time.Time { return now }
	fl.sleep = func(ctx context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }
	return fl, &sleeps, &now
}

func TestLimiterSpacesCallsByTheInterval(t *testing.T) {
	l, sleeps, _ := rateRig(t, "2")
	for i := 0; i < 4; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	want := []time.Duration{0, 500 * time.Millisecond, time.Second, 1500 * time.Millisecond}
	for i, w := range want {
		if (*sleeps)[i] != w {
			t.Fatalf("%v", *sleeps)
		}
	}
}

func TestLimiterIsSharedBetweenInstancesThroughTheStateFile(t *testing.T) {
	a, sa, now := rateRig(t, "4")
	l2, _ := NewFileLimiter("")
	b := l2.(*FileLimiter)
	var sb []time.Duration
	b.now = func() time.Time { return *now }
	b.sleep = func(ctx context.Context, d time.Duration) error { sb = append(sb, d); return nil }
	_ = a.Wait(context.Background())
	_ = b.Wait(context.Background())
	_ = a.Wait(context.Background())
	if (*sa)[0] != 0 || sb[0] != 250*time.Millisecond || (*sa)[1] != 500*time.Millisecond {
		t.Fatalf("%v %v", *sa, sb)
	}
}

func TestLimiterProfilesHaveSeparateBudgets(t *testing.T) {
	a, sa, now := rateRig(t, "2")
	lp, err := NewFileLimiter("other")
	if err != nil {
		t.Fatal(err)
	}
	p := lp.(*FileLimiter)
	var sp []time.Duration
	p.now = func() time.Time { return *now }
	p.sleep = func(ctx context.Context, d time.Duration) error { sp = append(sp, d); return nil }
	_ = a.Wait(context.Background())
	_ = a.Wait(context.Background())
	_ = p.Wait(context.Background())
	if sp[0] != 0 || (*sa)[1] != 500*time.Millisecond {
		t.Fatalf("%v %v", *sa, sp)
	}
	if filepath.Base(a.path) != "ratelimit-default.state" || filepath.Base(p.path) != "ratelimit-other.state" {
		t.Fatalf("%s %s", a.path, p.path)
	}
}

func TestABackwardsClockJumpCannotStallForMoreThanOneInterval(t *testing.T) {
	l, sleeps, now := rateRig(t, "2")
	_ = l.Wait(context.Background())
	_ = l.Wait(context.Background()) // state now says next = T0+1s, written at T0
	*now = now.Add(-time.Hour)       // the clock jumps back an hour
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if last := (*sleeps)[len(*sleeps)-1]; last > 500*time.Millisecond {
		t.Fatalf("stalled for %v after a backwards jump", last)
	}
	// a corrupt future slot is discarded as well
	if err := os.WriteFile(l.path, []byte(strconv.FormatInt(now.Add(48*time.Hour).UnixNano(), 10)+" "+strconv.FormatInt(now.Add(-time.Second).UnixNano(), 10)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	*sleeps = nil
	_ = l.Wait(context.Background())
	if (*sleeps)[0] != 0 {
		t.Fatalf("an implausible slot was honoured: %v", *sleeps)
	}
}

func TestACorruptStateFileIsTreatedAsEmpty(t *testing.T) {
	l, sleeps, _ := rateRig(t, "2")
	for _, junk := range []string{"", "garbage", "1", "1 2 3", "a b", "99999999999999999999 1", "\x00\x00"} {
		if err := os.WriteFile(l.path, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		*sleeps = nil
		if err := l.Wait(context.Background()); err != nil || (*sleeps)[0] != 0 {
			t.Fatalf("%q: %v %v", junk, err, *sleeps)
		}
	}
}

func TestStateFileIsPrivate(t *testing.T) {
	l, _, _ := rateRig(t, "2")
	_ = l.Wait(context.Background())
	for _, p := range []string{l.path, l.path + ".lock"} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	if err := os.Chmod(l.path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := l.Wait(context.Background()); wizerr.CodeOf(err) != wizerr.LocalFSRefused {
		t.Fatalf("a group-readable state file must be refused: %v", err)
	}
	_ = os.Chmod(l.path, 0o600)
	_ = os.Remove(l.path)
	if err := os.Symlink("/etc/hostname", l.path); err != nil {
		t.Fatal(err)
	}
	// a planted symlink is refused, never followed
	if err := l.Wait(context.Background()); wizerr.CodeOf(err) != wizerr.LocalFSRefused || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("%v", err)
	}
}

func TestLimiterIsDisabledWithZeroRPSAndValidatesTheEnvironment(t *testing.T) {
	testutil.NewHome(t)
	t.Setenv("WIZ_RATE_LIMIT_RPS", "0")
	if l, err := NewFileLimiter(""); l != nil || err != nil {
		t.Fatalf("%v %v", l, err)
	}
	t.Setenv("WIZ_RATE_LIMIT_RPS", "nope")
	if _, err := NewFileLimiter(""); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatal(err)
	}
	t.Setenv("WIZ_RATE_LIMIT_RPS", "2")
	if _, err := NewFileLimiter("Bad Profile"); wizerr.CodeOf(err) != wizerr.ConfigInvalid {
		t.Fatal(err)
	}
	t.Setenv("WIZ_RATE_LIMIT_RPS", "")
	l, _ := NewFileLimiter("")
	if l.(*FileLimiter).interval != 500*time.Millisecond {
		t.Fatalf("the default is 2 rps: %v", l.(*FileLimiter).interval)
	}
}

func TestTransportWaitsOnTheLimiterBeforeEveryAttempt(t *testing.T) {
	r := newRig(t)
	l, _, _ := rateRig(t, "1000")
	waits := 0
	r.tr.limiter = countingLimiter{inner: l, n: &waits}
	r.script(status(500), status(500), jsonResp(200, okBody))
	if _, err := r.gql("{ a }"); err != nil {
		t.Fatal(err)
	}
	if waits != 3 {
		t.Fatalf("%d waits for 3 attempts", waits)
	}
	r.tr.limiter = failingLimiter{}
	if _, err := r.gql("{ a }"); err == nil {
		t.Fatal("a limiter error was swallowed")
	}
}

type countingLimiter struct {
	inner Limiter
	n     *int
}

func (c countingLimiter) Wait(ctx context.Context) error { *c.n++; return c.inner.Wait(ctx) }

type failingLimiter struct{}

func (failingLimiter) Wait(context.Context) error {
	return wizerr.New(wizerr.Deadline, "limiter failed")
}

func TestLimiterLockWaitHonoursTheContext(t *testing.T) {
	l, _, _ := rateRig(t, "2")
	l.timeout = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// hold the lock from another goroutine through the securefs primitive
	hold := make(chan struct{})
	held := make(chan struct{})
	go func() {
		_ = holdLock(l.path+".lock", held, hold)
	}()
	<-held
	err := l.Wait(ctx)
	close(hold)
	if err == nil {
		t.Fatal("a cancelled context must end the lock wait")
	}
}

// ---- processes ----------------------------------------------------------------------------------------------------------------------
func rateChild() int {
	l, err := NewFileLimiter("")
	if err != nil || l == nil {
		os.Stderr.WriteString("limiter: " + errString(err))
		return 3
	}
	if err := l.Wait(context.Background()); err != nil {
		os.Stderr.WriteString(err.Error())
		return 3
	}
	os.Stdout.WriteString(strconv.FormatInt(time.Now().UnixNano(), 10))
	return 0
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

func TestTheBudgetIsSharedAcrossProcesses(t *testing.T) {
	h := testutil.NewHome(t)
	const n, rps = 6, 10 // interval 100 ms
	var wg sync.WaitGroup
	stamps := make([]int64, n)
	start := make(chan struct{})
	t0 := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(), "WIZ_RATE_TEST_CHILD=1", "WIZ_TOKEN_CACHE="+h.Cache, "WIZ_RATE_LIMIT_RPS="+strconv.Itoa(rps))
			<-start
			out, err := cmd.Output()
			if err != nil {
				t.Errorf("child: %v", err)
				return
			}
			stamps[i], _ = strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		}()
	}
	close(start)
	wg.Wait()
	sort.Slice(stamps, func(i, j int) bool { return stamps[i] < stamps[j] })
	for i := 1; i < n; i++ {
		if gap := time.Duration(stamps[i] - stamps[i-1]); gap < 70*time.Millisecond {
			t.Fatalf("processes %d and %d were released %v apart, less than the 100 ms interval: %v", i-1, i, gap, stamps)
		}
	}
	if time.Duration(stamps[n-1]-stamps[0]) < 450*time.Millisecond {
		t.Fatalf("6 processes at 10 rps spanned only %v (total %v)", time.Duration(stamps[n-1]-stamps[0]), time.Since(t0))
	}
}

func holdLock(path string, held, release chan struct{}) error {
	return securefs.WithFileLock(context.Background(), path, time.Minute, func() error {
		close(held)
		<-release
		return nil
	})
}

// A caller that is cancelled while it waits keeps its slot, so a thousand of them used to push the next free slot eight minutes out.
func TestCancelledCallersGiveTheirSlotsBack(t *testing.T) {
	l, _, _ := rateRig(t, "2")
	l.sleep = func(ctx context.Context, d time.Duration) error { return context.Canceled }
	for i := 0; i < 1000; i++ {
		_ = l.Wait(context.Background())
	}
	var waited time.Duration
	l.sleep = func(ctx context.Context, d time.Duration) error { waited = d; return nil }
	if err := l.Wait(context.Background()); err != nil || waited != 0 {
		t.Fatalf("the next caller waited %v (%v) behind cancelled callers", waited, err)
	}
}

// A slot is given back only by the last caller: one that has someone queued behind it keeps its slot, so nobody is served twice.
func TestASlotWithACallerBehindItIsNotGivenBack(t *testing.T) {
	l, sleeps, _ := rateRig(t, "2")
	live := l.sleep
	l.sleep = func(ctx context.Context, d time.Duration) error { return context.Canceled }
	_ = l.Wait(context.Background()) // slot 0, cancelled, given back: the next caller gets slot 0 again
	l.sleep = live
	_ = l.Wait(context.Background()) // slot 0
	_ = l.Wait(context.Background()) // slot 0.5 s
	if want := []time.Duration{0, 500 * time.Millisecond}; len(*sleeps) != 2 || (*sleeps)[0] != want[0] || (*sleeps)[1] != want[1] {
		t.Fatalf("%v", *sleeps)
	}
}

// Slots held by processes that were killed cannot be given back.  A caller that would wait behind them for more than two minutes gets
// an error instead of a long sleep.
func TestABacklogOfDeadSlotsIsRefusedInsteadOfSlept(t *testing.T) {
	l, sleeps, now := rateRig(t, "2")
	state := strconv.FormatInt(now.Add(5*time.Minute).UnixNano(), 10) + " " + strconv.FormatInt(now.UnixNano(), 10) + "\n"
	if err := securefs.WritePrivateFile(l.path, []byte(state), "rate limit state"); err != nil {
		t.Fatal(err)
	}
	err := l.Wait(context.Background())
	if wizerr.CodeOf(err) != wizerr.Deadline || len(*sleeps) != 0 {
		t.Fatalf("want DEADLINE and no sleep, got %v after %v", err, *sleeps)
	}
	// a backlog that a live queue could produce is still waited for
	state = strconv.FormatInt(now.Add(time.Minute).UnixNano(), 10) + " " + strconv.FormatInt(now.UnixNano(), 10) + "\n"
	if err := securefs.WritePrivateFile(l.path, []byte(state), "rate limit state"); err != nil {
		t.Fatal(err)
	}
	if err := l.Wait(context.Background()); err != nil || len(*sleeps) != 1 || (*sleeps)[0] != time.Minute {
		t.Fatalf("%v %v", err, *sleeps)
	}
}
