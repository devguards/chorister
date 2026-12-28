// Package cputime tells, for tests, whether something takes the square of what it gets.
package cputime

import (
	"runtime"
	"syscall"
	"testing"
	"time"
)

// Took returns how much of a processor f needed. Other programs on the machine change that little. On a system that
// can't tell, it is how long f took.
func Took(f func()) time.Duration {
	const thisThread = 1 // RUSAGE_THREAD of Linux
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	used := func() (time.Duration, bool) {
		var u syscall.Rusage
		err := syscall.Getrusage(thisThread, &u)
		return time.Duration(u.Utime.Nano() + u.Stime.Nano()), err == nil
	}
	start := time.Now()
	before, ok := used()
	f()
	if after, _ := used(); ok {
		return after - before
	}
	return time.Since(start)
}

// NotTheSquare fails if work with 4 times as much takes more than 9 times as long: it would be 16 times if that took the
// square, and is 4 times if it doesn't. prepare returns the work for n. Something else can make one look too long, so it
// looks up to 20 times.
func NotTheSquare(t *testing.T, most int, prepare func(n int) func()) {
	t.Helper()
	little, much := prepare(most/4), prepare(most)
	var short, long time.Duration
	for try := range 20 {
		runtime.GC()
		a, b := Took(little), Took(much)
		if testing.Verbose() {
			t.Logf("%d take %s, %d take %s", most/4, a, most, b)
		}
		if try == 0 {
			short, long = a, b
		}
		short, long = max(short, a), min(long, b)
		if long < 9*short || long < 100*time.Millisecond { // Some things begin only at a size.
			return
		}
	}
	t.Errorf("%d take %s, and %d take %s: that is the square of the number, and the API server doesn't wait for it", most/4, short, most, long)
}
