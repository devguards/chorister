/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package audit

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// Loki answers 204 also when its disk is full: it then keeps the events in memory only, and its next
// end takes them away. Its documentation says so, and names the counter that shows it. What the
// documentation doesn't say was found by trying Loki 3.5.5: its write-ahead log is torn after
// that, and with a kill it also loses what it wrote behind the tear, with room again, without an
// error and without counting it. Even a new start goes on behind the tear. Only the next
// checkpoint, which has all that is in memory, replaces the torn files.
//
// So chorister reads the counter after each line it sends. If it went up, the line isn't written, and
// nothing counts as written until Loki has made a checkpoint that began after that.

const (
	metricFailures          = "loki_ingester_wal_disk_full_failures_total"
	metricCheckpoints       = "loki_ingester_checkpoint_creations_total"
	metricFailedCheckpoints = "loki_ingester_checkpoint_creations_failed_total"
	metricStarted           = "process_start_time_seconds"

	// newCheckpoints is how many have to begin until one is complete that began after now. Loki
	// counts one when it begins, and one may be on its way.
	newCheckpoints = 2
)

// ErrUnsaid comes with StateLoki when Loki took an event and doesn't say whether it is on the disk.
var ErrUnsaid = errors.New("this Loki doesn't say whether it could write them to its disk. With a full one, it would lose them at its next start")

// Disk is what chorister remembers about the disk of Loki.
type Disk struct {
	// Started, Failures and Unsaid are from the last look: the second in which Loki started, how
	// often it couldn't write since, and whether it doesn't say that.
	Started  uint64 `json:"started,omitempty"`
	Failures uint64 `json:"failures,omitempty"`
	Unsaid   bool   `json:"unsaid,omitempty"`
	// Since is when it was seen that Loki couldn't write, and Until the number of checkpoints
	// from which on it can be trusted again. Both are zero while it can.
	Since time.Time `json:"since,omitzero"`
	Until uint64    `json:"until,omitempty"`
}

// look takes in what Loki says about itself.
func (d *Disk) look(says map[string]uint64) {
	failures, said := says[metricFailures]
	started := says[metricStarted]
	checkpoints := says[metricCheckpoints] - says[metricFailedCheckpoints]
	switch {
	case failures > 0 && (started != d.Started || failures != d.Failures):
		d.Until = checkpoints + newCheckpoints
		if d.Since.IsZero() {
			d.Since = time.Now().UTC()
		}
	case started != d.Started && d.Until > 0:
		d.Until = newCheckpoints
	}
	if checkpoints >= d.Until {
		d.Until, d.Since = 0, time.Time{}
	}
	d.Started, d.Failures, d.Unsaid = started, failures, !said
}

func (d *Disk) unsaid() error {
	if d.Unsaid {
		return ErrUnsaid
	}
	return nil
}

// seen is what a Loki said about its disk after it took the last line, and when.
type seen struct {
	loki string
	disk Disk
	at   time.Time
}

// lookAgain is how long that is good for the next line. How it went with that one, chorister asks after it anyway.
const lookAgain = 10 * time.Second

// deliver sends the lines and returns when Loki has them on its disk, as far as it says that.
func (l *ChainLogger) deliver(ctx context.Context, cm *corev1.ConfigMap, head *Head, address func() (string, error), job string, lines []string) error {
	url, err := address()
	if err != nil {
		return err
	}
	if l.room != nil {
		if err := l.room(ctx, url); err != nil {
			return err
		}
	}
	loki, err := l.loki(ctx, url)
	if err != nil {
		return err
	}
	// Another chorister can have seen something else meanwhile, and then the end of the chain says so.
	known := l.seen.loki == url && l.seen.disk == head.Disk && time.Since(l.seen.at) < lookAgain
	l.seen = seen{}
	if !known {
		if err := l.checkDisk(ctx, loki, cm, head); err != nil {
			return err
		}
	}
	for ; ; known = false {
		started := head.Disk.Started
		if err := loki.sendAll(ctx, job, lines); err != nil {
			return err
		}
		if err := l.checkDisk(ctx, loki, cm, head); err != nil {
			return err
		}
		if head.Disk.Started == started {
			l.seen = seen{url, head.Disk, time.Now()}
			return nil
		}
		if !known {
			return errors.New("loki started again after it took an event, so nobody knows whether it still has it")
		}
		// Or before it: nobody had looked since the last line. So once more, now that the start is known.
	}
}

// checkDisk is an error while Loki can't be trusted to have on its disk what it takes.
func (l *ChainLogger) checkDisk(ctx context.Context, loki *LokiLogger, cm *corev1.ConfigMap, head *Head) error {
	says, err := loki.metrics(ctx)
	if err != nil {
		return err
	}
	before := head.Disk.Until
	head.Disk.look(says)
	// Before the first event there is no place to keep it, and nothing to lose.
	if head.Disk.Until != before && cm.ResourceVersion != "" {
		if err := l.save(ctx, cm, head); err != nil {
			// Not wrapped: after a conflict the whole event would be added once more.
			return fmt.Errorf("remember that the disk of Loki was full: %v", err)
		}
	}
	if head.Disk.Until > 0 {
		return fmt.Errorf("the disk of Loki is full, or was at %s. It says that it takes events, but would lose them at its next start. "+
			"Make room for it. A few minutes later it has written its own log anew, and changes go on", stamp(head.Disk.Since))
	}
	return nil
}

// metrics returns the numbers above, those that Loki has.
func (l *LokiLogger) metrics(ctx context.Context) (map[string]uint64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.endpoint+"/metrics", nil)
	if err != nil {
		return nil, fmt.Errorf("create loki request: %w", err)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask Loki whether it can write: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	says := map[string]uint64{}
	if resp.StatusCode != http.StatusOK {
		return says, nil // One behind a gateway may keep them to itself.
	}
	lines := bufio.NewScanner(resp.Body)
	for lines.Scan() {
		name, value, _ := strings.Cut(lines.Text(), " ")
		switch name {
		case metricFailures, metricCheckpoints, metricFailedCheckpoints, metricStarted:
			number, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return nil, fmt.Errorf("read what Loki says about %s: %w", name, err)
			}
			says[name] = uint64(number)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("read whether Loki can write: %w", err)
	}
	return says, nil
}
