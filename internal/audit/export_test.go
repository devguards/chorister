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
	"testing"
	"time"
)

// SetLokiTimeout changes how long a push may take, for one test.
func SetLokiTimeout(t *testing.T, d time.Duration) {
	old := lokiTimeout
	lokiTimeout = d
	t.Cleanup(func() { lokiTimeout = old })
}

// SetMaxPending changes how many bytes of events may wait for a first Loki, for one test.
func SetMaxPending(t *testing.T, n int) {
	old := maxPending
	maxPending = n
	t.Cleanup(func() { maxPending = old })
}

// Waiting is how many calls of Log have no answer yet.
func (l *ChainLogger) Waiting() int {
	l.waitingMu.Lock()
	defer l.waitingMu.Unlock()
	return len(l.waiting)
}
