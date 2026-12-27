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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// LokiJob is the stream label that marks chorister's audit events in Loki.
const LokiJob = "chorister-audit"

// lokiCheckJob marks the lines that only test whether Loki takes any. They are
// kept apart so that the log holds nothing but events.
const lokiCheckJob = "chorister-audit-check"

// lokiTimeout limits one push. A variable for the tests.
var lokiTimeout = 5 * time.Second

// Event represents a structured audit event.
type Event struct {
	// ID is the same when a write is repeated, so that a retry isn't recorded as
	// a second event.
	ID          string            `json:"id,omitempty"`
	Timestamp   time.Time         `json:"timestamp"`
	Actor       string            `json:"actor,omitempty"`
	Action      string            `json:"action"`
	Resource    string            `json:"resource"`
	Namespace   string            `json:"namespace,omitempty"`
	Application string            `json:"application,omitempty"`
	Domain      string            `json:"domain,omitempty"`
	Result      string            `json:"result"`
	Details     map[string]string `json:"details,omitempty"`
}

// Logger defines the interface for audit event logging.
type Logger interface {
	Log(ctx context.Context, event Event) error
}

// LogAll logs the events in order, all at once if l can do that. After an error the caller tries all of them again.
func LogAll(ctx context.Context, l Logger, events ...Event) error {
	if all, ok := l.(interface {
		LogAll(ctx context.Context, events ...Event) error
	}); ok {
		return all.LogAll(ctx, events...)
	}
	for _, event := range events {
		if err := l.Log(ctx, event); err != nil {
			return err
		}
	}
	return nil
}

// State says where audit events end up.
type State string

const (
	StateLoki   State = "Loki"
	StateStdout State = "StdoutOnly"
	// StateUnavailable means that events are refused: Loki took them before and
	// no longer does, or the end of the chain can't be saved.
	StateUnavailable State = "Unavailable"
	StateDisabled    State = "Disabled"
)

// Check returns where an event would end up now, and why if that is not Loki.
// With StateLoki it can be ErrUnsaid. The answer is at most maxAge old. A logger that can't tell is taken to be
// disabled: nothing may claim more than is known.
func Check(ctx context.Context, l Logger, maxAge time.Duration) (State, error) {
	if c, ok := l.(interface {
		Check(context.Context, time.Duration) (State, error)
	}); ok {
		return c.Check(ctx, maxAge)
	}
	return StateDisabled, nil
}

// NewLogger creates the logger for the --audit-sink flag. The client must not
// read from a cache. room is an error if the Loki at an address has too little of it. pod says which pod is the Loki at
// an address, or "" if only the name leads there. Both may be nil.
func NewLogger(sink, lokiURL string, c client.Client, room func(ctx context.Context, lokiURL string) error,
	pod func(ctx context.Context, lokiURL string) (string, error)) (Logger, error) {
	switch sink {
	case "auto":
		l := NewAutoLogger(c, lokiURL, os.Stdout)
		l.room, l.pod = room, pod
		return l, nil
	case "loki":
		if lokiURL == "" {
			return nil, errors.New("--loki-url is required when --audit-sink=loki")
		}
		l := NewChainLogger(c, NewLokiLogger(lokiURL))
		l.room, l.pod = room, pod
		return l, nil
	case "none", "noop":
		return &ChainLogger{client: c, none: true}, nil
	default:
		return nil, fmt.Errorf("unknown --audit-sink %q: use auto, loki or none", sink)
	}
}

// --- NoopLogger ---

// NoopLogger discards all audit events and says so nowhere. For tests: --audit-sink=none puts
// the time without a log on record, see silence.go.
type NoopLogger struct{}

// NewNoopLogger creates a NoopLogger.
func NewNoopLogger() *NoopLogger {
	return &NoopLogger{}
}

// Log discards the event.
func (l *NoopLogger) Log(_ context.Context, _ Event) error {
	return nil
}

// --- LokiLogger ---

// MonitoringNamespace returns where the given cluster runs its observability stack,
// or "" if that is switched off.
func MonitoringNamespace(cluster *choristerv1alpha1.ChoCluster) string {
	if obs := cluster.Written().Observability; obs != nil {
		if obs.Enabled != nil && !*obs.Enabled {
			return ""
		}
		if obs.MonitoringNamespace != "" {
			return obs.MonitoringNamespace
		}
	}
	return "cho-monitoring"
}

// ClusterLokiURL returns where the given cluster runs Loki, or "" if its
// observability stack is switched off.
func ClusterLokiURL(cluster *choristerv1alpha1.ChoCluster) string {
	namespace := MonitoringNamespace(cluster)
	if namespace == "" {
		return ""
	}
	return fmt.Sprintf("http://loki.%s.svc:3100", namespace)
}

// LokiLogger sends structured audit events to a Loki push API endpoint.
type LokiLogger struct {
	endpoint string
	client   *http.Client
}

// NewLokiLogger creates a LokiLogger targeting the given Loki base URL.
func NewLokiLogger(endpoint string) *LokiLogger {
	return &LokiLogger{
		endpoint: strings.TrimRight(endpoint, "/"),
		client:   &http.Client{Timeout: lokiTimeout},
	}
}

// loki returns what talks to the Loki at this address. To one of a ChoCluster it connects by the address of its pod: who
// may write EndpointSlices, Services or what the DNS of the cluster answers decides where the name leads.
func (l *ChainLogger) loki(ctx context.Context, lokiURL string) (*LokiLogger, error) {
	loki := NewLokiLogger(lokiURL)
	if l.pod == nil {
		return loki, nil
	}
	pod, err := l.pod(ctx, lokiURL)
	if err != nil || pod == "" {
		return loki, err
	}
	loki.client.Transport = &http.Transport{
		DisableKeepAlives: true, // Another pod can have the address later.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, pod)
		},
	}
	return loki, nil
}

// Endpoint returns the Loki base URL.
func (l *LokiLogger) Endpoint() string {
	return l.endpoint
}

type lokiPushRequest struct {
	Streams []lokiStream `json:"streams"`
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][]string        `json:"values"`
}

// Log sends the audit event to Loki synchronously.
func (l *LokiLogger) Log(ctx context.Context, event Event) error {
	eventJSON, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}

	return l.send(ctx, LokiJob, []string{string(eventJSON)})
}

// send delivers the lines in one request, stamped with the current time: Loki
// refuses old timestamps, and the event carries its own.
func (l *LokiLogger) send(ctx context.Context, job string, lines []string) error {
	now := time.Now().UnixNano()
	values := make([][]string, 0, len(lines))
	for i, line := range lines {
		values = append(values, []string{strconv.FormatInt(now+int64(i), 10), line})
	}
	// One label only: Loki limits the number of streams, so a label per
	// resource would end in refused events.
	payload := lokiPushRequest{
		Streams: []lokiStream{{Stream: map[string]string{"job": job}, Values: values}},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal loki payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.endpoint+"/loki/api/v1/push", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create loki request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("send audit event to Loki: %w", err)
	}
	defer resp.Body.Close()

	// Loki confirms with 204. A blocked tenant gets 260, which is no success.
	if resp.StatusCode != http.StatusNoContent {
		return refusedError(resp.StatusCode)
	}

	return nil
}

// refusedError is the status with which Loki, or a gateway before it, didn't take lines.
type refusedError int

func (e refusedError) Error() string { return fmt.Sprintf("loki returned status %d", int(e)) }

// sendAll delivers the lines, one after the other if they are refused together. Otherwise a gateway that takes each of
// them, and not that much at once, would hold up the log for good: they are in the chain, so no other may come before.
func (l *LokiLogger) sendAll(ctx context.Context, job string, lines []string) error {
	err := l.send(ctx, job, lines)
	var status refusedError
	if len(lines) < 2 || !errors.As(err, &status) || status < 400 || status >= 500 || status == http.StatusTooManyRequests {
		return err // More requests would not help.
	}
	for i := range lines {
		if err := l.send(ctx, job, lines[i:i+1]); err != nil {
			return err
		}
	}
	return nil
}

// --- MemoryLogger ---

// MemoryLogger stores audit events in memory. Use in tests.
type MemoryLogger struct {
	mu     sync.Mutex
	Events []Event
}

// NewMemoryLogger creates a MemoryLogger.
func NewMemoryLogger() *MemoryLogger {
	return &MemoryLogger{}
}

// Log stores the event in memory.
func (l *MemoryLogger) Log(_ context.Context, event Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Events = append(l.Events, event)
	return nil
}

// GetEvents returns a copy of all recorded events.
func (l *MemoryLogger) GetEvents() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, len(l.Events))
	copy(out, l.Events)
	return out
}

// --- FailingLogger ---

// FailingLogger always returns an error. Use in tests to verify audit failure handling.
type FailingLogger struct {
	Err error
}

// NewFailingLogger creates a FailingLogger that always returns the given error.
func NewFailingLogger(err error) *FailingLogger {
	return &FailingLogger{Err: err}
}

// Log always returns the configured error.
func (l *FailingLogger) Log(_ context.Context, _ Event) error {
	return l.Err
}
