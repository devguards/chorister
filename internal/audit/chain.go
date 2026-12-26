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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

const (
	headNamespace = "cho-system"
	// HeadName is the ConfigMap with the end of the chain.
	HeadName = "chorister-audit-head"
	headKey  = "head"

	// retryPause is the time between attempts to find a first Loki, so that a
	// missing one doesn't slow every reconciliation down to its timeout.
	retryPause = 30 * time.Second

	// maxRecent is how many event IDs are remembered to recognise a retry. A
	// retry comes soon after the first try, but other events get in between.
	maxRecent = 256
)

// maxPending limits the lines that wait for a first Loki. They are saved with
// every event, and a ConfigMap holds 1 MiB at most, in which each quotation mark takes two
// bytes. A variable for the tests.
var maxPending = 256 << 10

// chained is the form in which an event is written. The line ends in a hash over
// everything before it, and Prev is the hash of the event before.
type chained struct {
	Event
	Chain string `json:"chain"` // UID of the cluster that wrote it
	Seq   uint64 `json:"seq"`   // 1, 2, 3, ...
	// An event with several lines says in each which one it is and how many there are, and from
	// the second on the number of the first. See parts.go.
	Part  int    `json:"part,omitempty"`
	Parts int    `json:"parts,omitempty"`
	First uint64 `json:"first,omitempty"`
	Prev  string `json:"prev"`
}

// Head is what the cluster remembers about its audit log, apart from the log.
type Head struct {
	Chain string    `json:"chain"`
	Seq   uint64    `json:"seq"`
	Hash  string    `json:"hash"`
	Time  time.Time `json:"time"` // when the last event was added
	// Checked is when Loki last took a line, be it an event or a test.
	Checked time.Time `json:"checked,omitzero"`
	// Began is when event 1 was added. Events without a hash can only be older.
	Began time.Time `json:"began"`
	// RecentIDs are the IDs of the newest events, oldest first.
	RecentIDs []string `json:"recentIDs,omitempty"`
	// Pending are the newest lines, the ones Loki has not confirmed yet.
	Pending []string `json:"pending,omitempty"`
	// Unfinished is the event that has more lines than are in the chain so far.
	Unfinished *Unfinished `json:"unfinished,omitempty"`
	// Delivered is true once Loki has taken an event. From then on an event that
	// can't be delivered is an error.
	Delivered bool `json:"delivered,omitempty"`
	// StdoutOnly is the last event that was dropped from Pending because no Loki
	// came up in time. It and those before it are in the controller's output only.
	StdoutOnly uint64 `json:"stdoutOnly,omitempty"`
	// Loki is where the last event was delivered, without a login that the address may have.
	Loki string `json:"loki,omitempty"`
	// Disk is what is known about the disk of Loki.
	Disk Disk `json:"disk,omitzero"`
	// Without is since when events are discarded, see discard. It is zero while they aren't.
	Without time.Time `json:"without,omitzero"`
	// Applications are those that have no end in the log yet, see CheckApplications. Seal
	// shows that chorister wrote this.
	Applications []Application `json:"applications,omitempty"`
	Seal         string        `json:"seal,omitempty"`
	// forged says that the seal didn't fit when this was read. It stays so until it is on record.
	forged bool
}

// ChainLogger numbers the events and ties each to the one before by hash, so
// that an event that is changed or removed in Loki leaves a visible break.
//
// It keeps the end of the chain in a ConfigMap and saves an event there before
// it sends it. If it stops in between, the next event sends the same line again
// first: an event may arrive twice, but never leaves a gap.
type ChainLogger struct {
	client client.Client
	// locate returns the URL of Loki.
	locate func(context.Context) (string, error)
	// stdout takes the events while no Loki has taken one yet. Without it, a
	// missing Loki is an error from the start.
	stdout io.Writer
	// none discards the events, where that is allowed.
	none bool
	// room is an error if the Loki at this address has too little of it. Without it nobody looks.
	room func(ctx context.Context, lokiURL string) error

	mu      sync.Mutex
	nextTry time.Time
	hangs   atomic.Pointer[hang]

	// The outcome of the last contact with Loki, see Check.
	state     State
	stateErr  error
	checkedAt time.Time
	seen      seen
}

// hang is an attempt that Loki left without an answer.
type hang struct {
	err   error
	until time.Time // until then nobody else tries
}

// hanging returns the error of a hang that is still fresh. The controllers write one after
// the other. If each waited for its own timeout, the queue would be minutes long, and
// closing a path would wait in it behind objects that only want to tell the log something.
func (l *ChainLogger) hanging() error {
	if h := l.hangs.Load(); h != nil && time.Now().Before(h.until) {
		return h.err
	}
	return nil
}

// NewChainLogger creates a ChainLogger that writes to sink. The client must not
// read from a cache: an outdated end of the chain would fork it.
func NewChainLogger(c client.Client, sink *LokiLogger) *ChainLogger {
	return &ChainLogger{client: c, locate: func(context.Context) (string, error) { return sink.Endpoint(), nil }}
}

// NewAutoLogger creates a ChainLogger that looks for Loki at every event: at
// lokiURL, or if that is empty, where the ChoCluster runs it.
//
// chorister itself has to deploy Loki, so there is a time without one. Until
// Loki has taken a first event, events go to stdout and are kept to be delivered
// later. After that an event that can't be delivered is an error, also after a
// restart.
func NewAutoLogger(c client.Client, lokiURL string, stdout io.Writer) *ChainLogger {
	l := &ChainLogger{client: c, stdout: stdout}
	l.locate = func(ctx context.Context) (string, error) {
		if lokiURL != "" {
			return lokiURL, nil
		}
		clusters := &choristerv1alpha1.ChoClusterList{}
		if err := c.List(ctx, clusters); err != nil {
			return "", fmt.Errorf("look for Loki: %w", err)
		}
		for i := range clusters.Items {
			if url := ClusterLokiURL(&clusters.Items[i]); url != "" {
				return url, nil
			}
		}
		return "", errors.New("no ChoCluster runs Loki: turn its observability on, or set --loki-url or --audit-sink=none")
	}
	return l
}

// Check says where an event would end up now. It also delivers events that are
// still waiting, so it has to be called now and then: there can be hours between
// two events. The answer of an earlier event or check is good for maxAge.
func (l *ChainLogger) Check(ctx context.Context, maxAge time.Duration) (State, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state == "" || time.Since(l.checkedAt) > maxAge {
		_ = l.run(ctx, nil) // remembered in stateErr
	}
	return l.state, l.stateErr
}

// Log adds the event to the chain and returns when Loki, or stdout as long as
// that is allowed, has it. An event with the ID of a recent one is a retry of
// it, and is not added again.
//
// While Loki hangs, most calls return the error of the last attempt at once. The caller
// tries again later, as after any error.
func (l *ChainLogger) Log(ctx context.Context, event Event) error {
	if err := l.hanging(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.hanging(); err != nil { // found out while this one waited
		return err
	}
	return l.run(ctx, &event)
}

// run calls log and remembers how it went.
func (l *ChainLogger) run(ctx context.Context, event *Event) error {
	// The error is kept here because RetryOnConflict returns nil for a timeout: it
	// takes any context.DeadlineExceeded for the end of its own waiting.
	var err error
	var start time.Time
	written := write(event)
	for more := true; more && err == nil; { // An event with many lines takes several rounds.
		start = time.Now()
		if h := l.hangs.Load(); h != nil {
			l.hangs.Store(&hang{h.err, start.Add(2 * lokiTimeout)}) // nobody has to wait for this attempt
		}
		_ = retry.RetryOnConflict(retry.DefaultBackoff, func() error {
			more, err = l.log(ctx, written)
			return err
		})
	}
	if err != nil {
		l.setState(StateUnavailable, err)
	}
	if err != nil && time.Since(start) >= lokiTimeout {
		l.hangs.Store(&hang{err, time.Now().Add(3 * lokiTimeout)})
	} else {
		l.hangs.Store(nil)
	}
	return err
}

func (l *ChainLogger) setState(state State, reason error) {
	l.state, l.stateErr, l.checkedAt = state, reason, time.Now()
}

// log adds the event, if there is a new one, and delivers what is waiting. If
// nothing is, it sends a test line, to find out whether Loki still takes any. more says that the
// event has more lines, which another call adds.
func (l *ChainLogger) log(ctx context.Context, event *written) (more bool, err error) {
	cm, head, err := l.load(ctx)
	if err != nil {
		return false, err
	}
	if l.none {
		return false, l.discard(ctx, cm, head, event)
	}
	mayWait := l.stdout != nil && !head.Delivered && !head.forged
	// Asked once, so that all of this is about one Loki, also if it moves meanwhile.
	address := sync.OnceValues(func() (string, error) { return l.locate(ctx) })
	var events []Event
	if !mayWait {
		if events, err = l.moved(ctx, head, address); err != nil {
			return false, err
		}
	}
	if !mayWait && len(head.Pending) > 0 {
		if err := l.deliver(ctx, cm, head, address, LokiJob, head.Pending); err != nil {
			return false, err
		}
		head.Pending = nil
	}
	isLast := event != nil && (head.begun(event) || head.isNew(event.event) && head.end(event.event))
	if isLast {
		events = append(events, *event.event)
	}
	if events, err = l.withGaps(ctx, head, events); err != nil {
		return false, err
	}
	if len(events) > 0 {
		var last *written
		if isLast {
			last = event
		}
		if more, err = l.extend(ctx, cm, head, events, last, mayWait); err != nil {
			return false, err
		}
	}
	if mayWait && time.Now().Before(l.nextTry) {
		l.state = StateStdout
		return more, nil
	}
	if len(head.Pending) > 0 {
		err = l.deliver(ctx, cm, head, address, LokiJob, head.Pending)
	} else {
		err = l.deliver(ctx, cm, head, address, lokiCheckJob, []string{"chorister checks whether Loki takes lines"})
	}
	if err != nil && mayWait {
		l.nextTry = time.Now().Add(retryPause)
		if l.state != StateStdout {
			logf.FromContext(ctx).Info("Audit events go to stdout only, no Loki has taken one yet", "reason", err.Error())
		}
		l.setState(StateStdout, err)
		return more, nil
	}
	if err != nil {
		return false, err
	}
	if cm.ResourceVersion == "" {
		// Only an event may start a chain. An empty one in place of a chain whose
		// end was deleted would hide that.
		l.setState(StateLoki, head.Disk.unsaid())
		return more, nil
	}
	head.Pending, head.Delivered, head.Checked = nil, true, time.Now().UTC()
	if url, err := address(); err == nil {
		head.Loki = withoutLogin(url)
	}
	err = l.save(ctx, cm, head)
	if err != nil && event == nil {
		return false, err // the next event could not be saved either
	}
	if err != nil {
		// Loki has the event. The next one will send it again, which is harmless.
		logf.FromContext(ctx).Info("Could not mark audit event as delivered", "error", err.Error())
	}
	l.setState(StateLoki, head.Disk.unsaid())
	return more, nil
}

// extend adds the events to the chain, saves it, and writes them to stdout if that is where they go
// for now. last is the last of them if it can have lines in the chain already. more says that it
// has some left.
func (l *ChainLogger) extend(ctx context.Context, cm *corev1.ConfigMap, head *Head, events []Event, last *written, mayWait bool) (more bool, err error) {
	var lines []string
	for i := range events {
		next := last
		if last == nil || i < len(events)-1 {
			next = write(&events[i])
		}
		added, err := head.add(next)
		if err != nil {
			return false, err
		}
		lines = append(lines, added...)
	}
	if mayWait { // else Loki has to take every line, so none may be given up
		head.trim()
	}
	if err := l.save(ctx, cm, head); err != nil {
		return false, err
	}
	if mayWait {
		if _, err := fmt.Fprintln(l.stdout, strings.Join(lines, "\n")); err != nil {
			return false, fmt.Errorf("write audit event to stdout: %w", err)
		}
	}
	return head.begun(last), nil
}

// trim drops the oldest pending lines if they take up too much room.
func (h *Head) trim() {
	size := 0
	for i, line := range slices.Backward(h.Pending) {
		if size += len(line); size > maxPending {
			h.Pending = h.Pending[i+1:]
			h.StdoutOnly = h.Seq - uint64(len(h.Pending))
			return
		}
	}
}

func (h *Head) pendingSize() (size int) {
	for _, line := range h.Pending {
		size += len(line)
	}
	return size
}

// isNew says that the event isn't a retry of a recent one.
func (h *Head) isNew(event *Event) bool {
	return event.ID == "" || !slices.Contains(h.RecentIDs, event.ID)
}

const (
	hashField = `,"hash":"`
	hashEnd   = `"}`
)

// seal adds the hash of a JSON object to it as its last field.
func seal(body []byte) (line, hash string) {
	sum := sha256.Sum256(body)
	hash = hex.EncodeToString(sum[:])
	return string(body[:len(body)-1]) + hashField + hash + hashEnd, hash
}

// unseal undoes seal. ok is false if the text and its hash don't belong together.
func unseal(line string) (hash string, ok bool) {
	at := strings.LastIndex(line, hashField)
	if at < 0 {
		return "", false
	}
	sealed, hash := seal([]byte(line[:at] + "}"))
	return hash, sealed == line
}

// ReadHead returns the end of the audit chain, or nil if there is none. While events are
// discarded from the start, there is none.
func ReadHead(ctx context.Context, c client.Reader) (*Head, error) {
	cm := &corev1.ConfigMap{}
	err := c.Get(ctx, types.NamespacedName{Namespace: headNamespace, Name: HeadName}, cm)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read end of audit chain: %w", err)
	}
	head, err := parseHead(cm)
	if err != nil {
		return nil, err
	}
	if head.Seq == 0 {
		return nil, nil
	}
	head.Applications, head.Seal = nil, "" // Only for CheckApplications. Evidence has the rest.
	return head, nil
}

func parseHead(cm *corev1.ConfigMap) (*Head, error) {
	head := &Head{}
	if err := json.Unmarshal([]byte(cm.Data[headKey]), head); err != nil {
		return nil, fmt.Errorf("ConfigMap %s/%s holds the end of the audit chain and is damaged: %w", headNamespace, HeadName, err)
	}
	head.forged = !vouch.Good(head.Seal, head.sealParts())
	if head.Chain != "" && head.Seq == 0 && !head.Without.IsZero() && !head.forged {
		return head, nil // No event yet, because they are discarded.
	}
	// Else it is created with event 1. An emptied one must not pass for a new chain.
	if head.Chain == "" || head.Seq == 0 || head.Hash == "" || head.Began.IsZero() {
		return nil, fmt.Errorf("ConfigMap %s/%s holds the end of the audit chain and is damaged: it is incomplete", headNamespace, HeadName)
	}
	return head, nil
}

// load returns the end of the chain and the ConfigMap it is kept in. A new
// cluster gets an empty one that is not stored yet.
func (l *ChainLogger) load(ctx context.Context) (*corev1.ConfigMap, *Head, error) {
	cm := &corev1.ConfigMap{}
	err := l.client.Get(ctx, types.NamespacedName{Namespace: headNamespace, Name: HeadName}, cm)
	if err == nil {
		head, err := parseHead(cm)
		return cm, head, err
	}
	if !apierrors.IsNotFound(err) {
		return nil, nil, fmt.Errorf("read end of audit chain: %w", err)
	}

	// The UID of kube-system identifies a cluster. A cluster that lost its head
	// writes a second event 1 under the same UID, which shows as a conflict.
	system := &corev1.Namespace{}
	if err := l.client.Get(ctx, types.NamespacedName{Name: metav1.NamespaceSystem}, system); err != nil {
		return nil, nil, fmt.Errorf("identify cluster for audit log: %w", err)
	}
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: headNamespace, Name: HeadName}},
		&Head{Chain: string(system.UID)}, nil
}

func (l *ChainLogger) save(ctx context.Context, cm *corev1.ConfigMap, head *Head) error {
	if !head.forged {
		head.Seal = vouch.Seal(head.sealParts())
	}
	data, err := json.Marshal(head)
	if err != nil {
		return fmt.Errorf("marshal end of audit chain: %w", err)
	}
	cm.Data = map[string]string{headKey: string(data)}
	if cm.ResourceVersion != "" {
		return l.client.Update(ctx, cm)
	}

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: headNamespace}}
	if err := l.client.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create Namespace %s: %w", headNamespace, err)
	}
	err = l.client.Create(ctx, cm)
	if apierrors.IsAlreadyExists(err) { // someone else was first: start over from theirs
		return apierrors.NewConflict(corev1.Resource("configmaps"), HeadName, err)
	}
	return err
}
