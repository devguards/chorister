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

	headObject = "ConfigMap " + headNamespace + "/" + HeadName

	// retryPause is the time between attempts to find a first Loki, so that a
	// missing one doesn't slow every reconciliation down to its timeout.
	retryPause = 30 * time.Second

	// maxRecent is how many event IDs are remembered to recognise a retry. A
	// retry comes soon after the first try, but other events get in between.
	maxRecent = 256

	// maxTogether is how many events go into the log at once. If that fails, all of them are tried again, and
	// others come in between, so it is well below maxRecent.
	maxTogether = maxRecent / 4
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
	// Saved counts how often this was saved, so that of two with the same last event it is known which one is newer.
	Saved uint64 `json:"saved,omitempty"`
	// forged says that the seal didn't fit when this was read. It stays so until it is on record.
	forged bool
	// lost says what somebody did to the end in the cluster, if this is the one from memory instead.
	lost map[string]string
}

// ChainLogger numbers the events and ties each to the one before by hash, so
// that an event that is changed or removed in Loki leaves a visible break.
//
// It keeps the end of the chain in a ConfigMap and saves an event there before
// it sends it. If it stops in between, the next event sends the same line again
// first: an event may arrive twice, but never leaves a gap.
//
// Events that wait at the same time go there together, in the order in which they came: what an event
// costs is the way to the API server and to Loki and back, several times, and not its length.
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
	// pod is the address of the pod that is this Loki, see loki.
	pod func(ctx context.Context, lokiURL string) (string, error)

	// waiting are the calls of LogAll without an answer, oldest first. Only the owner of mu gives one, to
	// itself and to others. Each of them waits for mu, so one of them is always there to go on.
	waiting   []*waiter
	waitingMu sync.Mutex

	mu      sync.Mutex
	nextTry time.Time
	hangs   atomic.Pointer[hang]
	// last is the end of the chain as it was in the ConfigMap when this process last read or saved it, if it had a good seal.
	last string

	// The outcome of the last contact with Loki, see Check.
	state     State
	stateErr  error
	checkedAt time.Time
	seen      seen
}

// waiter is somebody who can't go on until its events are in the log.
type waiter struct {
	ctx    context.Context
	events []*written // those that aren't there yet, in their order
	done   bool
	err    error
	// What the round that is under way does for it. That counts only once the round is through.
	added   int   // how many of its events are in the chain
	refused error // why the one after them can't be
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
	return l.LogAll(ctx, event)
}

// LogAll is Log for several events, which get into the chain in this order. After an error the first ones can be
// there, and the caller tries all of them again.
func (l *ChainLogger) LogAll(ctx context.Context, events ...Event) error {
	if len(events) == 0 {
		return nil
	}
	if err := l.hanging(); err != nil {
		return err
	}
	w := newWaiter(ctx, events...)
	l.waitingMu.Lock()
	l.waiting = append(l.waiting, w)
	l.waitingMu.Unlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	for !w.done { // Otherwise somebody before this one took its events along.
		if err := l.hanging(); err != nil { // found out while this one waited
			w.done, w.err = true, err
		}
		if all := l.stillWaiting(); !w.done {
			_ = l.run(ctx, all) // Each has its own error.
		}
	}
	l.stillWaiting() // Those with an answer needn't be in the list any more.
	return w.err
}

func newWaiter(ctx context.Context, events ...Event) *waiter {
	w := &waiter{ctx: ctx}
	for i := range events {
		w.events = append(w.events, write(&events[i]))
	}
	return w
}

// stillWaiting returns those without an answer. Whoever gave up waiting gets one here.
func (l *ChainLogger) stillWaiting() []*waiter {
	l.waitingMu.Lock()
	defer l.waitingMu.Unlock()
	l.waiting = slices.DeleteFunc(l.waiting, func(w *waiter) bool {
		if err := w.ctx.Err(); err != nil && !w.done {
			w.done, w.err = true, err
		}
		return w.done
	})
	return slices.Clone(l.waiting)
}

// logNow is Log for the owner of mu.
func (l *ChainLogger) logNow(ctx context.Context, event Event) error {
	w := newWaiter(ctx, event)
	for !w.done && ctx.Err() == nil {
		_ = l.run(ctx, []*waiter{w})
	}
	if !w.done {
		return ctx.Err()
	}
	return w.err
}

// run does one round of log, remembers how it went, and answers those whose events are in the log now. After an error
// it answers all of them: none of their events may count as written. An event with many lines takes several rounds.
func (l *ChainLogger) run(ctx context.Context, all []*waiter) error {
	// The error is kept here because RetryOnConflict returns nil for a timeout: it
	// takes any context.DeadlineExceeded for the end of its own waiting.
	var err error
	start := time.Now()
	if h := l.hangs.Load(); h != nil {
		l.hangs.Store(&hang{h.err, start.Add(2 * lokiTimeout)}) // nobody has to wait for this attempt
	}
	_ = retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		for _, w := range all {
			w.added, w.refused = 0, nil
		}
		err = l.log(ctx, all)
		return err
	})
	if err != nil {
		l.setState(StateUnavailable, err)
	}
	if err != nil && time.Since(start) >= lokiTimeout {
		l.hangs.Store(&hang{err, time.Now().Add(3 * lokiTimeout)})
	} else {
		l.hangs.Store(nil)
	}
	for _, w := range all {
		switch {
		case err == nil:
			w.events = w.events[w.added:]
			w.done, w.err = len(w.events) == 0 || w.refused != nil, w.refused
		case ctx.Err() == nil:
			w.done, w.err = true, err
		} // Otherwise only the one that did the work gave up. The others go on without it.
	}
	return err
}

func (l *ChainLogger) setState(state State, reason error) {
	l.state, l.stateErr, l.checkedAt = state, reason, time.Now()
}

// log adds the events that are new, as many as go at once, and delivers what is waiting. If
// nothing is, it sends a test line, to find out whether Loki still takes any.
func (l *ChainLogger) log(ctx context.Context, all []*waiter) error {
	cm, head, err := l.load(ctx)
	if err != nil {
		return err
	}
	if l.none {
		return l.discard(ctx, cm, head, all)
	}
	mayWait := l.stdout != nil && !head.Delivered && !head.forged
	// Asked once, so that all of this is about one Loki, also if it moves meanwhile.
	address := sync.OnceValues(func() (string, error) { return l.locate(ctx) })
	var events []Event
	if !mayWait {
		if events, err = l.moved(ctx, head, address); err != nil {
			return err
		}
	}
	if !mayWait && len(head.Pending) > 0 {
		if err := l.deliver(ctx, cm, head, address, LokiJob, head.Pending); err != nil {
			return err
		}
		head.Pending = nil
	}
	if events, err = l.withGaps(ctx, head, events, len(all) > 0); err != nil {
		return err
	}
	if err := l.extend(ctx, cm, head, events, all, mayWait); err != nil {
		return err
	}
	if mayWait && time.Now().Before(l.nextTry) {
		l.state = StateStdout
		return nil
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
		return nil
	}
	if err != nil {
		return err
	}
	if cm.ResourceVersion == "" {
		// Only an event may start a chain. An empty one in place of a chain whose
		// end was deleted would hide that.
		l.setState(StateLoki, head.Disk.unsaid())
		return nil
	}
	head.Pending, head.Delivered, head.Checked = nil, true, time.Now().UTC()
	if url, err := address(); err == nil {
		head.Loki = withoutLogin(url)
	}
	err = l.save(ctx, cm, head)
	if err != nil && len(all) == 0 {
		return err // the next event could not be saved either
	}
	if err != nil {
		// Loki has the events. The next one will send them again, which is harmless.
		logf.FromContext(ctx).Info("Could not mark audit events as delivered", "error", err.Error())
	}
	l.setState(StateLoki, head.Disk.unsaid())
	return nil
}

// extend adds to the chain first the events about the log itself and then those of all that wait, until there are
// enough for once. It saves the chain, and writes the events to stdout if that is where they go for now.
func (l *ChainLogger) extend(ctx context.Context, cm *corev1.ConfigMap, head *Head, first []Event, all []*waiter, mayWait bool) error {
	var lines []string
	size := 0
	add := func(next *written) error {
		added, err := head.add(next, size)
		for _, line := range added {
			size += len(line)
		}
		lines = append(lines, added...)
		return err
	}
	for i := range first {
		if err := add(write(&first[i])); err != nil {
			return err
		}
	}
	for _, w := range all { // First, because the new ones push old IDs out of what is remembered.
		for w.added < len(w.events) && !head.isNew(w.events[w.added].event) {
			w.added++
		}
	}
	events := 0
	for _, w := range all {
		for w.added < len(w.events) && size < maxBatchLen && events < maxTogether {
			next := w.events[w.added]
			begun := head.begun(next)
			if begun || head.isNew(next.event) && head.has(next.event) {
				if w.refused = add(next); w.refused != nil {
					break // Its fault, and not that of the others. Nothing may be left of it: they are saved with the same head.
				}
				if !begun {
					head.end(next.event)
				}
				events++
			}
			if head.begun(next) {
				break // The next round goes on with it.
			}
			w.added++
		}
	}
	if len(lines) == 0 {
		return nil
	}
	if mayWait { // else Loki has to take every line, so none may be given up
		head.trim()
	}
	if err := l.save(ctx, cm, head); err != nil {
		return err
	}
	if mayWait {
		if _, err := fmt.Fprintln(l.stdout, strings.Join(lines, "\n")); err != nil {
			return fmt.Errorf("write audit event to stdout: %w", err)
		}
	}
	return nil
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

// Proven says whether the end of the log has the seal of chorister.
func (h *Head) Proven() bool { return !h.forged }

func parseHead(cm *corev1.ConfigMap) (*Head, error) {
	head := &Head{}
	if err := json.Unmarshal([]byte(cm.Data[headKey]), head); err != nil {
		return nil, fmt.Errorf("ConfigMap %s/%s holds the end of the audit chain and is damaged: %w", headNamespace, HeadName, err)
	}
	head.forged = !head.isSealed()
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
		if last := l.lastHead(); last != nil {
			if why := head.whyNot(last, err); why != "" {
				last.lost = map[string]string{"changed": headObject + " " + why}
				return cm, last, nil
			}
		}
		if err != nil {
			return cm, head, err
		}
		if !head.forged {
			l.last = cm.Data[headKey]
		}
		return cm, head, nil
	}
	if !apierrors.IsNotFound(err) {
		return nil, nil, fmt.Errorf("read end of audit chain: %w", err)
	}
	if last := l.lastHead(); last != nil {
		last.lost = map[string]string{"changed": headObject + " was deleted"}
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: headNamespace, Name: HeadName}}, last, nil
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

// whyNot says why the end in the cluster doesn't count beside last, the good one from memory, or nothing if it does. damaged is the error
// from reading it. Another chorister that led meanwhile has put its own seal there, and counted on from this one.
func (h *Head) whyNot(last *Head, damaged error) string {
	switch {
	case damaged != nil:
		return "was emptied or damaged"
	case h.forged: // What it says may be anything, so nothing of it is repeated here.
		return "was changed, and not by chorister, as its seal doesn't fit"
	case h.Chain != last.Chain:
		return "was replaced by the one of another cluster"
	// If chorister had begun again after the end was lost, one from before can have a higher number, and a good seal too.
	case h.Began.Before(last.Began):
		return fmt.Sprintf("was replaced by an old copy, which ends at event %d of the log before the one that began at %s", h.Seq, last.Began.UTC().Format(time.RFC3339))
	case h.Seq < last.Seq || h.Seq == last.Seq && (h.Hash != last.Hash || h.Saved < last.Saved):
		return fmt.Sprintf("was replaced by one that ends at event %d, such as an old copy", h.Seq)
	}
	return ""
}

// lastHead returns the end of the chain from memory, or nil. Only the leader writes the log, and a controller that isn't the leader
// any more ends. So nobody has added anything after this one if the cluster has an older one or none, and going on from there
// leaves no second event with the same number.
func (l *ChainLogger) lastHead() *Head {
	if l.last == "" {
		return nil
	}
	head, err := parseHead(&corev1.ConfigMap{Data: map[string]string{headKey: l.last}})
	if err != nil || head.forged {
		return nil
	}
	return head
}

// aboutLoss makes the event that says that this end of the chain is from memory, and why. Who took the one in the cluster away
// is in an event about the ChoCluster, because this only sees that it isn't there.
func (h *Head) aboutLoss() []Event {
	if h.lost == nil {
		return nil
	}
	h.lost["changed"] += fmt.Sprintf(". chorister had the end in memory, so the log goes on after event %d, and nothing of it is missing", h.Seq)
	return []Event{aboutLog(ActionLogEndPutBack, h.lost)}
}

func (l *ChainLogger) save(ctx context.Context, cm *corev1.ConfigMap, head *Head) error {
	err := l.write(ctx, cm, head)
	if err == nil && !head.forged {
		l.last = cm.Data[headKey]
	}
	return err
}

func (l *ChainLogger) write(ctx context.Context, cm *corev1.ConfigMap, head *Head) error {
	head.Saved++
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
