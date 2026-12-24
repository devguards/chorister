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
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	headNamespace = "cho-system"
	headName      = "chorister-audit-head"
	headKey       = "head"

	// Loki refuses lines above 256KB by default. One refused event would block
	// all later ones, so what goes into an event is cut well below that.
	maxFieldLen = 8 << 10
	maxLineLen  = 64 << 10
)

// chained is the form in which an event is written. The line ends in a hash over
// everything before it, and Prev is the hash of the event before.
type chained struct {
	Event
	Chain string `json:"chain"` // UID of the cluster that wrote it
	Seq   uint64 `json:"seq"`   // 1, 2, 3, ...
	Prev  string `json:"prev"`
}

// Head is what the cluster remembers about its audit log, apart from the log.
type Head struct {
	Chain string    `json:"chain"`
	Seq   uint64    `json:"seq"`
	Hash  string    `json:"hash"`
	Time  time.Time `json:"time"` // when the last event was added
	// Began is when event 1 was added. Events without a hash can only be older.
	Began  time.Time `json:"began"`
	LastID string    `json:"lastID,omitempty"`
	// Pending are the newest lines, the ones Loki has not confirmed yet.
	Pending []string `json:"pending,omitempty"`
}

// ChainLogger numbers the events and ties each to the one before by hash, so
// that an event that is changed or removed in Loki leaves a visible break.
//
// It keeps the end of the chain in a ConfigMap and saves an event there before
// it sends it. If it stops in between, the next event sends the same line again
// first: an event may arrive twice, but never leaves a gap.
type ChainLogger struct {
	client client.Client
	sink   *LokiLogger
	mu     sync.Mutex
}

// NewChainLogger creates a ChainLogger that writes to sink. The client must not
// read from a cache: an outdated end of the chain would fork it.
func NewChainLogger(c client.Client, sink *LokiLogger) *ChainLogger {
	return &ChainLogger{client: c, sink: sink}
}

// Log adds the event to the chain and returns when Loki has it. An event that
// has the same ID as the one before is a retry of it, and is not added again.
func (l *ChainLogger) Log(ctx context.Context, event Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error { return l.log(ctx, event) })
}

func (l *ChainLogger) log(ctx context.Context, event Event) error {
	cm, head, err := l.load(ctx)
	if err != nil {
		return err
	}
	if len(head.Pending) > 0 {
		if err := l.sink.send(ctx, head.Pending); err != nil {
			return err
		}
		head.Pending = nil
	}
	if event.ID == "" || event.ID != head.LastID {
		line, err := head.add(event)
		if err != nil {
			return err
		}
		if err := l.save(ctx, cm, head); err != nil {
			return err
		}
		if err := l.sink.send(ctx, []string{line}); err != nil {
			return err
		}
		head.Pending = nil
	}
	if err := l.save(ctx, cm, head); err != nil {
		// Loki has the event. The next one will send it again, which is harmless.
		logf.FromContext(ctx).Info("Could not mark audit event as delivered", "error", err.Error())
	}
	return nil
}

// add seals the event as the next in the chain and returns its line.
func (h *Head) add(event Event) (string, error) {
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}
	e := chained{Event: shorten(event), Chain: h.Chain, Seq: h.Seq + 1, Prev: h.Hash}
	body, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("marshal audit event: %w", err)
	}
	if len(body) > maxLineLen {
		e.Details = map[string]string{"omitted": fmt.Sprintf("the details were too long for the audit log (%d bytes)", len(body))}
		if body, err = json.Marshal(e); err != nil {
			return "", fmt.Errorf("marshal audit event: %w", err)
		}
	}
	line, hash := seal(body)
	if h.Seq == 0 {
		h.Began = time.Now().UTC()
	}
	h.Seq, h.Hash, h.Time, h.LastID = e.Seq, hash, time.Now().UTC(), event.ID
	h.Pending = append(h.Pending, line)
	return line, nil
}

// shorten cuts the texts of an event to a length Loki accepts, and says so.
func shorten(event Event) Event {
	cut := func(s string) string {
		if len(s) <= maxFieldLen {
			return s
		}
		end := maxFieldLen
		for end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		return fmt.Sprintf("%s [cut, was %d bytes]", s[:end], len(s))
	}
	event.Actor, event.Action, event.Resource = cut(event.Actor), cut(event.Action), cut(event.Resource)
	event.Namespace, event.Application = cut(event.Namespace), cut(event.Application)
	event.Domain, event.Result = cut(event.Domain), cut(event.Result)
	if event.Details != nil {
		details := make(map[string]string, len(event.Details))
		for k, v := range event.Details {
			details[k] = cut(v)
		}
		event.Details = details
	}
	return event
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

// ReadHead returns the end of the audit chain, or nil if there is none.
func ReadHead(ctx context.Context, c client.Reader) (*Head, error) {
	cm := &corev1.ConfigMap{}
	err := c.Get(ctx, types.NamespacedName{Namespace: headNamespace, Name: headName}, cm)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read end of audit chain: %w", err)
	}
	return parseHead(cm)
}

func parseHead(cm *corev1.ConfigMap) (*Head, error) {
	head := &Head{}
	if err := json.Unmarshal([]byte(cm.Data[headKey]), head); err != nil {
		return nil, fmt.Errorf("ConfigMap %s/%s holds the end of the audit chain and is damaged: %w", headNamespace, headName, err)
	}
	// It is created with event 1. An emptied one must not pass for a new chain.
	if head.Chain == "" || head.Seq == 0 || head.Hash == "" || head.Began.IsZero() {
		return nil, fmt.Errorf("ConfigMap %s/%s holds the end of the audit chain and is damaged: it is incomplete", headNamespace, headName)
	}
	return head, nil
}

// load returns the end of the chain and the ConfigMap it is kept in. A new
// cluster gets an empty one that is not stored yet.
func (l *ChainLogger) load(ctx context.Context) (*corev1.ConfigMap, *Head, error) {
	cm := &corev1.ConfigMap{}
	err := l.client.Get(ctx, types.NamespacedName{Namespace: headNamespace, Name: headName}, cm)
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
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: headNamespace, Name: headName}},
		&Head{Chain: string(system.UID)}, nil
}

func (l *ChainLogger) save(ctx context.Context, cm *corev1.ConfigMap, head *Head) error {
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
		return apierrors.NewConflict(corev1.Resource("configmaps"), headName, err)
	}
	return err
}
