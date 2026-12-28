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
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Whoever may change chorister's Deployment can switch the audit log off for a minute, change
// what they like, and switch it on again. So chorister discards events only in a cluster where it
// never wrote into a log, or where the ChoCluster allows it. And it remembers since when, so
// that the next log begins with that.

const (
	// ActionLogOff says from when to when events were discarded.
	ActionLogOff = "AuditLogOff"
	// ActionLogBegunAgain says that there was a log before this one, whose end is gone.
	ActionLogBegunAgain = "AuditLogBegunAgain"
	// ActionLogEndPutBack says that somebody took the end of this log out of the cluster or replaced it, and that chorister had it in
	// memory. So the log goes on, and nothing is missing.
	ActionLogEndPutBack = "AuditLogEndPutBack"

	// ActionLogMoved says that the events before are in another Loki.
	ActionLogMoved = "AuditLogMoved"

	// DetailFrom and DetailUntil are the time that an ActionLogOff is about.
	DetailFrom  = "from"
	DetailUntil = "until"
	// DetailUnproven is in an ActionLogBegunAgain if nothing shows that its time is right, and says why.
	DetailUnproven = "unproven"

	clusterKind = "ChoCluster/"

	// SinceNoticed and SinceClaimed are facts in the record of the ChoCluster about its status.auditLogSince, after somebody else had
	// written the record: that chorister only noticed then that there was no time any more, or that nobody knows who wrote the time.
	SinceNoticed = "auditLogSince=noticed"
	SinceClaimed = "auditLogSince=claimed"
)

// ClusterRecordParts are what the seal of the ChoCluster is for.
func ClusterRecordParts(cluster *choristerv1alpha1.ChoCluster) vouch.Parts {
	audited, _ := json.Marshal(cluster.Status.Audited) // plain values can't fail
	since, _ := json.Marshal(cluster.Status.AuditLogSince)
	return vouch.Parts{
		{"record of the cluster", string(cluster.UID), string(audited), string(since)},
		{monitoringRecord(&cluster.Status)},
		{}, // status.audited.objects and status.written[].next
		{}, // status.written[].labels
		{}, // status.written[].at
		{}, // status.altered[].earlier
		{}, // status.altered[].content and status.altered[].version, which chorister never writes into the ChoCluster
		{}, // status.written[].notCompared, which chorister never writes there either: with another key, the seal of all this doesn't fit
	}
}

// monitoringRecord is what the ChoCluster says about the monitoring stack, or nothing.
func monitoringRecord(status *choristerv1alpha1.ChoClusterStatus) string {
	if len(status.Written) == 0 && len(status.Altered) == 0 && status.Monitoring == nil {
		return ""
	}
	record, _ := json.Marshal(struct { // An empty list is the same as none.
		Written    []choristerv1alpha1.WrittenObject   `json:"written,omitempty"`
		Altered    []choristerv1alpha1.AlteredObject   `json:"altered,omitempty"`
		Monitoring *choristerv1alpha1.MonitoringRecord `json:"monitoring,omitempty"`
	}{status.Written, status.Altered, status.Monitoring})
	return string(record)
}

// IsClusterRecord tells whether chorister wrote what the ChoCluster has on record. A new one
// has neither a record nor a seal.
func IsClusterRecord(cluster *choristerv1alpha1.ChoCluster) bool {
	status := &cluster.Status
	isNew := status.Audited == nil && status.AuditLogSince == nil && status.Seal == "" && monitoringRecord(status) == ""
	return isNew || vouch.Good(status.Seal, ClusterRecordParts(cluster))
}

// earlierLog is what the ChoClusters say about the log.
type earlierLog struct {
	was   bool
	since string // when it began
	// unproven says why nothing shows that this is right.
	unproven string
	// allowed names the ChoCluster that lets chorister go on without it.
	allowed string
}

func (l *ChainLogger) earlier(ctx context.Context) (earlierLog, error) {
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := l.client.List(ctx, clusters); err != nil {
		return earlierLog{}, fmt.Errorf("find out whether there was an audit log: %w", err)
	}
	log := earlierLog{since: "a time that nobody knows"}
	for i := range clusters.Items {
		cluster := &clusters.Items[i]
		if since := cluster.Status.AuditLogSince; since != nil {
			log.was, log.since, log.unproven = true, stamp(since.Time), sinceUnproven(cluster)
		}
		// Whoever wrote there may have taken it out.
		log.was = log.was || !IsClusterRecord(cluster)
		if cluster.Written().WithoutAuditLog {
			log.allowed = clusterKind + cluster.Name
		}
	}
	return log, nil
}

// sinceUnproven says why nothing shows that the ChoCluster has the right status.auditLogSince, or nothing.
func sinceUnproven(cluster *choristerv1alpha1.ChoCluster) string {
	since := cluster.Status.AuditLogSince.Time
	var facts []string
	if cluster.Status.Audited != nil {
		facts = cluster.Status.Audited.Facts
	}
	switch key := vouch.Since(); {
	case key.After(since):
		return fmt.Sprintf("the ChoCluster says so, but chorister has another key for its seals since %s, so nothing shows that this is what chorister wrote there", stamp(key))
	case slices.Contains(facts, SinceNoticed):
		return "that is when chorister noticed that the record of the ChoCluster had no good seal, and this time wasn't in it. The log can have begun long before"
	case !IsClusterRecord(cluster) || slices.Contains(facts, SinceClaimed):
		return "the ChoCluster says so, but its record had no good seal, so nothing shows that this is what chorister wrote there"
	}
	return ""
}

// discard drops the events, and remembers since when that goes on. It is an error if there was
// a log, unless a ChoCluster allows it. The events about the ChoCluster itself are kept then,
// because they say who allowed it.
func (l *ChainLogger) discard(ctx context.Context, cm *corev1.ConfigMap, head *Head, all []*waiter) error {
	log, err := l.earlier(ctx)
	if err != nil {
		return err
	}
	if head.Delivered || head.forged {
		log.was, log.since = true, stamp(head.Began)
	}
	if log.was && log.allowed == "" {
		return fmt.Errorf("chorister was started with --audit-sink=none, but it writes into an audit log in this cluster since %s. "+
			"Start it with the log again, or set spec.withoutAuditLog of the ChoCluster to go on without one, which gets on record", log.since)
	}
	changed := head.Without.IsZero()
	if changed {
		head.Without = time.Now().UTC()
	}
	for _, event := range head.aboutLoss() {
		if _, err := head.add(write(&event), 0); err != nil {
			return err
		}
		changed = true
	}
	for _, w := range all {
		for ; w.added < len(w.events) && w.refused == nil; w.added++ {
			event := w.events[w.added]
			if !log.was || !strings.HasPrefix(event.event.Resource, clusterKind) || !head.isNew(event.event) || head.pendingSize() >= maxPending {
				continue
			}
			for more := true; more && w.refused == nil; more = head.begun(event) {
				_, w.refused = head.add(event, 0)
			}
			changed = true
		}
	}
	if changed {
		if err := l.save(ctx, cm, head); err != nil {
			return err
		}
	}
	l.setState(StateDisabled, nil)
	return nil
}

// moved looks into a Loki at another address than before. If that doesn't have the last event, it
// is another log, and that is an error, unless a ChoCluster allows it. Whoever may change
// chorister's Deployment could otherwise have the events of a while written to a place that
// nobody knows, or begin with an empty log for good.
func (l *ChainLogger) moved(ctx context.Context, head *Head, locate func() (string, error)) ([]Event, error) {
	address, err := locate()
	if err != nil {
		return nil, err
	}
	now, before := withoutLogin(address), head.Loki
	if before == "" || before == now {
		return nil, nil
	}
	last, since := head.Hash, head.Time // A line is never filed before its event was added.
	if len(head.Pending) > 0 {
		var first chained
		if err := json.Unmarshal([]byte(head.Pending[0]), &first); err != nil {
			return nil, fmt.Errorf("read an audit event that waits: %w", err)
		}
		last, since = first.Prev, head.Began
	}
	head.Loki = now
	if last == "" {
		return nil, nil // None was delivered yet.
	}
	loki, err := l.loki(ctx, address)
	if err != nil {
		return nil, err
	}
	found, err := loki.has(ctx, last, since)
	if err != nil {
		return nil, fmt.Errorf("find out whether the Loki at %s has the audit log: %w", now, err)
	}
	if found {
		return nil, nil
	}
	log, err := l.earlier(ctx)
	if err != nil {
		return nil, err
	}
	if log.allowed == "" {
		return nil, fmt.Errorf("the Loki at %s doesn't have the last audit event, which chorister wrote to the one at %s. "+
			"Go back to that one, or set spec.withoutAuditLog of the ChoCluster to go on without what is in it, which gets on record", now, before)
	}
	return []Event{aboutLog(ActionLogMoved, map[string]string{DetailFrom: before, "to": now})}, nil
}

func withoutLogin(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return "" // Nothing gets there either.
	}
	u.User = nil
	return strings.TrimRight(u.String(), "/")
}

// maxQuery is the longest period of one question. Loki takes time for every hour of it, also
// for an empty one: with a month it doesn't answer within lokiTimeout.
const maxQuery = 24 * time.Hour

// has tells whether Loki has the event with this hash, filed after since.
func (l *LokiLogger) has(ctx context.Context, hash string, since time.Time) (bool, error) {
	since = since.Add(-time.Hour) // The clocks can differ.
	for end := time.Now().Add(time.Hour); end.After(since); end = end.Add(-maxQuery) {
		start := end.Add(-maxQuery)
		if start.Before(since) {
			start = since
		}
		q := url.Values{"query": {fmt.Sprintf("{job=%q} |~ `%s`", LokiJob, hash)}, "limit": {"1"},
			"start": {strconv.FormatInt(start.UnixNano(), 10)}, "end": {strconv.FormatInt(end.UnixNano(), 10)}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.endpoint+"/loki/api/v1/query_range?"+q.Encode(), nil)
		if err != nil {
			return false, fmt.Errorf("create loki request: %w", err)
		}
		var answer struct {
			Data struct {
				Result []json.RawMessage `json:"result"`
			} `json:"data"`
		}
		if err := l.ask(req, &answer); err != nil {
			return false, err
		}
		if len(answer.Data.Result) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (l *LokiLogger) ask(req *http.Request, answer any) error {
	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("ask Loki: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("loki returned status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(answer); err != nil {
		return fmt.Errorf("read the answer of Loki: %w", err)
	}
	return nil
}

// aboutLog makes an event about the log itself.
func aboutLog(action string, details map[string]string) Event {
	return Event{ID: rand.Text(), Timestamp: time.Now(), Actor: "system:chorister-controller", Action: action,
		Resource: "ConfigMap/" + HeadName, Namespace: headNamespace, Result: "success", Details: details}
}

// withGaps puts before the events those that say what isn't in the log. more says that others follow.
func (l *ChainLogger) withGaps(ctx context.Context, head *Head, events []Event, more bool) ([]Event, error) {
	gaps := head.aboutLoss()
	if head.Seq == 0 && (more || !head.Without.IsZero()) {
		log, err := l.earlier(ctx)
		if err != nil {
			return nil, err
		}
		if log.was {
			details := map[string]string{"since": log.since}
			if log.unproven != "" {
				details[DetailUnproven] = log.unproven
			}
			gaps = append(gaps, aboutLog(ActionLogBegunAgain, details))
		}
	}
	if !head.Without.IsZero() {
		gaps = append(gaps, aboutLog(ActionLogOff, map[string]string{
			DetailFrom: stamp(head.Without), DetailUntil: stamp(time.Now()),
			"reason": "chorister was started with --audit-sink=none",
		}))
		head.Without = time.Time{}
	}
	return append(gaps, events...), nil
}

// Gap returns from when to when nobody recorded anything, if that is what the event says.
func (e *Event) Gap() (string, bool) {
	return fmt.Sprintf("from %s until %s", e.Details[DetailFrom], e.Details[DetailUntil]), e.Action == ActionLogOff
}
