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

package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What chorister needs for its own work, others can take from it. Nothing opens then, but it can't do
// all that it says it does. These are on record like the rules of the API server (rules.go), but not by UID
// and generation: only what a running chorister sees is.
var (
	ownRights = ruleGroup{
		condition: "OwnRightsComplete", fact: "right=", events: "OwnRights",
		good: "chorister has all rights in the cluster that it was installed with",
		bad:  `chorister's own account doesn't have all the rights that this version needs: somebody took them away, or only the image was updated. No link opens because of that. "chorister setup" gives them back: `,
	}
	webhookService = ruleGroup{
		condition: "WebhookServiceInstalled", fact: "service=", events: "WebhookService",
		good: "What the API server asks the webhooks of chorister goes to the pods of chorister",
		bad: "What the API server asks the webhooks of chorister may go elsewhere. The API server trusts only the certificate of chorister, so changes of applications, " +
			"memberships and requests are refused then. chorister puts the Service back. An EndpointSlice of somebody else it leaves, so delete that: ",
	}
)

// selfWatch is what this process saw of one of these. The checks run by themselves, on a timer or
// a watch, because the controller of the ChoCluster can be busy, and because chorister may not be
// able to write anything down for as long as something is wrong. Then it does so afterwards.
type selfWatch struct {
	mu sync.Mutex
	// asked says that a check has worked, err why the last one didn't.
	asked bool
	err   error
	// problems are those of now, met all since the last time that this went on record.
	problems, met []string
	// from is when it was first seen wrong and until when it was right again. right is when this process had
	// last seen it right before from, or zero if it never had, so that nobody knows when it began.
	from, until, right time.Time
	// clients are the programs that made the changes.
	clients []string
	// changed wakes the controller of the ChoCluster.
	changed chan event.GenericEvent
}

func newSelfWatch() selfWatch {
	return selfWatch{changed: make(chan event.GenericEvent, 1)}
}

// saw notes what a check found.
func (w *selfWatch) saw(problems []string, err error, clients ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	news := !w.asked && err == nil || (err == nil) != (w.err == nil)
	if w.err = err; err == nil {
		slices.Sort(problems)
		now := time.Now()
		switch {
		case len(problems) == 0:
			if !w.from.IsZero() && w.until.IsZero() {
				w.until = now
			}
			if w.from.IsZero() {
				w.right = now
			}
		case w.from.IsZero():
			w.from = now
			fallthrough
		default:
			w.until = time.Time{}
		}
		for _, problem := range problems {
			if !slices.Contains(w.met, problem) {
				w.met = append(w.met, problem)
			}
		}
		for _, client := range clients {
			if !slices.Contains(w.clients, client) && len(w.clients) < 10 {
				w.clients = append(w.clients, client)
			}
		}
		news = news || !slices.Equal(w.problems, problems)
		w.asked, w.problems = true, problems
	}
	if news {
		select {
		case w.changed <- event.GenericEvent{Object: &choristerv1alpha1.ChoCluster{}}:
		default: // It has yet to look anyway.
		}
	}
}

// says returns what the status has to say. The caller holds the lock.
func (w *selfWatch) says(check *ruleGroup) metav1.Condition {
	condition := metav1.Condition{Type: check.condition, Status: metav1.ConditionTrue, Reason: "Complete", Message: check.good}
	switch {
	case len(w.problems) > 0:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, "Changed", check.bad+joinMessages(w.problems)
	case w.err != nil:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked, "This could not be checked: "+stableText(w.err)
	case !w.asked:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, reasonNotChecked, "chorister has just started and hasn't checked this yet"
	}
	return condition
}

// checkSelf says in the status whether chorister has what it needs for its own work, and puts on record when it hadn't.
func (r *ChoClusterReconciler) checkSelf(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) (settling bool, err error) {
	if r.Rights != nil {
		if settling, err = r.recordSelf(ctx, cluster, &ownRights, &r.Rights.watch); err != nil {
			return false, err
		}
	}
	if r.Service != nil {
		more, err := r.recordSelf(ctx, cluster, &webhookService, &r.Service.watch)
		return settling || more, err
	}
	return settling, nil
}

// recordSelf says in the status what a check found, and puts on record from when to when something was
// wrong. The events are saved for the next deliverAudit. settling tells that it has to look again soon.
func (r *ChoClusterReconciler) recordSelf(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, check *ruleGroup, w *selfWatch) (settling bool, _ error) {
	// What the check sees meanwhile waits, so none of it is lost when this forgets what is on record.
	w.mu.Lock()
	defer w.mu.Unlock()

	before := cluster.Status.DeepCopy()
	save := func() error {
		if equality.Semantic.DeepEqual(before.Conditions, cluster.Status.Conditions) {
			return nil
		}
		return r.Status().Update(ctx, cluster)
	}
	setCondition(&cluster.Status.Conditions, w.says(check))
	if !w.asked {
		return false, save()
	}

	var facts, recorded []string
	for _, fact := range auditedFacts(cluster.Status.Audited) {
		if problem, ok := strings.CutPrefix(fact, check.fact); ok {
			recorded = append(recorded, problem)
		} else {
			facts = append(facts, fact)
		}
	}
	isNew := func(problem string) bool { return !slices.Contains(recorded, problem) }
	found := len(w.problems) > 0 && !slices.Equal(recorded, w.problems) || slices.ContainsFunc(w.met, isNew)
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	// A new version of chorister can need less than this one, which then still runs for a moment.
	if found && len(recorded) == 0 && len(w.problems) > 0 && r.settling(ctx, reader, time.Since(w.from)) {
		return true, save()
	}
	var events []audit.Event
	details := func(problems []string) map[string]string {
		all := map[string]string{actorUnknownDetail: actorNotSeenReason}
		if len(problems) > 0 {
			all["problems"] = redact.Join(problems, "; ")
		}
		if len(recorded) > 0 {
			all["previous.problems"] = redact.Join(recorded, "; ")
		}
		return all
	}
	if found {
		all := w.problems
		if slices.ContainsFunc(w.met, isNew) {
			all = w.met
		}
		d := details(all)
		if len(recorded) == 0 {
			d["from"] = w.from.UTC().Format(time.RFC3339)
			if w.right.IsZero() {
				delete(d, "from")
				d["reason"] = "it was like this when this controller started, so nobody knows since when"
			} else if check == &ownRights { // This one is on a timer, so it began a little earlier.
				d["notBefore"] = w.right.UTC().Format(time.RFC3339)
			}
		}
		if len(w.clients) > 0 {
			d["client"] = redact.Join(w.clients, "; ")
		}
		events = append(events, newAuditEvent(cluster, check.events+"Missing", auditActorUnknown, auditResultSuccess, d))
	}
	if len(w.problems) == 0 && (found || len(recorded) > 0) {
		d := details(nil)
		if !w.until.IsZero() {
			d["until"] = w.until.UTC().Format(time.RFC3339)
		}
		events = append(events, newAuditEvent(cluster, check.events+"Restored", auditActorUnknown, auditResultSuccess, d))
	}
	if len(events) == 0 {
		return false, save()
	}
	for _, problem := range w.problems {
		facts = append(facts, check.fact+problem)
	}
	slices.Sort(facts)
	next := *cluster.Status.Audited.DeepCopy()
	next.Facts = facts
	events = calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e }, events)
	if err := saveChange(ctx, r.Client, cluster, next, events...); err != nil {
		return false, fmt.Errorf("put on record what chorister found about itself: %w", err)
	}
	w.met, w.clients = slices.Clone(w.problems), nil
	if len(w.problems) == 0 {
		w.from, w.until, w.right = time.Time{}, time.Time{}, w.until
	}
	return false, nil
}
