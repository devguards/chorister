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
	"encoding/json"
	goerrors "errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

const (
	accessCheckInterval = time.Minute
	// accessSaveInterval is how old the time in a status may get while nothing changes.
	// Saving it wakes the controller of the application.
	accessSaveInterval = time.Hour
	// foreignLookInterval is how soon it compares after a policy of somebody else came or went.
	foreignLookInterval = 5 * time.Second
	// loginTime is how long chorister may keep the way to a database closed until that knows the login of a
	// consumer. A new database takes a few minutes. Longer is a difference like any other.
	loginTime = 10 * time.Minute

	// maxAccessDifferences, and the paths and messages below, keep a status readable and small.
	maxAccessDifferences = 50
	maxAccessPaths       = 5
	maxAccessMessages    = 3

	conditionAccess = "AccessAsDeclared"

	actionAccessDiffers   = "AccessDifferenceFound"
	actionAccessNoDiffers = "AccessDifferenceGone"

	causeNotRead     = "Not checked: chorister could not read the cluster"
	causeManyOthers  = "There are more differences than fit here. chorister admin access shows all"
	accessNotSeenWho = "chorister compares what is declared with what is open, and doesn't see who changed one or the other"
)

// +kubebuilder:rbac:groups=cilium.io,resources=ciliumendpoints,verbs=get;list

// AccessMonitor compares for every application who can reach whom with what is declared,
// as "chorister admin access" does, and puts the differences in its status and in the
// audit log. It does so for all applications together, and apart from their controller:
// what a comparison needs is nearly the whole cluster, and that is read once this way.
//
// A difference counts when two comparisons in a row find it, or another one between the same
// places: a policy that gets a new name every minute opens the same path all the time. While chorister changes its
// own rules, there is one for a moment, and nobody has to know about that. What a policy of somebody
// else opens counts at once, and so does its end: drift.go puts these policies into the status, and
// that makes the monitor compare within seconds.
type AccessMonitor struct {
	client.Client
	AgentLogs *access.AgentLogs

	now func() time.Time // for tests
	// waiting are the differences by application that the last comparison was the first to
	// find, or not to find any more, with the time. Also the places between which it found
	// any, see betweenKey.
	waiting map[types.UID]map[string]metav1.Time
	// foreign are the policies of others by application at the last comparison. left are those that
	// were there at the one before and aren't any more.
	foreign, left map[types.UID]map[string]bool
}

// Start runs until ctx ends. The manager runs it on the leader only.
func (m *AccessMonitor) Start(ctx context.Context) error {
	for {
		start := time.Now()
		m.check(ctx)
		// In a very large cluster it takes no more than a tenth of the time.
		rest := 10 * time.Since(start)
		for next := start.Add(max(accessCheckInterval, rest)); time.Now().Before(next); {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(min(max(foreignLookInterval, rest), time.Until(next))):
			}
			if m.foreignChanged(ctx) {
				break
			}
		}
	}
}

// readForeign returns the policies of others by application, as the last look at its rules found them,
// without those that come and go all the time.
func (m *AccessMonitor) readForeign(ctx context.Context) (map[types.UID]map[string]bool, error) {
	apps, sandboxes := &choristerv1alpha1.ChoApplicationList{}, &choristerv1alpha1.ChoSandboxList{}
	if err := goerrors.Join(m.List(ctx, apps), m.List(ctx, sandboxes)); err != nil {
		return nil, err
	}
	all := map[types.UID]map[string]bool{}
	for i := range apps.Items {
		app := &apps.Items[i]
		all[app.UID] = map[string]bool{}
		add := func(rules *choristerv1alpha1.NetworkRules) {
			if rules == nil {
				return
			}
			for key := range rules.Foreign {
				// One that comes again and again counts like any other difference, or it would fill the audit log.
				often := rules.Repeated[actionForeignFound+"/"+ruleName(key)].Times >= maxRepeats
				if foreignOf(key) == foreignPolicies && !often {
					all[app.UID][ruleName(key)] = true
				}
			}
		}
		add(app.Status.Rules)
		for j := range sandboxes.Items {
			if box := &sandboxes.Items[j]; box.Namespace == app.Namespace && box.Spec.Application == app.Name {
				add(box.Status.Rules)
			}
		}
	}
	return all, nil
}

// foreignChanged says whether a policy of somebody else came or went since the last comparison.
func (m *AccessMonitor) foreignChanged(ctx context.Context) bool {
	now, err := m.readForeign(ctx)
	if err != nil {
		return false // The next comparison says so.
	}
	for app, policies := range now {
		if !maps.Equal(policies, m.foreign[app]) {
			return true
		}
	}
	return false
}

// names says whether one of these policies is the reason for an open path.
func names(verdict, cause string, policies map[string]bool) bool {
	return verdict == string(access.NotDeclared) && slices.ContainsFunc(strings.Split(cause, " and "), func(policy string) bool { return policies[policy] })
}

// check compares all applications once.
func (m *AccessMonitor) check(ctx context.Context) {
	log := logf.FromContext(ctx).WithName("access")
	m.left = nil
	if foreign, err := m.readForeign(ctx); err != nil {
		log.Error(err, "Failed to read which policies are from others")
	} else {
		m.left = map[types.UID]map[string]bool{}
		for app, policies := range m.foreign {
			m.left[app] = maps.Clone(policies)
			maps.DeleteFunc(m.left[app], func(policy string, _ bool) bool { return foreign[app][policy] })
		}
		m.foreign = foreign
	}
	cluster, readErr := access.ReadCluster(ctx, m, m.AgentLogs, "")
	var apps []choristerv1alpha1.ChoApplication
	if readErr == nil {
		if err := m.AgentLogs.Remember(ctx, m, func(cluster *choristerv1alpha1.ChoCluster, forged *choristerv1alpha1.CiliumStatus) error {
			return m.refuseMemory(ctx, cluster, forged)
		}); err != nil {
			log.Error(err, "Failed to save the settings of Cilium, trying again in the next round")
		}
		apps = cluster.Applications()
	} else {
		log.Error(readErr, "Failed to read what the comparison of access needs")
		list := &choristerv1alpha1.ChoApplicationList{}
		if err := m.List(ctx, list); err != nil {
			log.Error(err, "Failed to list applications")
			return
		}
		apps = list.Items
	}
	before := m.waiting
	m.waiting = map[types.UID]map[string]metav1.Time{}
	for i := range apps {
		app := &apps[i]
		// Before the log has the application, chorister makes nothing for it.
		if audited := app.Status.Audited; !app.DeletionTimestamp.IsZero() || audited == nil || audited.Generation == 0 {
			continue
		}
		open, causes := 0, []access.Cause(nil)
		if readErr != nil {
			open, causes = lastAccess(app)
		} else {
			open, causes = cluster.Compare(app)
		}
		var err error
		if m.waiting[app.UID], err = m.save(ctx, app, open, causes, before[app.UID], readErr); errors.IsConflict(err) {
			log.Info("Application changed meanwhile, saving its access in the next round", "application", app.Name)
		} else if err != nil && !errors.IsNotFound(err) {
			log.Error(err, "Failed to save the access of an application", "application", app.Name)
		}
	}
}

// refuseMemory saves what chorister itself knows about the agents of Cilium in place of what
// is there without a good seal, with an event: it could have hidden that no policy is enforced.
func (m *AccessMonitor) refuseMemory(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, forged *choristerv1alpha1.CiliumStatus) error {
	if cluster.Status.Audited == nil {
		return nil // The first event is that the cluster was created. Nobody goes by the forged one until then.
	}
	found, err := json.Marshal(forged.Agents)
	if err != nil {
		return err
	}
	claimed := access.ClaimedInstead(forged, cluster.Status.Cilium)
	// The controller of the ChoCluster wakes up from this and delivers the event.
	return saveChange(ctx, m, cluster, *cluster.Status.Audited.DeepCopy(), newAuditEvent(cluster, "CiliumSettingsRefused", auditActorUnknown, auditResultFailure, map[string]string{
		"claimed":          claimed,
		"found":            string(found),
		"reason":           access.WhyRefused(cluster, forged),
		actorUnknownDetail: actorNotSeenReason,
	}, claimed))
}

// lastAccess returns what was known before, and that nobody knows whether it is still so.
func lastAccess(app *choristerv1alpha1.ChoApplication) (open int, causes []access.Cause) {
	if last := app.Status.Access; last != nil {
		open = last.DeclaredAndOpen
		for _, d := range last.Differences {
			if d.Cause != causeNotRead {
				causes = append(causes, access.Cause{Verdict: access.Verdict(d.Verdict), Reason: d.Cause, Paths: d.Paths})
			}
		}
	}
	return open, append(causes, access.Cause{Verdict: access.Unknown, Reason: causeNotRead})
}

func accessKey(verdict, cause string) string { return verdict + "\x00" + cause }

// betweenKey is for the places of a cause. What is open and what may be open are the same
// here, so that nobody gets around the count by changing from one to the other.
func betweenKey(cause access.Cause, between string) string {
	if cause.Verdict == access.Closed {
		return accessKey("closed between", between)
	}
	return accessKey("open between", between)
}

// save puts what a comparison found into the status of app if it isn't there yet, with
// the events to deliver. It returns what waits for the next comparison.
func (m *AccessMonitor) save(ctx context.Context, app *choristerv1alpha1.ChoApplication, open int, causes []access.Cause,
	before map[string]metav1.Time, readErr error) (waiting map[string]metav1.Time, err error) {
	now := metav1.Now()
	if m.now != nil {
		now = metav1.NewTime(m.now())
	}
	now = metav1.NewTime(now.Truncate(time.Second)) // as the API server keeps it
	last := app.Status.Access
	if last == nil {
		last = &choristerv1alpha1.AccessStatus{Format: access.CauseFormat}
	}
	known := map[string]choristerv1alpha1.AccessDifference{}
	for _, d := range last.Differences {
		known[accessKey(d.Verdict, d.Cause)] = d
	}
	// Another version of chorister may have had other words for the same differences.
	reworded := map[string]metav1.Time{}
	if last.Format != access.CauseFormat {
		for _, d := range last.Differences {
			if since, ok := reworded[d.Verdict]; !ok || d.Since.Before(&since) {
				reworded[d.Verdict] = d.Since
			}
		}
	}

	next := &choristerv1alpha1.AccessStatus{CheckedAt: now, DeclaredAndOpen: open, Format: access.CauseFormat}
	waiting = map[string]metav1.Time{}
	var events []audit.Event
	found := map[string]bool{}
	verdicts := map[string]bool{}
	for _, cause := range atMost(causes, known) {
		d := choristerv1alpha1.AccessDifference{Verdict: string(cause.Verdict), Cause: cause.Reason, Paths: firstPaths(cause.Paths), Since: now}
		key := accessKey(d.Verdict, d.Cause)
		_, isKnown := known[key]
		if cause.Unrecorded && !isKnown {
			continue // Nobody closed it. After a restart of Loki, chorister opens nothing new for a while.
		}
		if cause.Waits && !isKnown {
			waits := accessKey("waits for a login", d.Cause)
			since, ok := before[waits]
			if !ok {
				since = now
			}
			waiting[waits] = since
			if now.Sub(since.Time) < loginTime {
				continue
			}
		}
		found[key], verdicts[d.Verdict] = true, true
		seen, twice := before[key]
		if !twice && names(d.Verdict, d.Cause, m.foreign[app.UID]) {
			seen, twice = now, true
		}
		earlier := ""
		for _, between := range cause.Between {
			// That was another cause, such as a policy that is gone, so it says nothing of since when there is this one.
			if at, ok := before[betweenKey(cause, between)]; ok && !twice {
				seen, twice = now, true
				earlier = fmt.Sprintf("chorister found this between the same places at %s too, for another cause. So it did not wait until it saw this one twice",
					at.UTC().Format(time.RFC3339))
			}
			waiting[betweenKey(cause, between)] = now
		}
		if old, ok := known[key]; ok {
			d.Since = old.Since
			if readErr != nil {
				d.Paths = old.Paths
			}
		} else if since, ok := reworded[d.Verdict]; ok {
			d.Since = since
		} else if twice {
			d.Since = seen
			event := accessEvent(app, actionAccessDiffers, d)
			if earlier != "" {
				event.Details["earlier"] = earlier
			}
			events = append(events, event)
			waiting[key] = seen // until it is saved
		} else {
			waiting[key] = now
			continue
		}
		next.Differences = append(next.Differences, d)
	}
	for _, d := range last.Differences {
		key := accessKey(d.Verdict, d.Cause)
		_, renamed := reworded[d.Verdict]
		if found[key] || renamed && verdicts[d.Verdict] {
			continue
		}
		seen, twice := before[key]
		if !twice && names(d.Verdict, d.Cause, m.left[app.UID]) {
			seen, twice = now, true
		}
		if !twice {
			waiting[key] = now
			next.Differences = append(next.Differences, d)
			continue
		}
		events = append(events, accessEvent(app, actionAccessNoDiffers, d))
		waiting[key] = seen
	}
	if app.Status.Access == nil && before == nil && len(waiting) > 0 {
		return waiting, nil // Neither "as declared" nor the opposite is known yet.
	}

	conditions := slices.Clone(app.Status.Conditions)
	setCondition(&app.Status.Conditions, accessConditionOf(next, app.Generation, readErr))
	if age := now.Sub(last.CheckedAt.Time); app.Status.Access != nil && age >= -clocksDiffer && age < accessSaveInterval &&
		equality.Semantic.DeepEqual(conditions, app.Status.Conditions) {
		same := *next
		same.CheckedAt = last.CheckedAt
		if equality.Semantic.DeepEqual(&same, last) {
			return waiting, nil
		}
	}
	if readErr != nil {
		next.CheckedAt = last.CheckedAt // Nothing was compared.
	}
	app.Status.Access = next
	if len(events) == 0 {
		return waiting, m.Status().Update(ctx, app)
	}
	// The controller of the application wakes up from this and delivers the events.
	if err := saveChange(ctx, m, app, *app.Status.Audited.DeepCopy(), events...); err != nil {
		return waiting, err
	}
	for _, event := range events {
		delete(waiting, accessKey(event.Details["difference"], event.Details["cause"]))
	}
	return waiting, nil
}

// atMost returns the causes that a status has room for, and one that says so if that
// aren't all. Those that are known stay, so that nothing comes and goes for lack of room.
func atMost(causes []access.Cause, known map[string]choristerv1alpha1.AccessDifference) []access.Cause {
	if len(causes) <= maxAccessDifferences {
		return causes
	}
	isNew := func(c access.Cause) int {
		if _, ok := known[accessKey(string(c.Verdict), c.Reason)]; ok {
			return 0
		}
		return 1
	}
	causes = slices.SortedStableFunc(slices.Values(causes), func(a, b access.Cause) int { return isNew(a) - isNew(b) })
	return append(causes[:maxAccessDifferences:maxAccessDifferences], access.Cause{Verdict: access.Unknown, Reason: causeManyOthers})
}

func firstPaths(paths []string) []string {
	if len(paths) <= maxAccessPaths {
		return paths
	}
	return append(slices.Clone(paths[:maxAccessPaths]), fmt.Sprintf("and %d more", len(paths)-maxAccessPaths))
}

func accessEvent(app *choristerv1alpha1.ChoApplication, action string, d choristerv1alpha1.AccessDifference) audit.Event {
	details := map[string]string{"difference": d.Verdict, "cause": d.Cause, "since": d.Since.UTC().Format(time.RFC3339), actorUnknownDetail: accessNotSeenWho}
	if len(d.Paths) > 0 {
		details["paths"] = redact.Join(d.Paths, "; ")
	}
	return newAuditEvent(app, action, auditActorUnknown, auditResultSuccess, details, d.Verdict, d.Cause)
}

func accessConditionOf(status *choristerv1alpha1.AccessStatus, generation int64, readErr error) metav1.Condition {
	condition := metav1.Condition{Type: conditionAccess, Status: metav1.ConditionTrue, Reason: "AsDeclared",
		Message: "No path is open that nobody declared, and none is closed that should be open", ObservedGeneration: generation}
	count := map[string]int{}
	var messages []string
	for _, d := range status.Differences {
		count[d.Verdict]++
		message := d.Verdict + ": " + redact.Item(d.Cause)
		if len(d.Paths) > 0 {
			message += " (" + redact.Join(d.Paths, "; ") + ")"
		}
		messages = append(messages, message)
	}
	switch {
	case count[string(access.NotDeclared)] > 0:
		condition.Status, condition.Reason = metav1.ConditionFalse, "OpenButNotDeclared"
	case count[string(access.Closed)] > 0:
		condition.Status, condition.Reason = metav1.ConditionFalse, "DeclaredButClosed"
	case len(status.Differences) > 0 || readErr != nil:
		condition.Status, condition.Reason = metav1.ConditionUnknown, "NotChecked"
	}
	if n := len(messages); n > maxAccessMessages {
		messages = append(messages[:maxAccessMessages], fmt.Sprintf("and %d more, see status.access", n-maxAccessMessages))
	}
	if len(messages) > 0 {
		condition.Message = joinMessages(messages)
	}
	if readErr != nil {
		condition.Message = "The last comparison failed: " + redact.Item(stableText(readErr)) + ". Before that: " + condition.Message
	}
	return condition
}
