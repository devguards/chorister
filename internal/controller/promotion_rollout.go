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
	goerrors "errors"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/registry"
)

const (
	// defaultRolloutLimit is what Kubernetes gives a Deployment as well.
	defaultRolloutLimit = 10 * time.Minute
	// rolloutPoll is how often production is looked at. It can be another cluster,
	// which can't be watched from here.
	rolloutPoll = 5 * time.Second
)

const reasonExecutionFailed = "ExecutionFailed"

func isCopied(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	return meta.IsStatusConditionTrue(pr.Status.Conditions, choristerv1alpha1.PromotionCopied)
}

// waitForRollout ends a promotion whose resources are in production: as completed
// once they run, as failed when they still don't after the limit, and as replaced if a later
// one has put its own content there: what runs then says nothing about this one.
func (r *ChoPromotionRequestReconciler) waitForRollout(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, production client.Client) (ctrl.Result, error) {
	// Not from the cache: it can still name the request before this one.
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}
	if last := app.Status.Promoted[pr.Spec.Domain].Request; last != "" && last != pr.Name {
		message := fmt.Sprintf("Request %s put its own content into production before chorister had seen everything of this one run", last)
		setCondition(&pr.Status.Conditions, metav1.Condition{Type: choristerv1alpha1.PromotionRolledOut, Status: metav1.ConditionFalse,
			Reason: choristerv1alpha1.PromotionReplaced, Message: message, ObservedGeneration: pr.Generation})
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionReplaced, "OvertakenByLater", message)
	}
	namespace := fmt.Sprintf("%s-%s", pr.Spec.Application, pr.Spec.Domain)
	goes, stay, why, there, err := goingOut(ctx, production, namespace, pr, app)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(goes) > 0 {
		return r.takeOver(ctx, pr, app, production, namespace, goes, why)
	}
	if err := recordRemoved(ctx, r.Client, app, pr, there); err != nil {
		return ctrl.Result{}, err
	}
	fail := func(reason, message string) error {
		return r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reason, message+whatStays(stay))
	}
	replaced, stays, err := replacedBy(ctx, production, namespace, pr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if stays != "" {
		setCondition(&pr.Status.Conditions, metav1.Condition{Type: choristerv1alpha1.PromotionRolledOut, Status: metav1.ConditionFalse,
			Reason: reasonNotReplaced, Message: stays, ObservedGeneration: pr.Generation})
		return ctrl.Result{}, fail(reasonNotReplaced, "The approved resources are in production, but "+stays)
	}
	waiting, unchecked, closed, paused, err := rolloutState(ctx, production, namespace, pr.Status.Content.Resources)
	if err != nil {
		return ctrl.Result{}, err
	}
	waiting = append(slices.Clone(replaced), waiting...)
	cond := metav1.Condition{
		Type:               choristerv1alpha1.PromotionRolledOut,
		Status:             metav1.ConditionTrue,
		Reason:             "Running",
		Message:            "The promoted resources run in production",
		ObservedGeneration: pr.Generation,
	}
	if len(unchecked) > 0 {
		cond.Message += ". Not checked, because chorister can't tell: " + redact.Join(unchecked, ", ")
	}
	if len(closed) > 0 {
		cond.Message += ". " + redact.Join(closed, ". ")
	}
	if len(waiting) == 0 {
		if err := r.forgetEditors(ctx, pr); err != nil {
			return ctrl.Result{}, err
		}
		setCondition(&pr.Status.Conditions, cond)
		return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionCompleted, "PromotionComplete", cond.Message)
	}

	cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, reasonNotRunning, redact.Join(waiting, "; ")
	if len(replaced) > 0 {
		cond.Status, cond.Reason = metav1.ConditionUnknown, "Replacing"
	} else if paused {
		cond.Status, cond.Reason = metav1.ConditionUnknown, reasonBackupRuns
	}
	waitsFor := cond.Message // whatStays says the rest if the promotion fails.
	if len(stay) > 0 {
		cond.Message += ". Until the new programs run, this stays: " + stay.text()
	}
	setCondition(&pr.Status.Conditions, cond)
	if cond.Status == metav1.ConditionUnknown { // A backup can take hours, and a bucket can be away as long. The time counts from when that is over.
		return ctrl.Result{RequeueAfter: rolloutPoll}, r.Status().Update(ctx, pr)
	}
	since := meta.FindStatusCondition(pr.Status.Conditions, choristerv1alpha1.PromotionRolledOut).LastTransitionTime
	if limit, over := r.timeIsUp(since); over {
		return ctrl.Result{}, fail("RolloutFailed", fmt.Sprintf("The approved resources are in production, but after %s they don't all run. %s", limit, waitsFor))
	}
	return ctrl.Result{RequeueAfter: rolloutPoll}, r.Status().Update(ctx, pr)
}

// timeIsUp says whether the time that production has to get as approved is over if it began at since, and how long that is.
func (r *ChoPromotionRequestReconciler) timeIsUp(since metav1.Time) (limit time.Duration, over bool) {
	if limit = r.RolloutLimit; limit == 0 {
		limit = defaultRolloutLimit
	}
	return limit, time.Since(since.Time) > limit
}

// goingOut returns what the approvers saw that the promotion removes and that is still in production: what goes now, and
// what stays for a while. Closing never waits. Only if all that a ChoNetwork opens goes over to others do it and its
// program stay until the programs of those run, or nobody would answer at its public paths in between. If the promotion
// changes none of these programs, or the quota has no room for both, nothing stays. why says so
// if something goes that could have stayed. there is all that is in production.
func goingOut(ctx context.Context, production client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest, app *choristerv1alpha1.ChoApplication) (goes, stay promotionContent, why string, there promotionContent, err error) {
	goes, there, err = yetToGo(ctx, production, namespace, pr)
	if err != nil || len(goes) == 0 {
		return nil, nil, "", there, err
	}
	inUse := slices.DeleteFunc(slices.Clone(there), func(r promotedResource) bool { return r.object.GetDeletionTimestamp() != nil })
	if pr.Status.TargetCluster == "" { // chorister makes no quota elsewhere.
		if over, err := inUse.overQuota(app, inUse); err != nil {
			return nil, nil, "", nil, err
		} else if len(over) > 0 {
			return goes, nil, "The quota of the domain has no room for the old and the new programs, so this", there, nil
		}
	}
	content := pr.Status.Content
	comes := slices.DeleteFunc(inUse.networks(), func(n choristerv1alpha1.ChoNetwork) bool {
		return !slices.ContainsFunc(content.Resources, func(r choristerv1alpha1.PromotedResource) bool { return r.Kind == kindNetwork && r.Name == n.Name })
	})
	waits := map[string]bool{}
	run := true // all that goes now had to wait for a program
	for _, old := range goes.networks() {
		changed, others := takenOver(&old, comes, content)
		waitsFor, _, _, _, err := rolloutState(ctx, production, namespace, changed)
		if err != nil {
			return nil, nil, "", nil, err
		}
		down, _, _, _, err := rolloutState(ctx, production, namespace, others)
		if err != nil {
			return nil, nil, "", nil, err
		}
		waits[old.Name] = len(waitsFor) > 0
		run = run && len(changed) > 0 && len(down) == 0
	}
	for _, r := range goes {
		if waits[r.object.GetName()] {
			stay = append(stay, r)
		}
	}
	goes = slices.DeleteFunc(goes, func(r promotedResource) bool { return waits[r.object.GetName()] })
	for _, r := range goes { // Or a program without a public path, or whose ChoNetwork is gone already.
		run = run && slices.ContainsFunc(goes.networks(), func(n choristerv1alpha1.ChoNetwork) bool { return n.Name == r.object.GetName() })
	}
	if why = "This"; run {
		why = "The new programs run, so this"
	}
	return goes, stay, why, there, nil
}

// takenOver returns the programs that get the public paths of old from a promotion of content, whose ChoNetworks are comes.
// old waits for those that the promotion adds or changes, and never for the others: nothing here makes them run. There are
// none if old has no public path, or if any path or outside host of it closes. A path that asks for a login from now on
// closes too.
func takenOver(old *choristerv1alpha1.ChoNetwork, comes []choristerv1alpha1.ChoNetwork, content *choristerv1alpha1.PromotionContent) (changed, others []choristerv1alpha1.PromotedResource) {
	if old.Spec.Ingress == nil {
		return nil, nil
	}
	var by []string
	for _, path := range compiler.PublicPaths(old.Spec.Ingress) {
		i := slices.IndexFunc(comes, func(n choristerv1alpha1.ChoNetwork) bool {
			return n.Spec.Ingress != nil && slices.Contains(compiler.PublicPaths(n.Spec.Ingress), path)
		})
		if i < 0 {
			return nil, nil
		}
		by = append(by, comes[i].Name)
	}
	if old.Spec.Egress != nil {
		for _, host := range old.Spec.Egress.Allowlist {
			if !slices.ContainsFunc(comes, func(n choristerv1alpha1.ChoNetwork) bool {
				return n.Spec.Egress != nil && slices.Contains(n.Spec.Egress.Allowlist, host)
			}) {
				return nil, nil
			}
		}
	}
	for _, res := range content.Resources {
		if res.Kind != "ChoCompute" || !slices.Contains(by, res.Name) {
			continue
		}
		if slices.ContainsFunc(content.Changes, func(c choristerv1alpha1.ComponentChange) bool { return c.Kind == res.Kind && c.Name == res.Name }) {
			changed = append(changed, res)
		} else {
			others = append(others, res)
		}
	}
	return changed, others
}

// goesTooEarly says for which public paths nobody answers for a while, and when what has them now goes, by the same rule as
// goingOut: if the quota has no room for the old and the new programs, or if they go to a program that doesn't run and that
// this promotion doesn't change. That can be on purpose: maybe it can only start once the old one is gone.
func (content promotionContent) goesTooEarly(ctx context.Context, target client.Client, namespace string, production promotionContent, app *choristerv1alpha1.ChoApplication, summary *choristerv1alpha1.PromotionContent) (warnings []string, err error) {
	leftovers := content.leftovers(production)
	var over []string
	if app != nil {
		if over, err = slices.Concat(content, leftovers).overQuota(app, production); err != nil {
			return nil, err
		}
	}
	for _, old := range leftovers.networks() {
		changed, others := takenOver(&old, content.networks(), summary)
		awaited := make([]string, 0, len(changed))
		for _, res := range changed {
			awaited = append(awaited, res.Kind+"/"+res.Name)
		}
		if len(over) > 0 && len(changed) > 0 {
			warnings = append(warnings, redact.Sprintf("ChoNetwork/%s goes at once, because the quota of the domain has no room for the old and the new programs together. "+
				"Nobody answers at its public paths until this runs: %s", old.Name, redact.Join(awaited, ", ")))
		}
		for _, res := range others {
			waiting, _, _, _, err := rolloutState(ctx, target, namespace, []choristerv1alpha1.PromotedResource{res})
			if err != nil {
				return nil, err
			} else if len(waiting) == 0 {
				continue
			}
			part, when := "the public paths", "at once, and nobody answers there"
			if len(changed)+len(others) > 1 {
				part, when = "some of the public paths", "at once, and nobody answers at those paths"
			}
			if len(over) == 0 && len(changed) > 0 {
				when = "once this runs: " + redact.Join(awaited, ", ") + ". From then on nobody answers at those paths"
			}
			warnings = append(warnings, redact.Sprintf("ChoCompute/%[1]s gets %[3]s of ChoNetwork/%[2]s, didn't run when this was asked for, and this promotion doesn't change it. "+
				"So ChoNetwork/%[2]s goes %[4]s until ChoCompute/%[1]s runs", res.Name, old.Name, part, when))
		}
	}
	return warnings, nil
}

// yetToGo returns all that is in production, and what of that pr still has to remove. What chorister removed for it already
// and somebody made again isn't that any more: it goes by what no promotion put there, and the promotion can end.
func yetToGo(ctx context.Context, production client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest) (goes, there promotionContent, err error) {
	if len(pr.Status.Content.Removes) == 0 {
		return nil, nil, nil
	}
	if there, err = readPromotionContent(ctx, liveReader{production}, namespace); err != nil {
		return nil, nil, err
	}
	for _, r := range there {
		noted := pr.Status.Removals.Of(r.kind, r.object.GetName())
		if r.object.GetDeletionTimestamp() == nil && pr.Status.Content.WillRemove(r.kind, r.object.GetName()) &&
			(noted == nil || noted.UID == "" || noted.UID == r.object.GetUID()) {
			goes = append(goes, r)
		}
	}
	return goes, there, nil
}

// text names what is in content.
func (content promotionContent) text() string {
	names := make([]string, 0, len(content))
	for _, r := range content {
		names = append(names, r.kind+"/"+r.object.GetName())
	}
	return redact.Join(names, ", ")
}

// whatStays says what a promotion that ends leaves in production, though its approvers read that it goes.
func whatStays(stay promotionContent) string {
	if len(stay) == 0 {
		return ""
	}
	return ". Still in production, because what gets its public paths doesn't run: " + stay.text() +
		". The next promotion without it takes it away: once that runs, or right away if the promotion doesn't change it"
}

// takeOver removes what doesn't stay any longer, for the reason why. The time for what still has to
// become ready, such as a public path that the old one had, begins then. What the cluster refuses to delete is tried
// again for as long, from the first refusal on.
func (r *ChoPromotionRequestReconciler) takeOver(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, app *choristerv1alpha1.ChoApplication, production client.Client, namespace string, goes promotionContent, why string) (ctrl.Result, error) {
	if err := r.noteRemovals(ctx, pr, goes); err != nil {
		return ctrl.Result{}, err
	}
	failed := removeOld(ctx, placedFor(production, app), goes, pr, r.unlessIsolated(ctx, pr))
	// Whatever comes next, what is gone now was taken away by this promotion.
	stays, err := r.noteRemoved(ctx, production, namespace, pr)
	if err != nil {
		return ctrl.Result{}, err
	}
	const still = "Still in production, though this promotion removes it: "
	switch {
	case errors.IsConflict(failed):
		return ctrl.Result{}, failed // Something wrote its status in between.
	case goerrors.Is(failed, errDomainIsolated):
		return ctrl.Result{}, r.failIsolated(ctx, pr, stays)
	case failed != nil && len(stays) > 0:
		cond := metav1.Condition{Type: choristerv1alpha1.PromotionRolledOut, Status: metav1.ConditionFalse, Reason: "NotRemoved",
			Message:            fmt.Sprintf("chorister couldn't remove everything that this promotion takes away, and tries again: %v. Still there: %s", failed, stays.text()),
			ObservedGeneration: pr.Generation}
		setCondition(&pr.Status.Conditions, cond)
		if pr.Status.Removals.RefusedAt == nil {
			pr.Status.Removals.RefusedAt = ptr.To(metav1.Now())
		}
		if limit, over := r.timeIsUp(*pr.Status.Removals.RefusedAt); over {
			return ctrl.Result{}, r.moveTo(ctx, pr, choristerv1alpha1.PromotionFailed, reasonExecutionFailed,
				fmt.Sprintf("The approved resources are in production, but after %s chorister still couldn't remove everything that this promotion takes away: %v. %s%s", limit, failed, still, stays.text()))
		}
		return ctrl.Result{RequeueAfter: clusterRetryInterval}, r.Status().Update(ctx, pr)
	}
	pr.Status.Removals.RefusedAt = nil // Each thing goes only once, so this can't go on for good.
	setCondition(&pr.Status.Conditions, metav1.Condition{Type: choristerv1alpha1.PromotionRolledOut, Status: metav1.ConditionUnknown,
		Reason: "TakingOver", Message: why + " goes now: " + goes.text(), ObservedGeneration: pr.Generation})
	return ctrl.Result{RequeueAfter: time.Second}, r.Status().Update(ctx, pr)
}

// noteRemovals puts into the status of pr that chorister deletes goes, before it does.
func (r *ChoPromotionRequestReconciler) noteRemovals(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest, goes promotionContent) error {
	changed := false
	if pr.Status.Removals == nil && len(goes) > 0 { // An earlier version began this. It can have deleted anything of it.
		pr.Status.Removals, changed = &choristerv1alpha1.PromotionRemovals{}, true
		for _, r := range pr.Status.Content.Removes {
			pr.Status.Removals.Items = append(pr.Status.Removals.Items, choristerv1alpha1.PromotionRemoval{Kind: r.Kind, Name: r.Name})
		}
	}
	for _, r := range goes {
		if pr.Status.Removals.Of(r.kind, r.object.GetName()) == nil {
			pr.Status.Removals.Items = append(pr.Status.Removals.Items, choristerv1alpha1.PromotionRemoval{Kind: r.kind, Name: r.object.GetName(), UID: r.object.GetUID()})
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return r.Status().Update(ctx, pr)
}

// noteRemoved looks at production again, takes off the record what is gone there, and returns what pr still has to remove.
func (r *ChoPromotionRequestReconciler) noteRemoved(ctx context.Context, production client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest) (promotionContent, error) {
	reader := r.APIReader // The removal can have taken a while.
	if reader == nil {
		reader = r.Client
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: pr.Namespace, Name: pr.Spec.Application}, app); client.IgnoreNotFound(err) != nil {
		return nil, err
	}
	stays, there, err := yetToGo(ctx, production, namespace, pr)
	if err != nil {
		return nil, err
	}
	return stays, recordRemoved(ctx, r.Client, app, pr, there)
}

// recordRemoved takes off the record of the application what is gone since the promotion was copied and what that removes, so
// that nobody misses it. there is all that is in production.
func recordRemoved(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, pr *choristerv1alpha1.ChoPromotionRequest, there promotionContent) error {
	last := app.Status.Promoted[pr.Spec.Domain]
	if last.Request != pr.Name {
		return nil
	}
	copied := meta.FindStatusCondition(pr.Status.Conditions, choristerv1alpha1.PromotionCopied).LastTransitionTime // It was there then.
	var left []choristerv1alpha1.PromotedComponent
	var events []audit.Event
	for _, was := range last.Resources {
		if pr.Status.Content.WillRemove(was.Kind, was.Name) {
			if gone, says := goneWith(app, pr, was, there.get(was.Kind, was.Name), &copied); gone {
				events = append(events, says...)
				continue
			}
		}
		left = append(left, was)
	}
	if len(left) == len(last.Resources) {
		return nil
	}
	last.Resources = left
	app.Status.Promoted[pr.Spec.Domain] = last
	return saveRecord(ctx, c, app, events)
}

// goneWith says whether was, which pr removes, is gone. obj is what has its name now, if there is something. If it wasn't
// chorister that took it away, and nobody has reported that yet, it returns the events about that. after is when it was still there.
func goneWith(app *choristerv1alpha1.ChoApplication, pr *choristerv1alpha1.ChoPromotionRequest, was choristerv1alpha1.PromotedComponent, obj client.Object, after *metav1.Time) (bool, []audit.Event) {
	one, key := lossOf(was, obj), componentKey(app.Name, pr.Spec.Domain, was.PromotedResource)
	if one == nil {
		return false, nil
	}
	if app.Status.Missing[key] != "" || tookAway(app, pr, was) {
		return true, nil
	}
	one.domain = pr.Spec.Domain
	return true, []audit.Event{newLossEvent(app, actionMissing, key, one, after), settledBy(app, key, "promotion "+pr.Name+" removes it too")}
}

// tookAway says whether chorister itself deleted was for pr. The cluster can have refused that, and somebody else can have done it
// later. Then the last note of the webhook is about them.
func tookAway(app *choristerv1alpha1.ChoApplication, pr *choristerv1alpha1.ChoPromotionRequest, was choristerv1alpha1.PromotedComponent) bool {
	if pr.Status.Removals == nil {
		return true // An earlier version didn't note it.
	}
	noted := pr.Status.Removals.Of(was.Kind, was.Name)
	if noted == nil || noted.UID != "" && was.UID != "" && string(noted.UID) != was.UID {
		return false
	}
	by := edits.Controller
	for _, d := range edits.InProduction(app) {
		if d.UID != "" && d.UID == noted.UID {
			by = d.User
		}
	}
	return by == edits.Controller
}

// reasonNotReplaced is why a promotion ends when its approvers read that a database begins again, and it can't.
const reasonNotReplaced = "NotReplaced"

// replacedBy returns the databases that pr has begin again and that haven't yet, and in stays what became of one that can't any more.
func replacedBy(ctx context.Context, production client.Client, namespace string, pr *choristerv1alpha1.ChoPromotionRequest) (waiting []string, stays string, err error) {
	for _, res := range pr.Status.Content.Resources {
		if res.Kind != kindDatabase {
			continue
		}
		db := &choristerv1alpha1.ChoDatabase{}
		if err := production.Get(ctx, client.ObjectKey{Namespace: namespace, Name: res.Name}, db); errors.IsNotFound(err) {
			continue // rolloutState says so.
		} else if err != nil {
			return nil, "", err
		}
		if why := notReplaced(db, pr); why != "" {
			return nil, fmt.Sprintf("ChoDatabase %s stays, though the approvers read that it begins again: %s. Ask again to see what a promotion would do now", res.Name, why), nil
		}
		if db.Annotations[givesUpAnnotation] != "" && db.Annotations[begunForAnnotation] == nameFor(pr) {
			waiting = append(waiting, "ChoDatabase/"+res.Name+" hasn't begun again yet")
		}
	}
	return waiting, "", nil
}

// rolloutState looks at the promoted resources in production. It returns those that
// aren't ready with the reason, those of which nobody checks whether they run, and what stays closed, as the
// approvers read, although the rest of its ChoNetwork is ready. paused says that a
// database takes no change now because of a backup.
func rolloutState(ctx context.Context, production client.Client, namespace string, resources []choristerv1alpha1.PromotedResource) (waiting, unchecked, closed []string, paused bool, err error) {
	for _, res := range resources {
		name := res.Kind + "/" + res.Name
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(res.Kind))
		if err := production.Get(ctx, client.ObjectKey{Namespace: namespace, Name: res.Name}, obj); errors.IsNotFound(err) {
			waiting = append(waiting, name+" isn't in production anymore")
			continue
		} else if err != nil {
			return nil, nil, nil, false, err
		}
		var status struct {
			Status struct {
				Conditions []metav1.Condition `json:"conditions"`
			} `json:"status"`
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &status); err != nil {
			return nil, nil, nil, false, fmt.Errorf("read the status of %s: %w", name, err)
		}
		ready := meta.FindStatusCondition(status.Status.Conditions, "Ready")
		applied := meta.FindStatusCondition(status.Status.Conditions, conditionApplied)
		image, _, _ := unstructured.NestedString(obj.Object, "spec", "image")
		image = registry.WithoutLogin(image)
		switch {
		case res.Image != "" && image != res.Image: // Then its state says nothing about what was approved.
			waiting = append(waiting, name+" has another image by now: "+image)
		case ready == nil || ready.ObservedGeneration < obj.GetGeneration():
			waiting = append(waiting, name+" wasn't picked up yet")
		case ready.Status == metav1.ConditionFalse && ready.Reason == reasonPathsStayClosed && res.Kind == "ChoNetwork":
			closed = append(closed, name+": "+ready.Message)
		case ready.Status != metav1.ConditionTrue:
			waiting = append(waiting, name+": "+ready.Message)
		case applied != nil && applied.Status == metav1.ConditionFalse:
			waiting = append(waiting, name+": "+applied.Message)
			paused = paused || applied.Reason == reasonBackupRuns
		case res.Kind == "ChoStorage":
			unchecked = append(unchecked, name)
		}
	}
	return waiting, unchecked, closed, paused, nil
}
