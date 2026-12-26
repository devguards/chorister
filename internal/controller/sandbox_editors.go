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
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Who changed something in a sandbox can't approve its promotion. The notes of the webhook about that go
// once the audit log has them, so the status of the ChoSandbox keeps the names, until what they did is in
// production. While the webhooks are off, somebody can take their own name out there, so it has a seal.

const (
	actionEditorsRefused = "SandboxEditorsRefused"
	networkPrefix        = "ChoNetwork/"
)

// isNetwork tells whether an entry in status.components of a ChoSandbox is about a ChoNetwork.
func isNetwork(component string) bool { return strings.HasPrefix(component, networkPrefix) }

// editorsParts has the record of the components too. Otherwise an old status with a good seal could come back
// after the next change, and nothing would say that somebody is missing in it. As it is, that change isn't on
// record then either, and chorister puts it there again.
func editorsParts(sandbox *choristerv1alpha1.ChoSandbox) vouch.Parts {
	text := func(of any, none bool) string {
		if none { // An API server returns an empty map as none.
			return ""
		}
		data, _ := json.Marshal(of)
		return string(data)
	}
	status := &sandbox.Status
	return vouch.Parts{{"editors of a sandbox", string(sandbox.UID), text(status.Editors, len(status.Editors) == 0), text(status.Components, len(status.Components) == 0)}}
}

func sealEditors(sandbox *choristerv1alpha1.ChoSandbox) {
	sandbox.Status.EditorsSeal = vouch.Seal(editorsParts(sandbox))
}

func editorsSealed(sandbox *choristerv1alpha1.ChoSandbox) bool {
	return vouch.Good(sandbox.Status.EditorsSeal, editorsParts(sandbox))
}

// sealNewSandbox seals that nobody changed a new sandbox yet. The caller saves it, before it makes the
// namespace: if there is one already, somebody took the seal away.
func sealNewSandbox(ctx context.Context, target client.Client, sandbox *choristerv1alpha1.ChoSandbox, namespace string) error {
	if status := &sandbox.Status; status.EditorsSeal != "" || len(status.Editors)+len(status.Components) > 0 || !neverMade(sandbox) {
		return nil
	}
	ns, err := liveNamespace(ctx, target, namespace)
	if err == nil && ns.UID == "" {
		sealEditors(sandbox)
	}
	return err
}

// checkEditors puts it on record if somebody else wrote who changed the sandbox. content is what is in it. The names
// stay: who isn't among them may be one of those, and that is what UnknownEditor says.
func (r *ChoSandboxReconciler) checkEditors(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, namespace string, target client.Client, content promotionContent) error {
	reason := ""
	networks := map[string]choristerv1alpha1.AuditedComponent{}
	if sandbox.Status.Cluster == "" { // Nobody notes here who changes a ChoNetwork on another cluster.
		for _, c := range content {
			network, ok := c.object.(*choristerv1alpha1.ChoNetwork)
			if !ok || network.Status.Audited == nil {
				continue
			}
			component := networkPrefix + network.Name
			known := sandbox.Status.Components[component]
			if !fits(known, network) {
				// The cache can still have one that is gone or was made again, although its end is on record here.
				live := &choristerv1alpha1.ChoNetwork{}
				if err := r.live(target).Get(ctx, client.ObjectKeyFromObject(network), live); errors.IsNotFound(err) {
					continue // If its end isn't on record, the loop below says so.
				} else if err != nil {
					return err
				}
				if live.Status.Audited == nil || known.UID == "" && !live.DeletionTimestamp.IsZero() { // Its start isn't on record, or its end is.
					continue
				}
				if network = live; !fits(known, network) {
					reason = fmt.Sprintf("the last change of ChoNetwork %q is on record, but not who made it, so somebody wrote into the status of one of the two, or put an older one back", network.Name)
				}
			}
			networks[component] = *networkRecord(network, *network.Status.Audited)
		}
		for component, known := range sandbox.Status.Components {
			if _, there := networks[component]; there || !isNetwork(component) {
				continue
			}
			gone, err := r.isGone(ctx, sandbox, target, namespace, component, known.UID)
			if err != nil {
				return err
			}
			if gone {
				reason = fmt.Sprintf("%s is gone, but not who deleted it, so somebody removed its finalizer, or put an older status back", component)
			} else { // The cache is behind.
				networks[component] = known
			}
		}
	}
	if !editorsSealed(sandbox) {
		reason = vouch.NoSeal(time.Now(), sandbox.Status.EditorsSeal, editorsParts(sandbox))
	}
	if reason == "" {
		return nil
	}
	claimed := redact.Join(slices.Sorted(maps.Keys(sandbox.Status.Editors)), ", ")
	noteEditors(sandbox, map[string]time.Time{choristerv1alpha1.UnknownEditor: time.Now()})
	maps.DeleteFunc(sandbox.Status.Components, func(component string, _ choristerv1alpha1.AuditedComponent) bool { return isNetwork(component) })
	for component, known := range networks {
		noteComponent(sandbox, component, known)
	}
	sealEditors(sandbox)
	var next choristerv1alpha1.AuditedState
	if sandbox.Status.Audited != nil {
		next = *sandbox.Status.Audited.DeepCopy()
	}
	return recordChange(ctx, r.Client, r.AuditLogger, sandbox, next, newAuditEvent(sandbox, actionEditorsRefused, auditActorUnknown, auditResultFailure, map[string]string{
		"claimed":          claimed,
		"reason":           reason,
		actorUnknownDetail: actorNotSeenReason,
	}))
}

// fits tells whether a sandbox knows the last recorded change of a ChoNetwork.
func fits(known choristerv1alpha1.AuditedComponent, network *choristerv1alpha1.ChoNetwork) bool {
	return known.UID == network.UID && known.Generation >= network.Status.Audited.Generation
}

func noteComponent(sandbox *choristerv1alpha1.ChoSandbox, component string, known choristerv1alpha1.AuditedComponent) {
	if sandbox.Status.Components == nil {
		sandbox.Status.Components = map[string]choristerv1alpha1.AuditedComponent{}
	}
	sandbox.Status.Components[component] = known
}

// networkRecord returns what a ChoSandbox keeps of the record of a ChoNetwork in it.
func networkRecord(network *choristerv1alpha1.ChoNetwork, record choristerv1alpha1.AuditedState) *choristerv1alpha1.AuditedComponent {
	return &choristerv1alpha1.AuditedComponent{UID: network.UID, Generation: record.Generation, Edits: record.Edits, At: metav1.Now()}
}

// editorsIn returns who made the edits in list, and since when. If some are missing there, somebody
// unknown is among them.
func editorsIn(list []edits.Edit, missing int64) map[string]time.Time {
	editors := map[string]time.Time{}
	for _, e := range list {
		noteEditor(editors, e.User, e.First)
	}
	if missing > 0 {
		noteEditor(editors, choristerv1alpha1.UnknownEditor, time.Now())
	}
	return editors
}

func noteEditor(editors map[string]time.Time, user string, since time.Time) {
	if since.IsZero() {
		since = time.Now()
	}
	if first, ok := editors[user]; !ok || since.Before(first) {
		editors[user] = since
	}
}

// noteEditors adds to the status of a sandbox who changed something in it.
func noteEditors(sandbox *choristerv1alpha1.ChoSandbox, editors map[string]time.Time) {
	now := metav1.NowMicro() // The clock that also says when a request read the sandbox. The webhook can run on another node.
	for user, since := range editors {
		if known, ok := sandbox.Status.Editors[user]; ok && known.Since.Time.Before(since) {
			since = known.Since.Time
		}
		if sandbox.Status.Editors == nil {
			sandbox.Status.Editors = map[string]choristerv1alpha1.SandboxEditor{}
		}
		sandbox.Status.Editors[user] = choristerv1alpha1.SandboxEditor{Since: metav1.NewMicroTime(since), Last: now}
	}
}

// noteNetworkEditors does the same for a ChoNetwork in a sandbox, which has its record in its own status: that
// is known from now on, or nil if the network goes. For the first, network has to be as it was read. This comes before that, so that no change is on record there
// without its editor here.
func noteNetworkEditors(ctx context.Context, c client.Client, network *choristerv1alpha1.ChoNetwork, known *choristerv1alpha1.AuditedComponent, editors map[string]time.Time) error {
	list := &choristerv1alpha1.ChoSandboxList{}
	if err := c.List(ctx, list); err != nil {
		return err
	}
	// It can be gone at any moment, and nobody puts its end on record: it came while the webhooks were off, and is being deleted
	// before chorister could keep it. If the sandbox doesn't know it yet, it mustn't miss it later either.
	goesUnseen := !network.DeletionTimestamp.IsZero() && !controllerutil.ContainsFinalizer(network, choristerv1alpha1.NetworkFinalizer)
	for i := range list.Items {
		sandbox := &list.Items[i]
		if ownership.ForSandbox(sandbox).Namespace != network.Namespace {
			continue
		}
		before := sandbox.DeepCopy()
		ours := editorsSealed(sandbox)
		noteEditors(sandbox, editors)
		component := networkPrefix + network.Name
		old, there := sandbox.Status.Components[component]
		if known == nil {
			delete(sandbox.Status.Components, component)
		} else if goesUnseen && old.UID != known.UID {
			// One that it knows and that has lost its finalizer stays on the list: somebody took that away.
		} else if !there || old.UID != known.UID || old.Generation != known.Generation {
			noteComponent(sandbox, component, *known)
		}
		if equality.Semantic.DeepEqual(before.Status, sandbox.Status) {
			continue
		}
		if ours { // If not, checkEditors puts that on record.
			sealEditors(sandbox)
		}
		if known != nil {
			// The cache can still have a ChoNetwork whose end is on record here. Put back, it would look like one that somebody
			// took away past chorister. So the API server has to have this version of it now. If its end is noted after this, the
			// patch below fails, because it is for the version of the sandbox from before.
			if err := c.Status().Update(ctx, network.DeepCopy(), client.DryRunAll); err != nil {
				return err
			}
		}
		if err := c.Status().Patch(ctx, sandbox, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	return nil
}

// sandboxNow asks the API server itself, because a cache can be older than what was just noted. The one
// that is meant may be gone, and another one there.
func (r *ChoPromotionRequestReconciler) sandboxNow(ctx context.Context, known *choristerv1alpha1.ChoSandbox) (*choristerv1alpha1.ChoSandbox, error) {
	var reader client.Reader = r.Client
	if r.APIReader != nil {
		reader = r.APIReader
	}
	now := &choristerv1alpha1.ChoSandbox{}
	if err := reader.Get(ctx, client.ObjectKeyFromObject(known), now); err != nil {
		return nil, err
	}
	if now.UID != known.UID {
		return nil, fmt.Errorf("sandbox %s was made again just now", known.Name)
	}
	return now, nil
}

// editorsOf returns who changed something in the sandbox that isn't in production.
func (r *ChoPromotionRequestReconciler) editorsOf(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox) ([]choristerv1alpha1.ContentEditor, error) {
	now, err := r.sandboxNow(ctx, sandbox)
	if err != nil {
		return nil, err
	}
	if !editorsSealed(now) { // since checkEditors looked
		noteEditors(now, map[string]time.Time{choristerv1alpha1.UnknownEditor: time.Now()})
	}
	var editors []choristerv1alpha1.ContentEditor
	for _, user := range slices.Sorted(maps.Keys(now.Status.Editors)) {
		editors = append(editors, choristerv1alpha1.ContentEditor{User: user, Since: now.Status.Editors[user].Since})
	}
	return editors, nil
}

// forgetEditors is forgetPromoted for the sandbox of pr, before that is completed. If the sandbox is gone
// or refused, there is nothing to forget.
func (r *ChoPromotionRequestReconciler) forgetEditors(ctx context.Context, pr *choristerv1alpha1.ChoPromotionRequest) error {
	if pr.Status.Content.ReadAt == nil {
		return nil
	}
	sandbox, err := r.checkSandbox(ctx, pr, SandboxNamespace(pr.Spec.Application, pr.Spec.Domain, pr.Spec.Sandbox))
	if ownership.IsRefused(err) {
		return nil
	} else if err != nil {
		return err
	}
	if sandbox, err = r.sandboxNow(ctx, sandbox); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !editorsSealed(sandbox) {
		return nil // checkEditors puts that on record. Until the next promotion, nobody is forgotten.
	}
	before := sandbox.DeepCopy()
	forgetPromoted(sandbox, *pr.Status.Content.ReadAt)
	if equality.Semantic.DeepEqual(before.Status, sandbox.Status) {
		return nil
	}
	sealEditors(sandbox)
	return client.IgnoreNotFound(r.Status().Patch(ctx, sandbox, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})))
}

// forgetPromoted takes those out of the editors of a sandbox whose changes are all in production: a
// promotion of what chorister read there at readAt is complete.
func forgetPromoted(sandbox *choristerv1alpha1.ChoSandbox, readAt metav1.MicroTime) {
	for user, e := range sandbox.Status.Editors {
		if !e.Last.After(readAt.Time) {
			delete(sandbox.Status.Editors, user)
		} else if e.Since.Time.Before(readAt.Time) {
			e.Since = readAt
			sandbox.Status.Editors[user] = e
		}
	}
}
