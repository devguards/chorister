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

package v1alpha1

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const (
	validateActivityPath = "/validate-chorister-dev-v1alpha1-activity"
	validateClaimPath    = "/validate-core-v1-claim-deletion"
)

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-activity,mutating=false,failurePolicy=fail,sideEffects=NoneOnDryRun,groups=chorister.dev,resources=chocomputes;chodatabases;choqueues;chocaches;chostorages;chonetworks,verbs=create;update;delete,versions=v1alpha1,name=vactivity-v1alpha1.kb.io,admissionReviewVersions=v1

// activityRecorder notes when somebody last worked in a sandbox, because one that nobody
// uses is removed after some days. Whoever works there may not write that, and it
// doesn't matter which tool they use. It also notes who deletes a component, because that
// can't be written on the component any more.
type activityRecorder struct {
	controllerUser string
	client         client.Client
	reader         client.Reader // not from a cache
}

const (
	// sameActivity is how old the note may get while somebody works, so that a file with
	// twenty components doesn't write it twenty times.
	sameActivity = time.Minute

	// maxDeletions is from how many notes on those about one name by one user become one. As
	// long as the audit log can be written, they don't get that many.
	maxDeletions = 100
)

// Handle implements admission.Handler. It refuses a change that it can't note: the sandbox
// could otherwise be removed although somebody uses it, or nobody would know who took what
// out of it.
func (r *activityRecorder) Handle(ctx context.Context, req admission.Request) admission.Response {
	own := byController(r.controllerUser, req.UserInfo)
	// A promotion brings ChoNetworks too, and has its own note about those it removes. In a sandbox another webhook notes
	// who deletes them.
	deletes := req.Operation == admissionv1.Delete && (isComponent(req.Kind.Kind) || req.Kind.Kind == "ChoNetwork" && !own)
	if req.DryRun != nil && *req.DryRun || own && !deletes {
		return admission.Allowed("")
	}
	sandboxes, err := sandboxesOf(ctx, r.client, req.Namespace)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	if deletes && len(sandboxes) == 0 {
		if err := r.noteInProduction(ctx, req, own); err != nil {
			editslog.Error(err, "Could not note who deletes a component in production", "namespace", req.Namespace)
			return admission.Errored(http.StatusInternalServerError, fmt.Errorf("note for the audit log who deletes this: %w", err))
		}
	}
	for i := range sandboxes {
		sandbox := &sandboxes[i]
		ends := !sandbox.DeletionTimestamp.IsZero()
		// Kubernetes deletes what is in the namespace of a sandbox that ends.
		withSandbox := ends && strings.HasPrefix(req.UserInfo.Username, "system:serviceaccount:kube-system:")
		if deletes && isComponent(req.Kind.Kind) && !withSandbox {
			if err := r.noteDeletion(ctx, sandbox, req, own); err != nil {
				editslog.Error(err, "Could not note who deletes a component", "sandbox", sandbox.Name, "namespace", sandbox.Namespace)
				return admission.Errored(http.StatusInternalServerError, fmt.Errorf("note for the audit log who deletes this: %w", err))
			}
		}
		if last := sandbox.Status.LastApplyTime; own || ends || last != nil && time.Since(last.Time) < sameActivity {
			continue
		}
		patch := fmt.Sprintf(`{"status":{"lastApplyTime":%q}}`, time.Now().UTC().Format(time.RFC3339))
		if err := r.client.Status().Patch(ctx, sandbox, client.RawPatch("application/merge-patch+json", []byte(patch))); client.IgnoreNotFound(err) != nil {
			editslog.Error(err, "Could not note that a sandbox is used", "sandbox", sandbox.Name, "namespace", sandbox.Namespace)
			return admission.Errored(http.StatusInternalServerError, fmt.Errorf("note that sandbox %s is used: %w", sandbox.Name, err))
		}
	}
	return admission.Allowed("")
}

// sandboxesOf returns the sandboxes whose namespace this is: one, or none if it is another
// namespace or the sandbox is known to another cluster only.
func sandboxesOf(ctx context.Context, c client.Reader, namespace string) ([]choristerv1alpha1.ChoSandbox, error) {
	list := &choristerv1alpha1.ChoSandboxList{}
	if err := c.List(ctx, list); err != nil {
		return nil, fmt.Errorf("look for the sandbox: %w", err)
	}
	return slices.DeleteFunc(list.Items, func(s choristerv1alpha1.ChoSandbox) bool {
		return ownership.ForSandbox(&s).Namespace != namespace
	}), nil
}

// noteDeletion notes in the status of a sandbox who deletes a component in it.
func (r *activityRecorder) noteDeletion(ctx context.Context, sandbox *choristerv1alpha1.ChoSandbox, req admission.Request, own bool) error {
	// The name isn't in the request when many objects are deleted at once.
	var old auditedObject
	if err := old.parse(req.OldObject.Raw); err != nil {
		return err
	}
	if !old.Metadata.DeletionTimestamp.IsZero() {
		return nil // It goes already, and not because of this request.
	}
	note := choristerv1alpha1.ComponentDeletion{
		Component:  req.Kind.Kind + "/" + old.Metadata.Name,
		UID:        old.Metadata.UID,
		User:       req.UserInfo.Username,
		At:         metav1.Now(),
		Generation: old.Metadata.Generation,
	}
	if notes := edits.Of(old.typed(req.Kind.Kind)); len(notes) > 0 {
		note.Notes = edits.Encode(old.typed(req.Kind.Kind), notes)
	}
	if own {
		note.User = edits.Controller
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		fresh := &choristerv1alpha1.ChoSandbox{}
		if err := r.reader.Get(ctx, client.ObjectKeyFromObject(sandbox), fresh); err != nil {
			return client.IgnoreNotFound(err)
		}
		if slices.ContainsFunc(fresh.Status.Deletions, func(d choristerv1alpha1.ComponentDeletion) bool {
			return d.UID == note.UID && d.User != note.User
		}) && r.goesAlready(ctx, req, old.Metadata.Name, note.UID) {
			return nil
		}
		before := fresh.DeepCopy()
		fresh.Status.Deletions = addDeletion(fresh, note)
		return client.IgnoreNotFound(r.client.Status().Patch(ctx, fresh, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})))
	})
}

// The API server asks only about the namespaces of domains, see config/webhook/kustomization.yaml. If
// nobody answers, the claim goes, and nobody knows who deleted it: a volume claim is no kind of
// chorister's, and cleaning up has to work while chorister is down.
// +kubebuilder:webhook:path=/validate-core-v1-claim-deletion,mutating=false,failurePolicy=ignore,sideEffects=NoneOnDryRun,timeoutSeconds=5,groups="",resources=persistentvolumeclaims,verbs=delete,versions=v1,name=vclaimdeletion-v1.kb.io,admissionReviewVersions=v1

// claimRecorder notes who deletes a volume claim in production, with the data on it. It never
// refuses: the admission policy "volumes" says who may, and has said so before this is asked.
type claimRecorder struct{ *activityRecorder }

// Handle implements admission.Handler.
func (r claimRecorder) Handle(ctx context.Context, req admission.Request) admission.Response {
	if req.DryRun != nil && *req.DryRun {
		return admission.Allowed("")
	}
	if err := r.noteInProduction(ctx, req, byController(r.controllerUser, req.UserInfo)); err != nil {
		editslog.Error(err, "Could not note who deletes a volume claim in production", "namespace", req.Namespace)
	}
	return admission.Allowed("")
}

// noteInProduction notes in the status of an application who deletes something in the namespace
// of one of its domains. It does nothing in other namespaces.
func (r *activityRecorder) noteInProduction(ctx context.Context, req admission.Request, own bool) error {
	ns := &corev1.Namespace{}
	if err := r.client.Get(ctx, client.ObjectKey{Name: req.Namespace}, ns); err != nil {
		return client.IgnoreNotFound(err)
	}
	owner := strings.Split(ns.Annotations[ownership.Annotation], "/")
	if len(owner) != 3 || owner[0] != applicationKind {
		return nil
	}
	if !ns.DeletionTimestamp.IsZero() && strings.HasPrefix(req.UserInfo.Username, "system:serviceaccount:kube-system:") {
		return nil // Kubernetes deletes what is in there, for whoever deleted the namespace.
	}
	// The name isn't in the request when many objects are deleted at once.
	var old auditedObject
	if err := old.parse(req.OldObject.Raw); err != nil {
		return err
	}
	if !old.Metadata.DeletionTimestamp.IsZero() {
		return nil // It goes already, and not because of this request.
	}
	note := choristerv1alpha1.ProductionDeletion{
		UID:    old.Metadata.UID,
		Object: req.Kind.Kind + "/" + ns.Name + "/" + old.Metadata.Name,
		User:   req.UserInfo.Username,
		At:     metav1.Now(),
	}
	if own {
		note.User = edits.Controller
	}
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		app := &choristerv1alpha1.ChoApplication{}
		if err := r.reader.Get(ctx, client.ObjectKey{Namespace: owner[1], Name: owner[2]}, app); err != nil {
			return client.IgnoreNotFound(err)
		}
		if slices.ContainsFunc(app.Status.Deletions, func(d choristerv1alpha1.ProductionDeletion) bool {
			return d.UID == note.UID && d.User != note.User
		}) && r.goesAlready(ctx, req, old.Metadata.Name, note.UID) {
			return nil
		}
		before := app.DeepCopy()
		edits.SealProduction(app, &note)
		// The API server can ask twice about one deletion.
		app.Status.Deletions = append(slices.DeleteFunc(app.Status.Deletions, func(d choristerv1alpha1.ProductionDeletion) bool {
			return d.UID == note.UID && d.User == note.User
		}), note)
		return client.IgnoreNotFound(r.client.Status().Patch(ctx, app, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})))
	})
}

// goesAlready tells whether an object is being deleted, or gone, as the API server has it now. The
// copy in a request can be a moment older: the API server first asks with one from its cache. Without
// this second look the last of two people who delete the same object at once would be named for it.
func (r *activityRecorder) goesAlready(ctx context.Context, req admission.Request, name string, uid types.UID) bool {
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(schema.GroupVersionKind(req.Kind))
	if err := r.reader.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: name}, obj); err != nil {
		return apierrors.IsNotFound(err) // Otherwise nobody knows, and a name too many is better than none.
	}
	return obj.UID != uid || !obj.DeletionTimestamp.IsZero()
}

// addDeletion returns the notes of sandbox with this one after the others, sealed. The API server can ask twice about one deletion.
func addDeletion(sandbox *choristerv1alpha1.ChoSandbox, note choristerv1alpha1.ComponentDeletion) []choristerv1alpha1.ComponentDeletion {
	list := slices.DeleteFunc(slices.Clone(sandbox.Status.Deletions), func(d choristerv1alpha1.ComponentDeletion) bool {
		return d.UID == note.UID && d.User == note.User
	})
	if len(list) >= maxDeletions {
		if i := slices.IndexFunc(list, func(d choristerv1alpha1.ComponentDeletion) bool {
			return d.User == note.User && d.Component == note.Component
		}); i >= 0 {
			note.Earlier += list[i].Earlier + 1
			if edits.DeletionSealed(sandbox, list[i]) {
				note.EarlierEditors = append(note.EarlierEditors, list[i].EarlierEditors...)
				for _, e := range edits.OfNotes(list[i].Notes) {
					note.EarlierEditors = append(note.EarlierEditors, e.User)
				}
			} else {
				note.EarlierEditors = append(note.EarlierEditors, choristerv1alpha1.UnknownEditor)
			}
			slices.Sort(note.EarlierEditors)
			note.EarlierEditors = slices.Compact(note.EarlierEditors)
			list = slices.Delete(list, i, i+1)
		}
	}
	edits.SealDeletion(sandbox, &note)
	return append(list, note)
}
