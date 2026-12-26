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
	"maps"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Who changed something in a sandbox can't approve its promotion. The notes of the webhook about that go
// once the audit log has them, so the status of the ChoSandbox keeps the names, until what they did is in
// production.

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

// noteNetworkEditors does the same for a ChoNetwork in a sandbox, which has its record in its own status.
// This comes before that, so that no change is on record there without its editor here.
func noteNetworkEditors(ctx context.Context, c client.Client, network *choristerv1alpha1.ChoNetwork, editors map[string]time.Time) error {
	if len(editors) == 0 {
		return nil
	}
	list := &choristerv1alpha1.ChoSandboxList{}
	if err := c.List(ctx, list); err != nil {
		return err
	}
	for i := range list.Items {
		sandbox := &list.Items[i]
		if ownership.ForSandbox(sandbox).Namespace != network.Namespace {
			continue
		}
		before := sandbox.DeepCopy()
		noteEditors(sandbox, editors)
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
	before := sandbox.DeepCopy()
	forgetPromoted(sandbox, *pr.Status.Content.ReadAt)
	if equality.Semantic.DeepEqual(before.Status, sandbox.Status) {
		return nil
	}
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
