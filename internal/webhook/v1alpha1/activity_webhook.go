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
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

const validateActivityPath = "/validate-chorister-dev-v1alpha1-activity"

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-activity,mutating=false,failurePolicy=fail,sideEffects=NoneOnDryRun,groups=chorister.dev,resources=chocomputes;chodatabases;choqueues;chocaches;chostorages;chonetworks,verbs=create;update;delete,versions=v1alpha1,name=vactivity-v1alpha1.kb.io,admissionReviewVersions=v1

// activityRecorder notes when somebody last worked in a sandbox, because one that nobody
// uses is removed after some days. Whoever works there may not write that, and it
// doesn't matter which tool they use.
type activityRecorder struct {
	controllerUser string
	client         client.Client
}

// sameActivity is how old the note may get while somebody works, so that a file with
// twenty components doesn't write it twenty times.
const sameActivity = time.Minute

// Handle implements admission.Handler. It refuses a change that it can't note: the sandbox
// could otherwise be removed although somebody uses it.
func (r *activityRecorder) Handle(ctx context.Context, req admission.Request) admission.Response {
	if req.DryRun != nil && *req.DryRun || byController(r.controllerUser, req.UserInfo) {
		return admission.Allowed("")
	}
	list := &choristerv1alpha1.ChoSandboxList{}
	if err := r.client.List(ctx, list); err != nil {
		return admission.Errored(http.StatusInternalServerError, fmt.Errorf("look for the sandbox: %w", err))
	}
	for i := range list.Items {
		sandbox := &list.Items[i]
		if ownership.ForSandbox(sandbox).Namespace != req.Namespace || !sandbox.DeletionTimestamp.IsZero() {
			continue
		}
		if last := sandbox.Status.LastApplyTime; last != nil && time.Since(last.Time) < sameActivity {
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
