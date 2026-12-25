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
	"encoding/json"
	"net/http"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const mutateBackupJobPath = "/mutate-batch-v1-job-backup"

// The API server asks only for Jobs with the label of StackGres' backups in the namespaces of domains,
// see config/webhook/kustomization.yaml. If nobody answers, the Job stays as it is, and its
// pod is refused as before.
// +kubebuilder:webhook:path=/mutate-batch-v1-job-backup,mutating=true,failurePolicy=ignore,sideEffects=None,groups=batch,resources=jobs,verbs=create,versions=v1,name=mbackupjob-v1.kb.io,admissionReviewVersions=v1

// backupJobs completes the Jobs that StackGres makes for an SGBackup. Their container doesn't say
// that it gives up the rights which the namespaces of domains let no pod keep, and StackGres
// has no setting for that, so no backup would ever start. It only takes rights away.
type backupJobs struct{}

// Handle implements admission.Handler.
func (backupJobs) Handle(_ context.Context, req admission.Request) admission.Response {
	job := &unstructured.Unstructured{} // It writes back only what it changes.
	if err := json.Unmarshal(req.Object.Raw, &job.Object); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	owner := metav1.GetControllerOf(job)
	// StackGres runs outside the domains, and nobody else's Jobs are chorister's business.
	operator := strings.HasPrefix(req.UserInfo.Username, "system:serviceaccount:") && len(req.UserInfo.Extra[podOfToken]) > 0 &&
		!strings.HasPrefix(req.UserInfo.Username, "system:serviceaccount:"+req.Namespace+":")
	if !operator || job.GetLabels()["stackgres.io/backup"] != "true" || owner == nil || owner.Kind != "SGBackup" || !strings.HasPrefix(owner.APIVersion, "stackgres.io/") {
		return admission.Allowed("")
	}
	for _, field := range []string{"initContainers", "containers"} {
		path := []string{"spec", "template", "spec", field}
		containers, found, err := unstructured.NestedSlice(job.Object, path...)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		for i := range containers {
			if container, ok := containers[i].(map[string]any); ok {
				restrict(container)
			}
		}
		if found {
			if err := unstructured.SetNestedSlice(job.Object, containers, path...); err != nil {
				return admission.Errored(http.StatusBadRequest, err)
			}
		}
	}
	changed, err := json.Marshal(job.Object)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	return admission.PatchResponseFromRaw(req.Object.Raw, changed)
}

// restrict adds what the Pod Security level "restricted" asks of each container.
func restrict(container map[string]any) {
	has, ok := container["securityContext"].(map[string]any)
	if !ok {
		has = map[string]any{}
		container["securityContext"] = has
	}
	has["allowPrivilegeEscalation"] = false
	has["capabilities"] = map[string]any{"drop": []any{"ALL"}}
	if has["seccompProfile"] == nil {
		has["seccompProfile"] = map[string]any{"type": "RuntimeDefault"}
	}
}
