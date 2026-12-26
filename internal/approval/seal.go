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

package approval

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// Seal marks a, an approval of pr that the webhook is about to admit, as admitted, under the
// rules that the application has now, with what others should know about the approver.
func Seal(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, a *choristerv1alpha1.PromotionApproval) error {
	app, err := applicationOf(ctx, c, pr)
	if err != nil {
		return err
	}
	standing, err := StandingOf(ctx, c, pr, *a, time.Now())
	if err != nil {
		return err
	}
	a.ApplicationGeneration, a.Remark = app.Generation, redact.Join(remarksOn(pr, standing.remark.told), " ")
	a.Seal = vouch.Seal(approvalParts(pr, *a))
	return nil
}

// FullRemark is the remark on a, an approval of pr, with the name of the membership and of who wrote it. That is for the
// audit log: fewer people read it than the request. If the membership isn't as it was any more, it is the one in the request.
func FullRemark(ctx context.Context, c client.Client, pr *choristerv1alpha1.ChoPromotionRequest, a choristerv1alpha1.PromotionApproval) (string, error) {
	standing, err := StandingOf(ctx, c, pr, a, time.Now())
	if err != nil || standing.remark.full == "" {
		return a.Remark, err
	}
	return redact.Join(remarksOn(pr, standing.remark.full), " "), nil
}

// remarksOn returns what others should know about an approval of pr, beginning with that about the membership.
func remarksOn(pr *choristerv1alpha1.ChoPromotionRequest, onMembership string) []string {
	var remarks []string
	if onMembership != "" {
		remarks = append(remarks, onMembership)
	}
	if pr.Status.Content == nil {
		return remarks
	}
	for _, e := range pr.Status.Content.Editors {
		if e.User == choristerv1alpha1.UnknownEditor {
			remarks = append(remarks, "chorister doesn't know everybody who changed the sandbox, because its webhook was off, or an older version that did not keep that ran then. The approver can be one of them.")
		} else if opening.IsServiceAccount(e.User) {
			remarks = append(remarks, opening.WrittenByAccount(e.User))
		}
	}
	return remarks
}

// Sealed reports whether the webhook admitted a, for pr as it is now.
func Sealed(pr *choristerv1alpha1.ChoPromotionRequest, a choristerv1alpha1.PromotionApproval) bool {
	return vouch.Good(a.Seal, approvalParts(pr, a))
}

// SealRejection marks the rejection of pr as admitted.
func SealRejection(pr *choristerv1alpha1.ChoPromotionRequest) {
	pr.Status.Rejection.Seal = vouch.Seal(rejectionParts(pr))
}

// RejectionSealed reports whether the webhook admitted the rejection of pr.
func RejectionSealed(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	return vouch.Good(pr.Status.Rejection.Seal, rejectionParts(pr))
}

// OfLater tells whether a says that a later version of chorister admitted it. It doesn't count here.
func OfLater(pr *choristerv1alpha1.ChoPromotionRequest, a choristerv1alpha1.PromotionApproval) bool {
	return vouch.NamesLater(a.Seal, approvalParts(pr, a))
}

// RejectionOfLater says the same of the rejection of pr.
func RejectionOfLater(pr *choristerv1alpha1.ChoPromotionRequest) bool {
	return pr.Status.Rejection != nil && vouch.NamesLater(pr.Status.Rejection.Seal, rejectionParts(pr))
}

// WhyUnsealed says what it means that the webhook didn't admit a.
func WhyUnsealed(pr *choristerv1alpha1.ChoPromotionRequest, a choristerv1alpha1.PromotionApproval) string {
	return vouch.NoSeal(time.Now(), a.Seal, approvalParts(pr, a))
}

// WhyRejectionUnsealed says the same of the rejection of pr, which can be missing.
func WhyRejectionUnsealed(pr *choristerv1alpha1.ChoPromotionRequest) string {
	if pr.Status.Rejection == nil {
		return vouch.NoSeal(time.Now(), "", nil)
	}
	return vouch.NoSeal(time.Now(), pr.Status.Rejection.Seal, rejectionParts(pr))
}

// contentParts has all of the content and the spec, so that a new field in there can't be forgotten.
func contentParts(pr *choristerv1alpha1.ChoPromotionRequest) vouch.Parts {
	return vouch.Parts{append([]string{"content of a promotion"}, about(pr)...)}
}

// SealContent seals what the approvers see and who can't be one of them. While the webhooks are off, somebody who changed the
// sandbox could take their name out there and then approve, and that approval would have a good seal.
func SealContent(pr *choristerv1alpha1.ChoPromotionRequest) {
	pr.Status.ContentSeal = vouch.Seal(contentParts(pr))
}

// CheckContent returns an error if chorister didn't write the content of pr.
func CheckContent(pr *choristerv1alpha1.ChoPromotionRequest) error {
	if pr.Status.Content == nil || vouch.Good(pr.Status.ContentSeal, contentParts(pr)) {
		return nil
	}
	return fmt.Errorf("status.content, what this request promotes and who changed that, isn't as chorister wrote it: %s", vouch.NoSeal(time.Now(), pr.Status.ContentSeal, contentParts(pr)))
}

// approvalParts and rejectionParts have an empty second list for the restorePoints of the content, which are in its JSON.
func approvalParts(pr *choristerv1alpha1.ChoPromotionRequest, a choristerv1alpha1.PromotionApproval) vouch.Parts {
	return vouch.Parts{append([]string{"approval", a.Approver, a.Role, a.ApprovedAt.UTC().Format(time.RFC3339), strconv.FormatInt(a.ApplicationGeneration, 10), a.Remark}, about(pr)...), {}}
}

func rejectionParts(pr *choristerv1alpha1.ChoPromotionRequest) vouch.Parts {
	r := pr.Status.Rejection
	return vouch.Parts{append([]string{"rejection", r.RejectedBy, r.Role, r.RejectedAt.UTC().Format(time.RFC3339)}, about(pr)...), {}}
}

// about is what a decision is about. The UID differs for a request that somebody makes again
// under the same name.
func about(pr *choristerv1alpha1.ChoPromotionRequest) []string {
	what, _ := json.Marshal([]any{pr.Spec, pr.Status.Content})
	return []string{string(pr.UID), pr.Namespace, pr.Name, string(what)}
}
