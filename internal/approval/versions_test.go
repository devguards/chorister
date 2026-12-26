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
	"testing"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/vouch/vouchtest"
)

// What earlier versions of chorister sealed stays good, see vouchtest.
func TestSealsFromBefore(t *testing.T) {
	type promotion = v1.ChoPromotionRequest
	vouchtest.Keeps(t, "approval", promotion{Status: v1.ChoPromotionRequestStatus{Approvals: make([]v1.PromotionApproval, 1)}},
		func(pr *promotion) string {
			a := &pr.Status.Approvals[0]
			a.Seal = vouch.Seal(approvalParts(pr, *a))
			return a.Seal
		},
		func(pr *promotion) bool { return Sealed(pr, pr.Status.Approvals[0]) })
	vouchtest.Keeps(t, "rejection", promotion{Status: v1.ChoPromotionRequestStatus{Rejection: &v1.PromotionRejection{}}},
		func(pr *promotion) string { SealRejection(pr); return pr.Status.Rejection.Seal }, RejectionSealed)

	vouchtest.Keeps(t, "content", promotion{Status: v1.ChoPromotionRequestStatus{Content: &v1.PromotionContent{}}},
		func(pr *promotion) string { SealContent(pr); return pr.Status.ContentSeal },
		func(pr *promotion) bool { return CheckContent(pr) == nil })

	type request = v1.ChoOpeningRequest
	vouchtest.Keeps(t, "opening-approval", request{Status: v1.ChoOpeningRequestStatus{Approvals: make([]v1.PromotionApproval, 1)}},
		func(req *request) string {
			SealOpening(req, &req.Status.Approvals[0])
			return req.Status.Approvals[0].Seal
		},
		func(req *request) bool { return OpeningSealed(req, req.Status.Approvals[0]) })
	vouchtest.Keeps(t, "opening-rejection", request{Status: v1.ChoOpeningRequestStatus{Rejection: &v1.PromotionRejection{}}},
		func(req *request) string { SealOpeningRejection(req); return req.Status.Rejection.Seal }, OpeningRejectionSealed)

	type noted struct {
		Membership v1.ChoDomainMembership `json:"membership"`
		Note       written                `json:"note"`
	}
	type askedFor struct {
		Promotion promotion `json:"promotion"`
		Note      asked     `json:"note"`
	}
	vouchtest.Keeps(t, "promotion-asked-by", askedFor{},
		func(r *askedFor) string { r.Note.Seal = vouch.Seal(r.Note.parts(&r.Promotion)); return r.Note.Seal },
		func(r *askedFor) bool { return vouch.Good(r.Note.Seal, r.Note.parts(&r.Promotion)) })
	vouchtest.Keeps(t, "written-by", noted{},
		func(n *noted) string { n.Note.Seal = vouch.Seal(n.Note.parts(&n.Membership)); return n.Note.Seal },
		func(n *noted) bool { return vouch.Good(n.Note.Seal, n.Note.parts(&n.Membership)) })
}
