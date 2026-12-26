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

// The finalizers that keep a deleted object until its deletion is in the audit log, and chorister has cleaned up.
const (
	ApplicationFinalizer         = "chorister.dev/application-cleanup"
	ClusterFinalizer             = "chorister.dev/cluster-audit"
	SandboxFinalizer             = "chorister.dev/sandbox-cleanup"
	MembershipFinalizer          = "chorister.dev/membership-access"
	NetworkFinalizer             = "chorister.dev/network-audit"
	PromotionFinalizer           = "chorister.dev/promotion-audit"
	OpeningFinalizer             = "chorister.dev/opening-audit"
	VulnerabilityReportFinalizer = "chorister.dev/report-audit"
)

// AuditFinalizer returns the finalizer that the webhook gives an object of this kind at its creation. The controller
// comes about a second later, and what is gone by then would leave no event. It is empty for the components whose
// changes the ChoSandbox notes: a promotion makes those in production, and has them in its own events.
func AuditFinalizer(kind string) string {
	switch kind {
	case "ChoApplication":
		return ApplicationFinalizer
	case "ChoCluster":
		return ClusterFinalizer
	case "ChoSandbox":
		return SandboxFinalizer
	case "ChoDomainMembership":
		return MembershipFinalizer
	case "ChoNetwork":
		return NetworkFinalizer
	case "ChoPromotionRequest":
		return PromotionFinalizer
	case "ChoOpeningRequest":
		return OpeningFinalizer
	case "ChoVulnerabilityReport":
		return VulnerabilityReportFinalizer
	}
	return ""
}
