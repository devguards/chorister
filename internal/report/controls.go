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
package report

import "strings"

// Control is one control of a public framework, by number and title.
type Control struct {
	Framework string
	ID        string
	Title     string // Criteria of SOC 2 have no titles, so there it is that of their series.
}

const (
	frameworkSOC2 = "SOC 2 (2017 Trust Services Criteria)"
	frameworkISO  = "ISO/IEC 27001:2022, Annex A"
	frameworkCIS  = "CIS Kubernetes Benchmark v2.0.1"
)

// ControlsNote stands at the top of the report.
const ControlsNote = "A check supports the controls named with it; it doesn't satisfy them. " +
	"It looks at the parts of this cluster that its evidence names, at one moment. " +
	"Which controls a check supports is chorister's own judgement. " +
	"Whether a control is met is for an auditor to decide, who also needs evidence about people and processes. " +
	"Frameworks: " + frameworkSOC2 + "; " + frameworkISO + "; " + frameworkCIS + "."

// Titles of the three series of SOC 2 criteria used here.
const (
	seriesAccess     = "Logical and Physical Access Controls"
	seriesOperations = "System Operations"
	seriesChange     = "Change Management"
	seriesAvailable  = "Additional Criteria for Availability"
)

var (
	soc2CC61 = Control{frameworkSOC2, "CC6.1", seriesAccess}
	soc2CC62 = Control{frameworkSOC2, "CC6.2", seriesAccess}
	soc2CC63 = Control{frameworkSOC2, "CC6.3", seriesAccess}
	soc2CC66 = Control{frameworkSOC2, "CC6.6", seriesAccess}
	soc2CC67 = Control{frameworkSOC2, "CC6.7", seriesAccess}
	soc2CC71 = Control{frameworkSOC2, "CC7.1", seriesOperations}
	soc2CC72 = Control{frameworkSOC2, "CC7.2", seriesOperations}
	soc2CC81 = Control{frameworkSOC2, "CC8.1", seriesChange}
	soc2A12  = Control{frameworkSOC2, "A1.2", seriesAvailable}

	isoAccessRights     = Control{frameworkISO, "A.5.18", "Access rights"}
	isoAccessRestricted = Control{frameworkISO, "A.8.3", "Information access restriction"}
	isoVulnerabilities  = Control{frameworkISO, "A.8.8", "Management of technical vulnerabilities"}
	isoConfiguration    = Control{frameworkISO, "A.8.9", "Configuration management"}
	isoBackup           = Control{frameworkISO, "A.8.13", "Information backup"}
	isoLogging          = Control{frameworkISO, "A.8.15", "Logging"}
	isoMonitoring       = Control{frameworkISO, "A.8.16", "Monitoring activities"}
	isoNetworks         = Control{frameworkISO, "A.8.20", "Networks security"}
	isoSegregation      = Control{frameworkISO, "A.8.22", "Segregation of networks"}
	isoCryptography     = Control{frameworkISO, "A.8.24", "Use of cryptography"}
	isoChange           = Control{frameworkISO, "A.8.32", "Change management"}
)

// supportedControls says which controls each check supports, by the name of the check.
// It is the only place for that: the report and SECURITY_COMPLIANCE.md follow it, and a
// test fails for a check without an entry. Where the numbers were looked up is in
// SECURITY_COMPLIANCE.md. One that two public sources don't agree on doesn't belong here.
var supportedControls = map[string][]Control{
	// The level "restricted" of the Pod Security Standards refuses each of these.
	"pod-security-restricted": {
		soc2CC71, isoConfiguration,
		{frameworkCIS, "5.2.1", "Ensure that the cluster has at least one active policy control mechanism in place"},
		{frameworkCIS, "5.2.2", "Minimize the admission of privileged containers"},
		{frameworkCIS, "5.2.3", "Minimize the admission of containers wishing to share the host process ID namespace"},
		{frameworkCIS, "5.2.4", "Minimize the admission of containers wishing to share the host IPC namespace"},
		{frameworkCIS, "5.2.5", "Minimize the admission of containers wishing to share the host network namespace"},
		{frameworkCIS, "5.2.6", "Minimize the admission of containers with allowPrivilegeEscalation"},
		{frameworkCIS, "5.2.7", "Minimize the admission of root containers"},
		{frameworkCIS, "5.2.8", "Minimize the admission of containers with the NET_RAW capability"},
		{frameworkCIS, "5.2.9", "Minimize the admission of containers with capabilities assigned"},
		{frameworkCIS, "5.2.10", "Minimize the admission of Windows HostProcess containers"},
		{frameworkCIS, "5.2.11", "Minimize the admission of HostPath volumes"},
		{frameworkCIS, "5.2.12", "Minimize the admission of containers which use HostPorts"},
		{frameworkCIS, "5.6.2", "Ensure that the seccomp profile is set to docker/default in your Pod definitions"},
	},
	"network-default-deny": {
		soc2CC61, soc2CC66, isoNetworks, isoSegregation,
		{frameworkCIS, "5.3.2", "Ensure that all Namespaces have NetworkPolicies defined"},
	},
	// The rules keep others from changing network policies, access and components.
	"admission-rules-installed": {soc2CC61, soc2CC63, soc2CC81, isoAccessRights, isoConfiguration, isoChange},
	OwnProtectionControl:        {soc2CC61, soc2CC72, isoConfiguration},
	"only-admins-bypass-rules":  {soc2CC61, soc2CC63, isoAccessRights, isoAccessRestricted},
	// The benchmark's own controls on encryption at rest are about etcd, not volumes.
	"volumes-encrypted": {soc2CC61, isoCryptography},
	// That one can be restored isn't tried.
	BackupsControl: {soc2A12, isoBackup},
	// Its result would be about the benchmark as a whole, which has no number.
	"kube-bench-result": {soc2CC71, isoConfiguration},
	"traffic-encrypted": {soc2CC67, isoNetworks, isoCryptography},
	// About chorister, not about a control: which settings have no effect.
	"spec-enforced":  {},
	"images-scanned": {soc2CC71, isoVulnerabilities},
	// The benchmark's own controls on audit logs are about the API server's, not chorister's.
	"audit-log-stored":          {soc2CC72, isoLogging},
	"audit-log-access":          {soc2CC61, isoAccessRestricted, isoLogging},
	"runtime-monitoring":        {soc2CC72, isoMonitoring},
	"restricted-access-expires": {soc2CC62, soc2CC63, isoAccessRights},
}

// controlNumbers lists controls for people, as in "SOC 2 CC6.1, CC6.6; ISO 27001 A.8.20".
func controlNumbers(controls []Control) string {
	var parts []string
	for _, framework := range []struct{ name, short string }{
		{frameworkSOC2, "SOC 2"}, {frameworkISO, "ISO 27001"}, {frameworkCIS, "CIS K8s"},
	} {
		var ids []string
		for _, c := range controls {
			if c.Framework == framework.name {
				ids = append(ids, c.ID)
			}
		}
		if len(ids) > 0 {
			parts = append(parts, framework.short+" "+strings.Join(ids, ", "))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}
