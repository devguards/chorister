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

package query

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// triggerPromotion marks a report about the images of a promotion.
const triggerPromotion = "promotion"

// VulnFilter defines filtering criteria for vulnerability reports.
type VulnFilter struct {
	App         string
	Domain      string
	MinSeverity string
}

// VulnReportInfo provides summary info about a vulnerability report.
type VulnReportInfo struct {
	Name          string
	Domain        string
	Application   string
	Namespace     string
	Scanner       string
	CriticalCount int
	HighCount     int
	ScannedAt     *time.Time
	Phase         string
	Promotion     string // whose images were scanned. Empty for the scan of what runs in production
}

// VulnReportDetail extends VulnReportInfo with individual findings.
type VulnReportDetail struct {
	VulnReportInfo
	Findings []choristerv1alpha1.VulnerabilityFinding
}

// ListVulnerabilityReports returns vulnerability reports matching the given filters.
func (q *Querier) ListVulnerabilityReports(ctx context.Context, filters VulnFilter) ([]VulnReportInfo, error) {
	var list choristerv1alpha1.ChoVulnerabilityReportList
	if err := q.list(ctx, &list); err != nil {
		return nil, wrapError("ChoVulnerabilityReport", "", "", err)
	}

	var result []VulnReportInfo
	for _, vr := range list.Items {
		if filters.App != "" && vr.Spec.Application != filters.App {
			continue
		}
		if filters.Domain != "" && vr.Spec.Domain != filters.Domain {
			continue
		}

		info := vulnInfoFromCR(&vr)

		// Filter by minimum severity
		if filters.MinSeverity == "critical" && info.CriticalCount == 0 ||
			filters.MinSeverity == "high" && info.CriticalCount+info.HighCount == 0 {
			continue
		}

		result = append(result, info)
	}
	return result, nil
}

// GetVulnerabilityReport returns the report of the daily scan of what a domain runs in
// production, or if there is none, that of the promotion that was scanned last.
func (q *Querier) GetVulnerabilityReport(ctx context.Context, appName, domainName string) (*VulnReportDetail, error) {
	var list choristerv1alpha1.ChoVulnerabilityReportList
	if err := q.list(ctx, &list); err != nil {
		return nil, wrapError("ChoVulnerabilityReport", "", "", err)
	}

	reports := slices.DeleteFunc(list.Items, func(vr choristerv1alpha1.ChoVulnerabilityReport) bool {
		return vr.Spec.Application != appName || vr.Spec.Domain != domainName
	})
	if len(reports) == 0 {
		return nil, fmt.Errorf("ChoVulnerabilityReport: not found for app=%s domain=%s", appName, domainName)
	}
	best := slices.MaxFunc(reports, func(a, b choristerv1alpha1.ChoVulnerabilityReport) int {
		if promotion := a.Spec.Trigger == triggerPromotion; promotion != (b.Spec.Trigger == triggerPromotion) {
			if promotion {
				return -1
			}
			return 1
		}
		return ptr.Deref(a.Status.ScannedAt, metav1.Time{}).Compare(ptr.Deref(b.Status.ScannedAt, metav1.Time{}).Time)
	})
	return &VulnReportDetail{VulnReportInfo: vulnInfoFromCR(&best), Findings: best.Status.Findings}, nil
}

func vulnInfoFromCR(vr *choristerv1alpha1.ChoVulnerabilityReport) VulnReportInfo {
	info := VulnReportInfo{
		Name:          vr.Name,
		Domain:        vr.Spec.Domain,
		Application:   vr.Spec.Application,
		Namespace:     vr.Namespace,
		Scanner:       vr.Status.Scanner,
		CriticalCount: vr.Status.CriticalCount,
		Phase:         vr.Status.Phase,
	}
	if vr.Spec.Trigger == triggerPromotion {
		info.Promotion = vr.Spec.TargetRef
	}
	if info.Phase == "" {
		info.Phase = "Pending"
	}
	if vr.Status.ScannedAt != nil {
		t := vr.Status.ScannedAt.Time
		info.ScannedAt = &t
	}

	// Count high severity findings
	for _, f := range vr.Status.Findings {
		if strings.EqualFold(f.Severity, "high") { // trivy writes HIGH
			info.HighCount++
		}
	}

	return info
}
