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

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/encryption"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/placeholder"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/requirements"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/selfcheck"
	"github.com/chorister-dev/chorister/internal/validation"
)

// ComplianceCheck is one check of chorister's and the controls it supports.
type ComplianceCheck struct {
	Framework   string // Whose check it is: always "chorister"
	ControlID   string // chorister's own name of the check, not the number of a control
	Controls    []Control
	Description string
	Status      string // CheckPass, CheckFail, CheckUnknown or CheckNotApplicable
	Evidence    string
}

// Results of a compliance check. CheckUnknown means nobody could tell: it is
// never the same as passing.
const (
	CheckPass          = "Pass"
	CheckFail          = "Fail"
	CheckUnknown       = "Unknown"
	CheckNotApplicable = "NotApplicable"
)

const (
	// annotationProvisionedBy is set by the provisioner on volumes it made.
	annotationProvisionedBy = "pv.kubernetes.io/provisioned-by"
)

// ComplianceResult aggregates compliance checks for an application.
type ComplianceResult struct {
	AppName string
	Profile string // essential / standard / regulated
	Note    string // ControlsNote
	Checks  []ComplianceCheck
}

// AuditReport produces a table from audit log entries.
// Columns: TIME, ACTOR, ACTION, RESOURCE, DOMAIN, RESULT
func AuditReport(entries []query.AuditEntry) TableData {
	td := TableData{
		Headers: []string{"TIME", "ACTOR", "ACTION", "RESOURCE", "DOMAIN", "RESULT", "DETAILS"},
		Rows:    make([][]string, 0, len(entries)),
	}
	for _, e := range entries {
		resource := e.Resource
		if e.Namespace != "" && resource != "" {
			resource = e.Namespace + "/" + resource
		}
		details := make([]string, 0, len(e.Details))
		for _, k := range slices.Sorted(maps.Keys(e.Details)) {
			details = append(details, fmt.Sprintf("%s=%q", k, e.Details[k]))
		}
		td.Rows = append(td.Rows, []string{
			e.Timestamp.Format("2006-01-02 15:04:05"),
			e.Actor,
			e.Action,
			resource,
			e.Domain,
			e.Result,
			strings.Join(details, " "),
		})
	}
	return td
}

// AuditChainReport produces a table from a check of the audit log.
func AuditChainReport(r *audit.ChainReport) TableData {
	td := TableData{Headers: []string{"RESULT", "DETAIL"}}
	for _, p := range r.Problems {
		td.Rows = append(td.Rows, []string{p.Kind, p.Detail})
	}
	for _, note := range r.Notes {
		td.Rows = append(td.Rows, []string{"note", note})
	}
	td.Rows = append(td.Rows, []string{"intact", fmt.Sprintf("%d event(s) match their hash", r.Verified)})
	if r.HeadSeq > 0 {
		td.Rows = append(td.Rows, []string{"last", fmt.Sprintf("event %d, hash %s", r.HeadSeq, r.HeadHash)})
	}
	return td
}

// ComplianceReport checks an application against its compliance profile. Every
// check says in its evidence what was looked at; what could not be looked at is
// CheckUnknown. logs is where the agents of Cilium say what they enforce.
func ComplianceReport(ctx context.Context, q *query.Querier, logs *access.AgentLogs, app *choristerv1alpha1.ChoApplication) (*ComplianceResult, error) {
	app = opening.InForceUnverified(app) // What nobody approved yet, such as a lower sensitivity, doesn't count.
	result := &ComplianceResult{
		AppName: app.Name,
		Profile: app.Spec.Policy.Compliance,
		Note:    ControlsNote,
	}
	if result.Profile == "" {
		result.Profile = "essential"
	}

	cluster, clusterErr := q.GetCluster(ctx)
	network, networkErr := access.ReadCluster(ctx, q.Client(), logs, app.Namespace)

	result.Checks = append(result.Checks,
		checkNonRoot(ctx, q.Client(), app),
		checkDefaultDeny(ctx, q.Client(), app, network, networkErr),
		checkAdmissionRules(ctx, q.Client()),
		checkOwnProtection(ctx, q.Client()),
		checkBypass(ctx, q.Client(), app),
		checkEncryptionAtRest(ctx, q.Client(), app),
		checkBackups(ctx, q.Client(), app),
		checkCISBenchmark(cluster, clusterErr),
		checkEncryptionInTransit(ctx, q.Client()),
		checkSpecEnforced(ctx, q.Client(), app),
		checkTimeLimitedAccess(ctx, q, app), // A restricted domain needs an end in every application.
	)

	if result.Profile == "standard" || result.Profile == "regulated" {
		result.Checks = append(result.Checks,
			checkScans(ctx, q.Client(), app),
			checkAuditLogging(ctx, q.Client(), app, cluster, clusterErr),
			checkAuditLogAccess(ctx, q.Client(), cluster, clusterErr, network, networkErr),
		)
	}

	if result.Profile == "regulated" {
		result.Checks = append(result.Checks,
			checkRuntimeMonitoring(cluster, clusterErr),
		)
	}

	for i := range result.Checks {
		check := &result.Checks[i]
		check.Framework = "chorister"
		check.Controls = supportedControls[check.ControlID]
	}
	return result, nil
}

// checkSpecEnforced looks for settings that chorister accepts but doesn't act on. It
// never passes: that no such setting is used says nothing about the others.
func checkSpecEnforced(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "spec-enforced",
		Description: "No setting in use that chorister doesn't act on",
	}
	var f findings
	add := func(kind string, obj client.Object) {
		if fields := placeholder.NotEnforced(obj); len(fields) > 0 {
			f.unknown = append(f.unknown, fmt.Sprintf("%s %s/%s: %s", kind, obj.GetNamespace(), obj.GetName(), strings.Join(fields, ", ")))
		}
	}
	add("ChoApplication", app)

	members := &choristerv1alpha1.ChoDomainMembershipList{}
	if err := c.List(ctx, members, client.InNamespace(app.Namespace)); err != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("memberships (%v)", err))
	}
	for i := range members.Items {
		if members.Items[i].Spec.Application == app.Name {
			add("ChoDomainMembership", &members.Items[i])
		}
	}
	for _, d := range app.Spec.Domains {
		ns := domainNamespace(app, d.Name)
		if _, err := namespaceOf(ctx, c, app, d.Name); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", ns, err))
			continue
		}
		for kind, list := range map[string]client.ObjectList{
			"ChoCompute":  &choristerv1alpha1.ChoComputeList{},
			"ChoDatabase": &choristerv1alpha1.ChoDatabaseList{},
			"ChoQueue":    &choristerv1alpha1.ChoQueueList{},
			"ChoCache":    &choristerv1alpha1.ChoCacheList{},
			"ChoStorage":  &choristerv1alpha1.ChoStorageList{},
			"ChoNetwork":  &choristerv1alpha1.ChoNetworkList{},
		} {
			err := c.List(ctx, list, client.InNamespace(ns))
			if err == nil {
				err = meta.EachListItem(list, func(obj runtime.Object) error {
					add(kind, obj.(client.Object))
					return nil
				})
			}
			if err != nil {
				f.unknown = append(f.unknown, fmt.Sprintf("%s in %s (%v)", kind, ns, err))
			}
		}
	}
	slices.Sort(f.unknown)
	f.apply(&check, "Compared what the application, its memberships and the resources in its domain namespaces set with the list of "+
		"settings that chorister knows it doesn't act on; whether the others have an effect was not looked at here")
	return check
}

// maxScanAge is how old the last scan may be. The controller scans at least every
// 24 hours, and one domain after the other.
const maxScanAge = 26 * time.Hour

// checkScans reads what the controller says about its scans of the images that run, and
// compares it with the reports of those scans and with what runs: a condition stays True
// if the controller is gone.
func checkScans(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "images-scanned",
		Description: "Images in production scanned every day, without critical vulnerabilities",
	}
	var f findings
	scans := meta.FindStatusCondition(app.Status.Conditions, "VulnerabilityScanningReady")
	criticals := meta.FindStatusCondition(app.Status.Conditions, "NoCriticalVulnerabilities")
	scanned := false
	switch {
	case scans == nil:
		f.unknown = append(f.unknown, "the controller hasn't said whether it scans images (no condition VulnerabilityScanningReady)")
	case scans.Status == metav1.ConditionFalse:
		f.failed = append(f.failed, scans.Message)
	case scans.Reason == "NothingToScan": // Not applicable, if nothing else comes up.
	case scans.Status != metav1.ConditionTrue:
		f.unknown = append(f.unknown, scans.Message)
	default:
		scanned = true
		f.passed = append(f.passed, scans.Message)
		if criticals == nil || criticals.Status == metav1.ConditionUnknown {
			f.unknown = append(f.unknown, "the controller hasn't said whether it found something critical (condition NoCriticalVulnerabilities)")
		}
	}

	reports := &choristerv1alpha1.ChoVulnerabilityReportList{}
	if err := c.List(ctx, reports, client.InNamespace(app.Namespace)); err != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("when the images were scanned (%v)", err))
		scanned = false
	}
	reports.Items = slices.DeleteFunc(reports.Items, func(r choristerv1alpha1.ChoVulnerabilityReport) bool {
		return r.Spec.Application != app.Name || r.Spec.Trigger != "periodic"
	})
	if scanned && len(reports.Items) == 0 {
		f.unknown = append(f.unknown, "the controller says that it scanned images, but there is no report of a scan")
	}
	var holes []choristerv1alpha1.VulnerabilityFinding
	for _, d := range app.Spec.Domains {
		running, err := runningImages(ctx, c, app, d.Name)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("domain %s: which images run (%v)", d.Name, err))
		}
		for _, r := range reports.Items {
			if r.Spec.Domain != d.Name {
				continue
			}
			if at := r.Status.ScannedAt; at == nil || time.Since(at.Time).Abs() > maxScanAge {
				f.unknown = append(f.unknown, fmt.Sprintf("domain %s: no scan in the last %s", d.Name, maxScanAge))
			}
			for _, hole := range r.Status.Findings {
				if strings.EqualFold(hole.Severity, "critical") {
					holes = append(holes, hole)
					f.failed = append(f.failed, fmt.Sprintf("domain %s: %s", d.Name, scanning.Describe(hole)))
				}
			}
			running = slices.DeleteFunc(running, func(image string) bool { return slices.Contains(r.Spec.Images, image) })
		}
		if len(running) > 0 {
			f.unknown = append(f.unknown, fmt.Sprintf("domain %s: runs images that no report is about: %s", d.Name, strings.Join(running, ", ")))
		}
	}
	if who := scanning.WhoUpdates(holes); who != "" {
		f.failed = append(f.failed, who)
	}
	if len(holes) == 0 && criticals != nil && criticals.Status == metav1.ConditionFalse {
		f.failed = append(f.failed, criticals.Message)
	}
	f.apply(&check, "Read the conditions VulnerabilityScanningReady and NoCriticalVulnerabilities, the report of the last scan of each domain, and the images of the pods and "+
		"ChoComputes in its namespace in this cluster. Images are compared by address: where the node doesn't say which digest it runs behind a tag, that tag can have changed since the scan. "+
		"Compliance "+app.Spec.Policy.Compliance+" also asks for a scan before every promotion")
	return check
}

// runningImages returns the addresses of the images in the namespace of a domain.
func runningImages(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, domain string) ([]string, error) {
	ns, err := namespaceOf(ctx, c, app, domain)
	if err != nil {
		return nil, err
	}
	running, err := scanning.RunningImages(ctx, c, ns.Name)
	addresses := make([]string, 0, len(running))
	for _, image := range running {
		addresses = append(addresses, image.Address)
	}
	return addresses, err
}

// maxAuditCheckAge is how old the controller's last check of Loki may be. It makes
// one every minute.
const maxAuditCheckAge = 5 * time.Minute

// AuditStoredControl is the check that the audit log takes events. The profile "essential" doesn't have it.
const AuditStoredControl = "audit-log-stored"

// checkAuditLogging reads where the controller says the audit events go, and when
// it last found that out: the condition stays True if the controller is gone. A
// retention in the policy says nothing about that.
func checkAuditLogging(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication,
	cluster *choristerv1alpha1.ChoCluster, clusterErr error,
) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   AuditStoredControl,
		Description: "Audit events stored in Loki, with a retention set",
	}
	var f findings
	switch ready := meta.FindStatusCondition(app.Status.Conditions, "AuditReady"); {
	case ready == nil:
		f.unknown = append(f.unknown, "the controller hasn't said where audit events go (no condition AuditReady)")
	case ready.Status == metav1.ConditionTrue && ready.Reason == string(audit.StateLoki):
		head, err := audit.ReadHead(ctx, c)
		switch {
		case err != nil:
			f.unknown = append(f.unknown, fmt.Sprintf("when Loki was last checked (%v)", err))
		case head == nil || head.Checked.IsZero():
			f.unknown = append(f.unknown, "AuditReady is True, but nothing says when Loki was last checked")
		case time.Since(head.Checked).Abs() > maxAuditCheckAge:
			f.unknown = append(f.unknown, fmt.Sprintf("AuditReady is True, but the controller last checked at %s, more than %s from now: is it running?",
				head.Checked.UTC().Format(time.RFC3339), maxAuditCheckAge))
		default:
			f.passed = append(f.passed, "Loki took a line at "+head.Checked.UTC().Format(time.RFC3339))
			if head.Disk.Unsaid && clusterErr == nil && audit.MonitoringNamespace(cluster) != "" {
				f.unknown = append(f.unknown, "whether it is on the disk: "+audit.ErrUnsaid.Error())
			}
		}
	case ready.Status == metav1.ConditionFalse:
		f.failed = append(f.failed, fmt.Sprintf("events are not stored: %s (%s)", ready.Reason, ready.Message))
	default:
		f.unknown = append(f.unknown, fmt.Sprintf("AuditReady is %s with reason %q", ready.Status, ready.Reason))
	}
	if retention := app.Spec.Policy.AuditRetention; retention != "" {
		f.passed = append(f.passed, "auditRetention="+retention)
	} else {
		f.failed = append(f.failed, "auditRetention is not set in the application policy")
	}
	const looked = "Read the application's condition AuditReady, the time of the controller's last check and the application's policy; "
	if clusterErr == nil && audit.MonitoringNamespace(cluster) == "" {
		f.apply(&check, looked+"how long the log store really keeps events, and how full the disk of a Loki elsewhere is, was not checked")
		return check
	}
	// A full one loses events that Loki said it took.
	if clusterErr != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("how full the volume of the audit log is (%v)", clusterErr))
	} else if room := meta.FindStatusCondition(cluster.Status.Conditions, choristerv1alpha1.AuditLogHasRoom); room == nil {
		f.unknown = append(f.unknown, "the controller hasn't said how full the volume of the audit log is")
	} else {
		switch room.Status {
		case metav1.ConditionTrue:
			f.passed = append(f.passed, room.Message)
		case metav1.ConditionFalse:
			f.failed = append(f.failed, room.Message)
		default:
			f.unknown = append(f.unknown, room.Message)
		}
	}
	f.apply(&check, looked+"how long the log store really keeps events was not checked")
	return check
}

// checkAuditLogAccess reads the policy that closes Loki, which has no login, and
// whether other policies let somebody else in: policies only add access.
func checkAuditLogAccess(ctx context.Context, c client.Client, cluster *choristerv1alpha1.ChoCluster, clusterErr error, network *access.Cluster, networkErr error) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "audit-log-access",
		Description: "Only the controller reaches the audit log",
	}
	var f findings
	const looked = "Read the network policies of the Loki that the ChoCluster runs, and whether the Cilium agents enforce them. No traffic was sent. " +
		"Whoever may create pods or policies in its namespace, or pods on the network of its node, can still write to it: " +
		"\"chorister admin audit verify\" finds events added that way, and wasn't run here"
	if clusterErr != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("the ChoCluster (%v)", clusterErr))
		f.apply(&check, looked)
		return check
	}
	namespace := audit.MonitoringNamespace(cluster)
	if namespace == "" {
		f.unknown = append(f.unknown, "ChoCluster "+cluster.Name+" runs no Loki, so the audit log is kept elsewhere or nowhere")
		f.apply(&check, looked)
		return check
	}
	ns := &corev1.Namespace{}
	policies := &networkingv1.NetworkPolicyList{}
	want := compiler.CompileMonitoringPolicies(namespace, nil)[0].Spec
	loki, err := metav1.LabelSelectorAsSelector(&want.PodSelector)
	pods := &corev1.PodList{}
	if err := cmp.Or(err, c.Get(ctx, client.ObjectKey{Name: namespace}, ns), c.List(ctx, policies, client.InNamespace(namespace)),
		c.List(ctx, pods, client.InNamespace(namespace), client.MatchingLabelsSelector{Selector: loki})); err != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", namespace, err))
		f.apply(&check, looked)
		return check
	}
	if len(pods.Items) == 0 {
		f.unknown = append(f.unknown, "which policies apply to Loki, because no pod of it is in "+namespace)
	}
	enforced := f.addEnforcement(network, networkErr, namespace, loki)
	closed := false
	for i := range policies.Items {
		policy := &policies.Items[i]
		if equality.Semantic.DeepEqual(policy.Spec, want) {
			closed = true
			continue
		}
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("policy %s/%s (%v)", namespace, policy.Name, err))
		} else if letsOthersIn(&policy.Spec, want.Ingress[0].From) && matchesAny(selector, pods.Items) {
			f.failed = append(f.failed, fmt.Sprintf("policy %s/%s isn't chorister's and lets somebody in", namespace, policy.Name))
		}
	}
	if !closed {
		f.failed = append(f.failed, namespace+" (no policy limits who reaches Loki to the controller)")
	}
	for _, kind := range []string{kindCiliumPolicy, kindCiliumClusterPolicy} {
		var opts []client.ListOption
		if kind == kindCiliumPolicy {
			opts = append(opts, client.InNamespace(namespace))
		}
		items, _, err := listCilium(ctx, c, kind, opts...)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("Cilium policies (%v)", err))
		}
		for _, policy := range items {
			switch lets, unclear := ciliumLetsIn(&policy, ns, pods.Items); {
			case lets:
				f.failed = append(f.failed, fmt.Sprintf("%s %s isn't chorister's and lets somebody in", kind, policy.GetName()))
			case unclear:
				f.unknown = append(f.unknown, fmt.Sprintf("%s %s isn't chorister's and may let somebody in", kind, policy.GetName()))
			}
		}
	}
	if closed && enforced && len(f.unknown)+len(f.failed) == 0 {
		f.passed = append(f.passed, namespace+" (policy "+compiler.LokiPolicy+")")
	}
	f.apply(&check, looked)
	return check
}

func matchesAny(selector labels.Selector, pods []corev1.Pod) bool {
	return slices.ContainsFunc(pods, func(pod corev1.Pod) bool { return selector.Matches(labels.Set(pod.Labels)) })
}

// letsOthersIn tells whether a policy opens its pods to anybody besides these peers.
func letsOthersIn(spec *networkingv1.NetworkPolicySpec, own []networkingv1.NetworkPolicyPeer) bool {
	if len(spec.PolicyTypes) > 0 && !slices.Contains(spec.PolicyTypes, networkingv1.PolicyTypeIngress) {
		return false // Kubernetes ignores its ingress then.
	}
	return slices.ContainsFunc(spec.Ingress, func(rule networkingv1.NetworkPolicyIngressRule) bool {
		return len(rule.From) == 0 || slices.ContainsFunc(rule.From, func(peer networkingv1.NetworkPolicyPeer) bool {
			return !slices.ContainsFunc(own, func(o networkingv1.NetworkPolicyPeer) bool { return equality.Semantic.DeepEqual(o, peer) })
		})
	})
}

// addEnforcement reports whether the network policies for some pods of a namespace are
// enforced. If not, it says why, or what can't be told.
func (f *findings) addEnforcement(network *access.Cluster, err error, namespace string, selector labels.Selector) bool {
	if err != nil {
		f.unknown = addOnce(f.unknown, fmt.Sprintf("whether the network policies are enforced (%v)", err))
		return false
	}
	not, unchecked := network.Enforced(namespace, selector)
	for _, why := range not {
		f.failed = addOnce(f.failed, "not enforced: "+why)
	}
	for _, what := range unchecked {
		f.unknown = addOnce(f.unknown, what)
	}
	return len(not) == 0 && len(unchecked) == 0
}

// findings collects what a check saw, one line per thing it looked at.
type findings struct {
	passed, failed, unknown []string
	left                    []string // what the check found on its way, and doesn't judge
}

// apply sets the status and evidence of a check. One failure fails it, and one
// thing that could not be checked is enough to keep it from passing.
func (f *findings) apply(check *ComplianceCheck, looked string) {
	switch {
	case len(f.failed) > 0:
		check.Status = CheckFail
	case len(f.unknown) > 0:
		check.Status = CheckUnknown
	case len(f.passed) > 0:
		check.Status = CheckPass
	default:
		check.Status = CheckNotApplicable
	}
	parts := []string{looked}
	if len(f.left) > 0 {
		parts = append(parts, labelLeft+strings.Join(f.left, "; "))
	}
	for _, group := range []struct {
		label string
		items []string
	}{{labelFailed, f.failed}, {labelUnknown, f.unknown}, {labelPassed, f.passed}} {
		if len(group.items) > 0 {
			parts = append(parts, group.label+strings.Join(group.items, "; "))
		}
	}
	check.Evidence = strings.Join(parts, ". ")
}

// What the parts of the evidence of a check begin with.
const (
	labelFailed  = "failed: "
	labelUnknown = "could not check: "
	labelPassed  = "ok: "
	labelLeft    = "left behind: "
)

// Reason is the part of the evidence that says why a check didn't pass, without what was
// looked at and what is right. It is all of the evidence if that isn't divided.
func (c *ComplianceCheck) Reason() string {
	label, next := labelUnknown, ". "+labelPassed
	if c.Status == CheckFail {
		label = labelFailed
	}
	_, reason, found := strings.Cut(c.Evidence, ". "+label)
	if !found {
		return c.Evidence
	}
	reason, _, _ = strings.Cut(reason, next)
	if c.Status == CheckFail {
		reason, _, _ = strings.Cut(reason, ". "+labelUnknown)
	}
	return reason
}

func domainNamespace(app *choristerv1alpha1.ChoApplication, domain string) string {
	return app.Name + "-" + domain
}

// namespaceOf reads the namespace of a domain, before a check judges what is in it: an
// empty list also means "no such namespace", and a namespace of that name that belongs to
// somebody else says nothing about this application.
func namespaceOf(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, domain string) (*corev1.Namespace, error) {
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: domainNamespace(app, domain)}, ns); err != nil {
		return nil, err
	}
	return ns, ownership.ForDomain(app, domain).Check(ns)
}

// checkNonRoot reads the Pod Security level Kubernetes enforces on each domain
// namespace: "restricted" refuses pods that may run as root.
func checkNonRoot(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "pod-security-restricted",
		Description: "Pod Security level \"restricted\" enforced on all domain namespaces",
	}
	var f findings
	for _, d := range app.Spec.Domains {
		name := domainNamespace(app, d.Name)
		ns, err := namespaceOf(ctx, c, app, d.Name)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		level, version := ns.Labels["pod-security.kubernetes.io/enforce"], ns.Labels["pod-security.kubernetes.io/enforce-version"]
		switch {
		case level == "":
			f.failed = append(f.failed, name+" (no enforced level)")
		case level != "restricted":
			f.failed = append(f.failed, fmt.Sprintf("%s (level %s)", name, level))
		case version != "" && version != "latest":
			f.unknown = append(f.unknown, fmt.Sprintf("%s (the rules of Kubernetes %s are enforced, which may lack newer ones)", name, version))
		default:
			f.passed = append(f.passed, name)
		}
	}
	f.apply(&check, "Read the enforced Pod Security level of each domain namespace and which version of its rules; "+
		"pods created before it was set, and exemptions in the settings of the API server, were not looked at")
	return check
}

// DefaultDenyControl is the check that the network of the domains is closed by default.
const DefaultDenyControl = "network-default-deny"

// checkDefaultDeny reads the NetworkPolicies and the Cilium policies that apply to
// every domain namespace, and whether anything enforces them.
func checkDefaultDeny(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, network *access.Cluster, networkErr error) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   DefaultDenyControl,
		Description: "Network of all domain namespaces closed by default, and the policies enforced",
	}
	var f findings
	clusterWide, hasCilium, err := listCilium(ctx, c, kindCiliumClusterPolicy)
	if err != nil && len(app.Spec.Domains) > 0 {
		f.unknown = append(f.unknown, fmt.Sprintf("cluster-wide Cilium policies (%v)", err))
	}
	for _, d := range app.Spec.Domains {
		name := domainNamespace(app, d.Name)
		ns, err := namespaceOf(ctx, c, app, d.Name)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		policies := &networkingv1.NetworkPolicyList{}
		if err := c.List(ctx, policies, client.InNamespace(name)); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		networks := &choristerv1alpha1.ChoNetworkList{}
		if err := c.List(ctx, networks, client.InNamespace(name)); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		declared, err := declaredPolicies(ctx, c, app, d.Name, networks.Items)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (which policies are declared: %v)", name, err))
			continue
		}
		enforced := f.addEnforcement(network, networkErr, name, labels.Everything())
		seen := judgePolicies(policies.Items)
		seen.addUndeclared(policies.Items, declared)
		cilium, installed, err := listCilium(ctx, c, kindCiliumPolicy, client.InNamespace(name))
		if err != nil {
			seen.unclear = append(seen.unclear, fmt.Sprintf("Cilium policies: %v", err))
		}
		hasCilium = hasCilium || installed
		seen.addCilium(slices.Concat(cilium, clusterWide), declared, ns)
		if len(seen.broken) > 0 {
			f.failed = append(f.failed, fmt.Sprintf("%s (%s)", name, strings.Join(seen.broken, ", ")))
		}
		if len(seen.unclear) > 0 {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%s)", name, strings.Join(seen.unclear, ", ")))
		}
		if len(seen.declared) > 0 {
			name += " (" + strings.Join(seen.declared, ", ") + ")"
		}
		if enforced && len(seen.broken) == 0 && len(seen.unclear) == 0 {
			f.passed = append(f.passed, name)
		}
	}
	looked := "Read the NetworkPolicies and Cilium policies that apply to each domain namespace in this cluster, and whether the Cilium agents enforce them. "
	if !hasCilium {
		looked = "Read the NetworkPolicies of each domain namespace in this cluster, which has no Cilium policies installed. "
	}
	f.apply(&check, looked+"No traffic was sent")
	return check
}

// checkEncryptionInTransit asks the nodes whether they encrypt what goes from one to another. Only those of production
// count, and this command only reads the cluster of chorister.
func checkEncryptionInTransit(ctx context.Context, c client.Client) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "traffic-encrypted",
		Description: "Encryption between nodes",
	}
	var f findings
	clusters := &choristerv1alpha1.ChoClusterList{}
	if err := c.List(ctx, clusters); err != nil {
		f.unknown = append(f.unknown, fmt.Sprintf("in which cluster production is (%v)", err))
	}
	for i := range clusters.Items {
		for _, entry := range clusters.Items[i].Spec.Clusters {
			if entry.Role == string(multicluster.ClusterRoleProduction) {
				f.unknown = append(f.unknown, fmt.Sprintf("whether the nodes of the cluster %s encrypt, where production is. The controller asks them: see the condition TrafficEncrypted of the ChoCluster", entry.Name))
			}
		}
	}
	if len(f.unknown) > 0 {
		f.apply(&check, "Asked no node, because this only reads the cluster that chorister runs in")
		return check
	}
	found := encryption.InTransit(ctx, c)
	switch found.Status {
	case metav1.ConditionTrue:
		f.passed = append(f.passed, found.Detail)
	case metav1.ConditionFalse:
		f.failed = append(f.failed, found.Detail+". "+encryption.HowToTurnOn)
	default:
		f.unknown = append(f.unknown, found.Detail)
	}
	f.apply(&check, "Read which encryption the Cilium agent of each node says it runs, and whether that agent is ready. No traffic was captured. "+encryption.NotCovered)
	return check
}

// AdmissionRulesControl is the check of the admission rules.
const AdmissionRulesControl = "admission-rules-installed"

// checkAdmissionRules reads the rules that keep everybody but chorister from changing
// the network policies, who has access, and what runs in production as a component.
func checkAdmissionRules(ctx context.Context, c client.Client) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   AdmissionRulesControl,
		Description: "Rules and webhooks installed that let only chorister change network policies, people's access and production components",
	}
	var f findings
	problems, err := admission.Problems(ctx, c, query.ControlPlaneNamespace)
	switch {
	case err != nil:
		f.unknown = append(f.unknown, fmt.Sprintf("admission policies and webhooks (%v)", err))
	case len(problems) > 0:
		f.failed = problems
	default:
		f.passed = append(f.passed, "all policies, bindings, webhook configurations and kinds of chorister are there, unchanged")
	}
	f.apply(&check, "Compared the admission policies, their bindings, the webhook configurations and the kinds of chorister in this cluster with those chorister ships. "+
		"Whether they were missing or others before is in the audit log: AdmissionRulesMissing, WebhooksMissing, SchemasMissing")
	return check
}

// OwnProtectionControl is the check of what chorister itself needs.
const OwnProtectionControl = "chorister-can-work"

// checkOwnProtection reads whether chorister has the rights that it was installed with, and whether the Service of its
// webhooks leads to it. It doesn't go by what chorister says about that, which can't write anything down without rights.
func checkOwnProtection(ctx context.Context, c client.Client) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   OwnProtectionControl,
		Description: "chorister has its rights in the cluster, and the API server reaches its webhooks",
	}
	var f findings
	missing, err := selfcheck.MissingRights(ctx, c, query.ControlPlaneNamespace)
	switch {
	case err != nil:
		f.unknown = append(f.unknown, fmt.Sprintf("rights of chorister (%v)", err))
	case len(missing) > 0:
		f.failed = append(f.failed, selfcheck.InWords(missing)...)
	default:
		f.passed = append(f.passed, "chorister has all rights that it was installed with")
	}
	problems, err := selfcheck.ServiceProblems(ctx, c, query.ControlPlaneNamespace)
	switch {
	case err != nil:
		f.unknown = append(f.unknown, fmt.Sprintf("Service of the webhooks (%v)", err))
	case len(problems) > 0:
		f.failed = append(f.failed, problems...)
	default:
		f.passed = append(f.passed, "the Service of the webhooks leads to the pods of chorister and nowhere else")
	}
	f.apply(&check, "Compared the ClusterRoles bound to the account of chorister, the Service of its webhooks and the EndpointSlices of that with those chorister ships. "+
		"Whether they were others before is in the audit log: OwnRightsMissing, WebhookServiceMissing")
	return check
}

// checkEncryptionAtRest follows every volume of the application to the
// StorageClass it was made from.
func checkEncryptionAtRest(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "volumes-encrypted",
		Description: "Encryption at rest for persistent storage",
	}
	var f findings
	for _, d := range app.Spec.Domains {
		ns := domainNamespace(app, d.Name)
		if _, err := namespaceOf(ctx, c, app, d.Name); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", ns, err))
			continue
		}
		claims := &corev1.PersistentVolumeClaimList{}
		if err := c.List(ctx, claims, client.InNamespace(ns)); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("volumes in %s (%v)", ns, err))
			continue
		}
		for i := range claims.Items {
			f.addVolume(ctx, c, &claims.Items[i])
		}
		// Everything that keeps data has a volume. Without one there is nothing to judge yet.
		needsVolume := func(kind, name string, isOwn func(*corev1.PersistentVolumeClaim) bool) {
			if !slices.ContainsFunc(claims.Items, func(claim corev1.PersistentVolumeClaim) bool { return isOwn(&claim) }) {
				f.unknown = append(f.unknown, fmt.Sprintf("%s %s/%s (no volume found)", kind, ns, name))
			}
		}
		databases, queues := &choristerv1alpha1.ChoDatabaseList{}, &choristerv1alpha1.ChoQueueList{}
		caches, storages := &choristerv1alpha1.ChoCacheList{}, &choristerv1alpha1.ChoStorageList{}
		var databasesErr error
		for i, list := range []client.ObjectList{databases, queues, caches, storages} {
			if err := c.List(ctx, list, client.InNamespace(ns)); err != nil {
				f.unknown = append(f.unknown, fmt.Sprintf("what keeps data in %s (%v)", ns, err))
				if i == 0 {
					databasesErr = err
				}
			}
		}
		if databasesErr == nil {
			f.addLeft(app, d.Name, claims.Items, databases.Items)
		}
		for i := range databases.Items {
			needsVolume("database", databases.Items[i].Name, validation.ClaimOfDatabase(&databases.Items[i]))
		}
		for _, queue := range queues.Items {
			needsVolume("queue", queue.Name, validation.ClaimOfStatefulSet(queue.Name))
		}
		for _, cache := range caches.Items {
			if cache.Spec.Persistence != nil && cache.Spec.Persistence.Enabled {
				needsVolume("cache", cache.Name, validation.ClaimOfStatefulSet(cache.Name))
			}
		}
		for i := range storages.Items {
			storage := &storages.Items[i]
			if storage.Spec.Variant == "object" {
				f.unknown = append(f.unknown, fmt.Sprintf("object storage %s/%s (chorister doesn't look at buckets)", ns, storage.Name))
				continue
			}
			needsVolume(storage.Spec.Variant+" storage", storage.Name, validation.ClaimOfStorage(storage))
		}
	}
	f.apply(&check, "Read the volume claims in each domain namespace, the volume bound to each and the StorageClass it was made from, "+
		"and whether every database, queue, cache and storage that keeps data has a volume. If an administrator declared with the annotation "+validation.EncryptedAnnotation+
		" that a class encrypts, that was believed. Backups, buckets and the disks themselves were not looked at")
	return check
}

// BackupsControl is the check of the backups of databases.
const BackupsControl = "databases-backed-up"

// backupTooOld is how old the last backup of a database can be.
const backupTooOld = 48 * time.Hour

// checkBackups reads what chorister noted on each database in production about its last backup. It goes
// by the time of that too: a controller that stopped would leave a condition from better days.
func checkBackups(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{ControlID: BackupsControl, Description: "Backups of each database in production work, with a complete one of the last two days, and later changes get into the bucket within minutes"}
	var twice []string // those with a second instance
	var f findings
	for _, d := range app.Spec.Domains {
		ns := domainNamespace(app, d.Name)
		if _, err := namespaceOf(ctx, c, app, d.Name); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", ns, err))
			continue
		}
		databases := &choristerv1alpha1.ChoDatabaseList{}
		if err := c.List(ctx, databases, client.InNamespace(ns)); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("databases in %s (%v)", ns, err))
			continue
		}
		for i := range databases.Items {
			db := &databases.Items[i]
			name := ns + "/" + db.Name
			if db.Spec.HA && db.Status.ArchivedAt == nil {
				twice = append(twice, name)
			}
			last, said := db.Status.LastBackup, meta.FindStatusCondition(db.Status.Conditions, "BackedUp")
			changes := meta.FindStatusCondition(db.Status.Conditions, "ChangesSaved")
			getsNone := changes != nil && changes.Reason == "NoLastBackup" // because it is archived and StackGres can't make one any more
			switch {
			case db.Status.ArchivedAt != nil && said != nil && said.Status == metav1.ConditionFalse:
				f.failed = append(f.failed, name+" ("+said.Message+")")
			case db.Status.ArchivedAt != nil && getsNone && last == nil:
				f.failed = append(f.failed, name+" (it has no backup. "+changes.Message+")")
			case db.Status.ArchivedAt != nil && getsNone:
				f.passed = append(f.passed, fmt.Sprintf("%s (of %s, in %s. %s)", name, last.StartedAt.UTC().Format(time.RFC3339), last.Path, changes.Message))
			case db.Status.ArchivedAt != nil:
				f.passed = append(f.passed, name+" (archived, gets a last backup before it is deleted)")
			case said == nil:
				f.unknown = append(f.unknown, name+" (chorister hasn't said anything about its backups yet)")
			case said.Status == metav1.ConditionFalse:
				f.failed = append(f.failed, name+" ("+said.Message+")")
			case last == nil:
				f.unknown = append(f.unknown, name+" ("+said.Message+")")
			case time.Since(last.StartedAt.Time) >= backupTooOld:
				f.failed = append(f.failed, fmt.Sprintf("%s (its last backup is of %s, in %s)", name, last.StartedAt.UTC().Format(time.RFC3339), last.Path))
			default:
				changes, problem := changesSaved(db)
				text := fmt.Sprintf("%s (of %s, in %s. %s)", name, last.StartedAt.UTC().Format(time.RFC3339), last.Path, changes)
				if problem {
					f.failed = append(f.failed, text)
				} else {
					f.passed = append(f.passed, text)
				}
			}
		}
	}
	looked := "Read what chorister noted in the status of each database in the domain namespaces when StackGres reported a backup as complete, and " +
		"when it looked whether that and which files with changes are in the bucket. No backup was restored for this"
	if len(twice) > 0 {
		looked += fmt.Sprintf(". %s has ha: %s", strings.Join(twice, ", "), validation.SecondInstance)
	}
	f.apply(&check, looked)
	return check
}

// changesOld is when chorister, which looks once a minute, stopped looking which changes are in the bucket.
const changesOld = 15 * time.Minute

// changesSaved says up to when the changes of a database since its last backup are in the bucket.
func changesSaved(db *choristerv1alpha1.ChoDatabase) (says string, problem bool) {
	said, changes := meta.FindStatusCondition(db.Status.Conditions, "ChangesSaved"), db.Status.Changes
	switch {
	case said == nil || changes == nil:
		return "chorister hasn't looked yet which changes after that are in the bucket", false
	case said.Status == metav1.ConditionFalse:
		return said.Message, true
	case time.Until(changes.CheckedAt.Time) >= changesOld:
		return fmt.Sprintf("Nobody knows when chorister last looked which changes after that are in the bucket: the status names %s, which is still to come",
			changes.CheckedAt.UTC().Format(time.RFC3339)), true
	case time.Since(changes.CheckedAt.Time) >= changesOld:
		return fmt.Sprintf("All changes up to %s were in the bucket at %s, and chorister hasn't looked since",
			changes.Until.UTC().Format(time.RFC3339), changes.CheckedAt.UTC().Format(time.RFC3339)), true
	}
	return said.Message, false
}

// expiredAnnotation is what chorister puts on a volume claim whose time in the archive is over. Kubernetes may delete that one for an owner that is gone.
const expiredAnnotation = "chorister.dev/expired"

// addLeft names the volume claims in a domain that are from the SGCluster of a database that is gone, and that nobody is going to delete. Kubernetes makes one
// for a pod that starts again while its SGCluster is being deleted, and StackGres can have made one a moment before that. chorister has no record of
// either, so it leaves them. A database that is only missing gets its data back with the next promotion, and isn't meant here.
func (f *findings) addLeft(app *choristerv1alpha1.ChoApplication, domain string, claims []corev1.PersistentVolumeClaim, databases []choristerv1alpha1.ChoDatabase) {
	for i := range claims {
		claim := &claims[i]
		cluster := claim.Labels[compiler.LabelCluster]
		_, expired := claim.Annotations[expiredAnnotation]
		if cluster == "" || !claim.DeletionTimestamp.IsZero() || expired && len(claim.OwnerReferences) > 0 ||
			app.Status.Volumes["PersistentVolumeClaim/"+claim.Namespace+"/"+claim.Name].UID == string(claim.UID) ||
			slices.ContainsFunc(databases, func(db choristerv1alpha1.ChoDatabase) bool { return validation.ClaimOfDatabase(&db)(claim) }) ||
			slices.ContainsFunc(app.Status.Promoted[domain].Resources, func(r choristerv1alpha1.PromotedComponent) bool {
				return r.Kind == "ChoDatabase" && domain+"-"+r.Name == cluster
			}) {
			continue
		}
		f.left = append(f.left, fmt.Sprintf("%s/%s (the volume claim of an SGCluster %s, made at %s. No database with that name is there, no promotion has one on record, and chorister leaves "+
			"what isn't on record as its own. Whoever knows that nobody needs what is on it can delete it: see \"Break-glass\" in SECURITY_COMPLIANCE.md if a rule of chorister refuses that)",
			claim.Namespace, claim.Name, cluster, claim.CreationTimestamp.UTC().Format(time.RFC3339)))
	}
}

// addVolume judges the volume a claim is bound to. A StorageClass only speaks
// for the volumes its driver made from it: a volume made by hand can carry the
// name of any class.
func (f *findings) addVolume(ctx context.Context, c client.Client, claim *corev1.PersistentVolumeClaim) {
	name := claim.Namespace + "/" + claim.Name
	unknown := func(format string, args ...any) {
		f.unknown = append(f.unknown, name+" ("+fmt.Sprintf(format, args...)+")")
	}
	if claim.Spec.VolumeName == "" {
		unknown("not bound to a volume")
		return
	}
	pv := &corev1.PersistentVolume{}
	if err := c.Get(ctx, client.ObjectKey{Name: claim.Spec.VolumeName}, pv); err != nil {
		unknown("%v", err)
		return
	}
	if ref := pv.Spec.ClaimRef; ref == nil || ref.Namespace != claim.Namespace || ref.Name != claim.Name || ref.UID != claim.UID {
		unknown("volume %s is not bound to this claim", pv.Name)
		return
	}
	if pv.Spec.StorageClassName == "" {
		unknown("volume %s has no StorageClass", pv.Name)
		return
	}
	sc := &storagev1.StorageClass{}
	if err := c.Get(ctx, client.ObjectKey{Name: pv.Spec.StorageClassName}, sc); err != nil {
		unknown("%v", err)
		return
	}
	if pv.Spec.CSI == nil {
		unknown("volume %s has no CSI driver, so nothing certain says that StorageClass %s made it as it says", pv.Name, sc.Name)
		return
	}
	if pv.Spec.CSI.Driver != sc.Provisioner || pv.Annotations[annotationProvisionedBy] != sc.Provisioner {
		unknown("volume %s was not made by the driver of StorageClass %s", pv.Name, sc.Name)
		return
	}
	// The parameters of a class can't be edited, only replaced with the class.
	if sc.CreationTimestamp.After(pv.CreationTimestamp.Time) {
		unknown("StorageClass %s is newer than volume %s", sc.Name, pv.Name)
		return
	}
	switch validation.StorageClassEncryption(sc) {
	case validation.EncryptionOn:
		f.passed = append(f.passed, fmt.Sprintf("%s (StorageClass %s)", name, sc.Name))
	case validation.EncryptionOff:
		f.failed = append(f.failed, fmt.Sprintf("%s (StorageClass %s turns encryption off)", name, sc.Name))
	default:
		unknown("%s", validation.EncryptionDoubt(sc))
	}
}

func checkCISBenchmark(cluster *choristerv1alpha1.ChoCluster, clusterErr error) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "kube-bench-result",
		Description: "CIS Kubernetes Benchmark (kube-bench)",
		Status:      CheckUnknown,
	}
	if clusterErr != nil {
		check.Evidence = "Could not read the ChoCluster: " + clusterErr.Error()
		return check
	}
	check.Evidence = fmt.Sprintf("Read ChoCluster status.cisBenchmark: %q", cluster.Status.CISBenchmark)
	switch strings.ToLower(cluster.Status.CISBenchmark) {
	case "pass":
		check.Status = CheckPass
	case "fail":
		check.Status = CheckFail
	default:
		// The controller writes "scheduled": a plan, not a result.
		check.Evidence = "No benchmark result was collected: chorister starts this check of the cluster's own settings, but doesn't read the result yet. " + check.Evidence
	}
	return check
}

func checkRuntimeMonitoring(cluster *choristerv1alpha1.ChoCluster, clusterErr error) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "runtime-monitoring",
		Description: "Runtime security monitoring via Tetragon",
		Status:      CheckUnknown,
	}
	if clusterErr != nil {
		check.Evidence = "Could not read the ChoCluster: " + clusterErr.Error()
		return check
	}
	tetragon := requirements.Find(cluster.Status.Requirements, requirements.Tetragon)
	switch {
	case tetragon == nil:
		check.Evidence = "Read ChoCluster status.requirements: it says nothing about Tetragon"
	case tetragon.State == choristerv1alpha1.RequirementWorks:
		check.Evidence = "Read ChoCluster status.requirements: Tetragon is running; " +
			"whether its tracing policies are loaded was not checked"
	case tetragon.State == choristerv1alpha1.RequirementUnknown:
		check.Evidence = "Read ChoCluster status.requirements: " + tetragon.Message
	default:
		check.Status = CheckFail
		check.Evidence = "Read ChoCluster status.requirements: " + tetragon.Message
	}
	return check
}

// maxAccessTime is how far away the end of an access may be. A year that was counted from
// the start of a day, or a leap year, is still a year.
const maxAccessTime = 367 * 24 * time.Hour

// checkTimeLimitedAccess reads the memberships of every domain where they need an end, and
// who has access without one.
func checkTimeLimitedAccess(ctx context.Context, q *query.Querier, app *choristerv1alpha1.ChoApplication) ComplianceCheck {
	check := ComplianceCheck{
		ControlID:   "restricted-access-expires",
		Description: "Time-limited membership in restricted domains and regulated applications",
	}
	var f findings
	var unjudged []string
	latest, asked := time.Now().Add(maxAccessTime), false
	for _, d := range app.Spec.Domains {
		if validation.EndRequired(app, d.Name) == "" {
			continue
		}
		asked = true
		members, err := q.ListMemberships(ctx, query.MemberFilter{App: app.Name, Domain: d.Name, IncludeExpired: true})
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", d.Name, err))
			continue
		}
		// Those in another namespace are for another application of the same name.
		members = slices.DeleteFunc(members, func(m query.MemberInfo) bool { return m.Namespace != app.Namespace })
		var open, far []string
		expired := 0
		live := map[string]query.MemberInfo{}
		for _, m := range members {
			if m.ExpiresAt != nil && !m.ExpiresAt.After(time.Now()) {
				expired++
				continue
			}
			// Not Deprovisioned or Inactive. One that waits can still read production.
			if m.Phase == choristerv1alpha1.MembershipActive || m.Phase == choristerv1alpha1.MembershipWaiting {
				live[m.Name] = m
			}
			if m.ExpiresAt == nil {
				open = append(open, fmt.Sprintf("%s as %s", m.Identity, m.Role))
			} else if m.ExpiresAt.After(latest) {
				far = append(far, fmt.Sprintf("%s as %s on %s", m.Identity, m.Role, m.ExpiresAt.UTC().Format(time.DateOnly)))
			}
		}
		// Without a namespace nobody has access in it. One of somebody else says nothing.
		if err := ownership.ForDomain(app, d.Name).Verify(ctx, q.Client()); err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (%v)", d.Name, err))
			continue
		}
		people, others, err := unexplainedAccess(ctx, q.Client(), app, d.Name, live)
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("%s (RoleBindings: %v)", d.Name, err))
		}
		unjudged = append(unjudged, others...)
		if len(open) > 0 {
			f.failed = append(f.failed, fmt.Sprintf("%s (no expiry: %s)", d.Name, strings.Join(open, ", ")))
		}
		if len(far) > 0 {
			f.failed = append(f.failed, fmt.Sprintf("%s (ends more than a year from now: %s)", d.Name, strings.Join(far, ", ")))
		}
		if len(people) > 0 {
			f.failed = append(f.failed, fmt.Sprintf("%s (access that no current membership gives: %s)", d.Name, strings.Join(people, ", ")))
		}
		if err == nil && len(open) == 0 && len(far) == 0 && len(people) == 0 {
			f.passed = append(f.passed, fmt.Sprintf("%s (memberships without expiry: 0 of %d, expired: %d)", d.Name, len(members), expired))
		}
	}
	looked := "Read the memberships of each domain where they need an end, the RoleBindings in its namespace in this cluster, those made for its " +
		"memberships elsewhere, and the ClusterRoleBindings of people and groups; other access to sandboxes, and which service accounts have rights " +
		"in the whole cluster, was not looked at"
	if asked {
		people, administrators, others, err := clusterWideAccess(ctx, q.Client())
		if err != nil {
			f.unknown = append(f.unknown, fmt.Sprintf("who has access in the whole cluster (%v)", err))
		}
		if len(people) > 0 {
			f.failed = append(f.failed, "access to every domain without an end: "+strings.Join(people, ", "))
		}
		unjudged = append(unjudged, others...)
		if len(administrators) > 0 {
			looked += ". Administrators, whose access has no end and doesn't count here: " + strings.Join(administrators, ", ")
		}
	}
	if len(unjudged) > 0 {
		looked += ". Groups and service accounts that have access, which this check doesn't judge: " + strings.Join(unjudged, ", ")
	}
	f.apply(&check, looked)
	if check.Status == CheckNotApplicable {
		check.Evidence = "Access needs an end in no domain of this application"
	}
	return check
}

// unexplainedAccess returns the people who have a RoleBinding that none of the
// live memberships gives them: any in the namespace of the domain, and those made
// for a membership of the domain anywhere else, which are for sandboxes. others
// are the groups and service accounts in the namespace of the domain.
func unexplainedAccess(ctx context.Context, c client.Client, app *choristerv1alpha1.ChoApplication, domain string, live map[string]query.MemberInfo) (people, others []string, err error) {
	bindings := &rbacv1.RoleBindingList{}
	if err := c.List(ctx, bindings); err != nil {
		return nil, nil, err
	}
	for i := range bindings.Items {
		rb := &bindings.Items[i]
		inDomain := rb.Namespace == domainNamespace(app, domain)
		// Another application of the same name, in another namespace, has its own.
		made := rb.Labels["chorister.dev/membership"] != "" && rb.Labels["chorister.dev/membership-namespace"] == app.Namespace &&
			rb.Labels["chorister.dev/application"] == app.Name && rb.Labels["chorister.dev/domain"] == domain
		if !inDomain && !made {
			continue
		}
		member, current := live[rb.Labels["chorister.dev/membership"]]
		// An earlier membership of the same name may have left this behind.
		current = current && rb.Labels["chorister.dev/membership-namespace"] == member.Namespace &&
			rb.Labels["chorister.dev/membership-uid"] == string(member.UID)
		// A label is easy to copy, so the rest has to fit too. In the namespace of
		// the domain a membership only lets people read.
		current = current && (!inDomain || rb.RoleRef.Kind == "ClusterRole" && rb.RoleRef.Name == "view")
		for _, s := range rb.Subjects {
			through := fmt.Sprintf("%s through RoleBinding %s/%s (%s)", s.Name, rb.Namespace, rb.Name, rb.RoleRef.Name)
			switch {
			case slices.Contains(everybody, s.Name):
				people = append(people, "everybody in "+through)
			case s.Kind == rbacv1.UserKind && !strings.HasPrefix(s.Name, "system:"):
				if !current || s.Name != member.Identity {
					people = append(people, through)
				}
			case !inDomain:
			case s.Kind == rbacv1.ServiceAccountKind:
				others = append(others, fmt.Sprintf("service account %s/%s", cmp.Or(s.Namespace, rb.Namespace), through))
			default: // Kubernetes keeps names with system: for its own parts.
				others = append(others, strings.ToLower(s.Kind)+" "+through)
			}
		}
	}
	return people, others, nil
}

// notInDomains are the resources that no namespace of a domain has, because they have no
// namespace or are next to the application. Any other counts as one that domains have.
var notInDomains = []string{
	"namespaces", "nodes", "persistentvolumes", "componentstatuses", "storageclasses", "csidrivers", "csinodes", "volumeattachments", "volumeattributesclasses",
	"clusterroles", "clusterrolebindings", "selfsubjectreviews", "selfsubjectaccessreviews", "selfsubjectrulesreviews", "subjectaccessreviews", "tokenreviews",
	"customresourcedefinitions", "apiservices", "certificatesigningrequests", "signers", "priorityclasses", "runtimeclasses", "ingressclasses", "gatewayclasses",
	"validatingadmissionpolicies", "validatingadmissionpolicybindings", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings",
	"validatingwebhookconfigurations", "mutatingwebhookconfigurations",
	"flowschemas", "prioritylevelconfigurations", "ciliumnodes", "ciliumidentities", "ciliumclusterwidenetworkpolicies",
	"choclusters", "choapplications", "chodomainmemberships", "choopeningrequests", "chopromotionrequests", "chosandboxes", "chovulnerabilityreports",
}

// clusterWideAccess returns the people with rights to what is in the domains through a
// ClusterRoleBinding, which gives them in every namespace and never ends. Those who are
// administrators, and the groups, are returned apart.
func clusterWideAccess(ctx context.Context, c client.Client) (people, administrators, others []string, err error) {
	roles, bindings := &rbacv1.ClusterRoleList{}, &rbacv1.ClusterRoleBindingList{}
	if err := cmp.Or(c.List(ctx, roles), c.List(ctx, bindings)); err != nil {
		return nil, nil, nil, err
	}
	reaches, administers := map[string]bool{}, map[string]bool{}
	for _, role := range roles.Items {
		reaches[role.Name] = slices.ContainsFunc(role.Rules, func(rule rbacv1.PolicyRule) bool {
			return slices.ContainsFunc(rule.Resources, func(resource string) bool {
				kind, _, _ := strings.Cut(resource, "/")
				return !slices.Contains(notInDomains, kind)
			})
		})
		administers[role.Name] = slices.Contains(waysOf(role.Rules, wholeCluster), switchOff)
	}
	isAdministrator := map[string]bool{}
	for _, b := range bindings.Items {
		for _, s := range b.Subjects {
			if administers[b.RoleRef.Name] {
				isAdministrator[s.Kind+" "+s.Name] = true
			}
		}
	}
	for i := range bindings.Items {
		b := &bindings.Items[i]
		if !reaches[b.RoleRef.Name] {
			continue
		}
		for _, s := range b.Subjects {
			through := fmt.Sprintf("%s through ClusterRoleBinding %s (%s)", s.Name, b.Name, b.RoleRef.Name)
			switch {
			case slices.Contains(everybody, s.Name):
				people = append(people, "everybody in "+through)
			case s.Kind == rbacv1.ServiceAccountKind, strings.HasPrefix(s.Name, "system:serviceaccount:"), madeByKubernetes(b, s):
			case isAdministrator[s.Kind+" "+s.Name]:
				administrators = append(administrators, strings.ToLower(s.Kind)+" "+through)
			case s.Kind == rbacv1.UserKind && !strings.HasPrefix(s.Name, "system:"):
				people = append(people, through)
			default:
				others = append(others, strings.ToLower(s.Kind)+" "+through)
			}
		}
	}
	return people, administrators, others, nil
}

// ComplianceCheckTableReport produces a table from compliance check results.
// Columns: CHECK, STATUS, DESCRIPTION, SUPPORTS, EVIDENCE
func ComplianceCheckTableReport(result *ComplianceResult) TableData {
	td := TableData{
		Headers: []string{"CHECK", "STATUS", "DESCRIPTION", "SUPPORTS", "EVIDENCE"},
		Rows:    make([][]string, 0, len(result.Checks)),
	}
	for _, c := range result.Checks {
		td.Rows = append(td.Rows, []string{
			c.ControlID,
			c.Status,
			c.Description,
			controlNumbers(c.Controls),
			c.Evidence,
		})
	}
	return td
}

// ComplianceStatusSummary produces a quick summary status from a ComplianceResult.
func ComplianceStatusSummary(result *ComplianceResult) StatusSummary {
	pass, fail, unknown, na := 0, 0, 0, 0
	worstFinding := ""
	for _, c := range result.Checks {
		switch c.Status {
		case CheckPass:
			pass++
		case CheckFail:
			fail++
			if worstFinding == "" {
				worstFinding = fmt.Sprintf("%s: %s", c.ControlID, c.Description)
			}
		case CheckNotApplicable:
			na++
		default:
			unknown++
		}
	}

	// Without failures but with open questions the answer is "Unverified":
	// only checks that were made and passed count. That all of them passed doesn't
	// make anybody compliant, so it doesn't say so.
	phase := "Passed"
	switch {
	case fail > 0:
		phase = "Failed"
	case unknown > 0 || pass == 0:
		phase = "Unverified"
	}

	details := map[string]string{
		"Profile":        result.Profile,
		"Pass":           strconv.Itoa(pass),
		"Fail":           strconv.Itoa(fail),
		"Unknown":        strconv.Itoa(unknown),
		"Not Applicable": strconv.Itoa(na),
		"Total Checks":   strconv.Itoa(len(result.Checks)),
	}
	if worstFinding != "" {
		details["Worst Finding"] = worstFinding
	}

	return StatusSummary{
		Name:    result.AppName,
		Phase:   phase,
		Details: details,
	}
}

// MemberAuditEntry represents a flagged membership.
type MemberAuditEntry struct {
	Identity string
	Issue    string // "expired", "expiring-soon", "stale", "no-expiry"
	Domain   string
	LastSeen string
}

// MemberAuditResult aggregates membership audit findings.
type MemberAuditResult struct {
	StaleCount    int
	ExpiredCount  int
	ExpiringCount int
	Entries       []MemberAuditEntry
}

// MembershipAuditReport audits memberships for an application and flags issues.
func MembershipAuditReport(ctx context.Context, q *query.Querier, appName string) (*MemberAuditResult, error) {
	// The rules of the application say where access needs an end.
	app, err := q.GetApplication(ctx, appName)
	if err != nil {
		return nil, fmt.Errorf("get application: %w", err)
	}
	app = opening.InForceUnverified(app)

	// List all memberships including expired
	members, err := q.ListMemberships(ctx, query.MemberFilter{App: appName, IncludeExpired: true})
	if err != nil {
		return nil, fmt.Errorf("list memberships: %w", err)
	}

	result := &MemberAuditResult{}
	now := time.Now()

	for _, m := range members {
		var issue string

		if m.Phase == "Expired" || (m.ExpiresAt != nil && m.ExpiresAt.Time.Before(now)) {
			issue = "expired"
			result.ExpiredCount++
		} else if m.ExpiresAt != nil && m.DaysUntilExpiry >= 0 && m.DaysUntilExpiry <= 30 {
			issue = "expiring-soon"
			result.ExpiringCount++
		} else if m.ExpiresAt == nil && validation.EndRequired(app, m.Domain) != "" {
			issue = "no-expiry"
			result.StaleCount++
		}

		if issue == "" {
			continue
		}

		lastSeen := "unknown"
		if m.ExpiresAt != nil {
			if m.Phase == "Expired" {
				lastSeen = "expired " + FormatAge(m.ExpiresAt.Time) + " ago"
			} else {
				lastSeen = "expires in " + strconv.Itoa(m.DaysUntilExpiry) + "d"
			}
		}

		result.Entries = append(result.Entries, MemberAuditEntry{
			Identity: m.Identity,
			Issue:    issue,
			Domain:   m.Domain,
			LastSeen: lastSeen,
		})
	}

	return result, nil
}

// MemberAuditTableReport produces a table from membership audit results.
// Columns: IDENTITY, ISSUE, DOMAIN, DETAILS
func MemberAuditTableReport(result *MemberAuditResult) TableData {
	td := TableData{
		Headers: []string{"IDENTITY", "ISSUE", "DOMAIN", "DETAILS"},
		Rows:    make([][]string, 0, len(result.Entries)),
	}
	for _, e := range result.Entries {
		action := ""
		switch e.Issue {
		case "expired":
			action = "Revoke membership"
		case "expiring-soon":
			action = "Renew before expiry"
		case "no-expiry":
			action = "Add --expires-at"
		case "stale":
			action = "Review and renew or remove"
		}
		td.Rows = append(td.Rows, []string{
			e.Identity,
			e.Issue,
			e.Domain,
			e.LastSeen + " — " + action,
		})
	}
	return td
}
