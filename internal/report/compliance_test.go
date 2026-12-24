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
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/query"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func testReportScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = choristerv1alpha1.AddToScheme(s)
	_ = clientgoscheme.AddToScheme(s)
	return s
}

func testReportApp(name, compliance string, domains []choristerv1alpha1.DomainSpec) *choristerv1alpha1.ChoApplication {
	return &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: query.ControlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners: []string{"admin@example.com"},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: compliance,
				Promotion: choristerv1alpha1.PromotionPolicy{
					RequiredApprovers: 1,
					AllowedRoles:      []string{"org-admin"},
				},
			},
			Domains: domains,
		},
	}
}

// TestComplianceReport_Essential verifies essential profile includes CIS Controls checks.
func TestComplianceReport_Essential(t *testing.T) {
	s := testReportScheme()
	app := testReportApp("myproduct", "essential", []choristerv1alpha1.DomainSpec{{Name: "payments"}})
	cluster := &choristerv1alpha1.ChoCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "chorister-cluster"},
		Status: choristerv1alpha1.ChoClusterStatus{
			CISBenchmark:   "Pass",
			OperatorStatus: map[string]string{"gatekeeper": "Ready"},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, cluster, testNamespace("restricted")).Build()
	q := query.NewQuerier(fc)

	result, err := ComplianceReport(context.Background(), q, app)
	if err != nil {
		t.Fatalf("ComplianceReport error: %v", err)
	}
	if result.Profile != "essential" {
		t.Errorf("expected profile=essential, got %q", result.Profile)
	}
	if len(result.Checks) == 0 {
		t.Fatal("expected at least one compliance check")
	}

	// CC-1 passes because the namespace enforces it, not because Gatekeeper
	// runs: chorister gives Gatekeeper no constraints to enforce.
	foundCC1 := false
	for _, c := range result.Checks {
		if c.ControlID == "CC-1" {
			foundCC1 = true
			if c.Status != "Pass" {
				t.Errorf("CC-1 should Pass when the namespace enforces restricted, got %q", c.Status)
			}
		}
	}
	if !foundCC1 {
		t.Error("expected CC-1 check to be present")
	}
}

// TestComplianceReport_Regulated verifies additional ISO 27001 checks for regulated profile.
func TestComplianceReport_Regulated(t *testing.T) {
	s := testReportScheme()
	app := testReportApp("myproduct", "regulated", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "restricted"},
	})
	app.Spec.Policy.Promotion.RequireSecurityScan = true
	app.Spec.Policy.AuditRetention = "2y"
	cluster := &choristerv1alpha1.ChoCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "chorister-cluster"},
		Status: choristerv1alpha1.ChoClusterStatus{
			CISBenchmark:   "Pass",
			OperatorStatus: map[string]string{"gatekeeper": "Ready", "tetragon": "Ready"},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, cluster).Build()
	q := query.NewQuerier(fc)

	result, err := ComplianceReport(context.Background(), q, app)
	if err != nil {
		t.Fatalf("ComplianceReport error: %v", err)
	}

	// Regulated profile should include ISO 27001 checks
	hasISO := false
	for _, c := range result.Checks {
		if c.Framework == "ISO 27001" {
			hasISO = true
			break
		}
	}
	if !hasISO {
		t.Error("regulated profile should include ISO 27001 checks")
	}
}

// TestComplianceStatusSummary verifies compliant vs non-compliant classification.
func TestComplianceStatusSummary_Compliant(t *testing.T) {
	result := &ComplianceResult{
		AppName: "myproduct",
		Profile: "essential",
		Checks: []ComplianceCheck{
			{Framework: "CIS Controls", ControlID: "CC-1", Status: "Pass", Description: "test"},
			{Framework: "CIS Controls", ControlID: "CC-2", Status: "Pass", Description: "test"},
		},
	}
	ss := ComplianceStatusSummary(result)
	if ss.Phase != "Compliant" {
		t.Errorf("expected Compliant, got %q", ss.Phase)
	}
	if ss.Details["Fail"] != "0" {
		t.Errorf("expected Fail=0, got %q", ss.Details["Fail"])
	}
}

func TestComplianceStatusSummary_NonCompliant(t *testing.T) {
	result := &ComplianceResult{
		AppName: "myproduct",
		Profile: "essential",
		Checks: []ComplianceCheck{
			{Framework: "CIS Controls", ControlID: "CC-1", Status: "Pass"},
			{Framework: "CIS Controls", ControlID: "CC-2", Status: "Fail"},
		},
	}
	ss := ComplianceStatusSummary(result)
	if ss.Phase != "NonCompliant" {
		t.Errorf("expected NonCompliant, got %q", ss.Phase)
	}
}

// TestAuditReport verifies AuditReport table structure.
func TestAuditReport(t *testing.T) {
	entries := []query.AuditEntry{
		{
			Timestamp:   time.Now(),
			Actor:       "alice@co.com",
			Action:      "promote",
			Resource:    "ledger",
			Namespace:   "payments",
			Domain:      "payments",
			Application: "myproduct",
			Result:      "success",
		},
	}
	td := AuditReport(entries)
	if len(td.Headers) == 0 {
		t.Fatal("expected headers")
	}
	if len(td.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(td.Rows))
	}
	if td.Rows[0][1] != "alice@co.com" {
		t.Errorf("expected actor alice@co.com, got %q", td.Rows[0][1])
	}
}

// TestMembershipAuditReport_Flags verifies that expired + restricted-no-expiry memberships are flagged.
func TestMembershipAuditReport_Flags(t *testing.T) {
	s := testReportScheme()
	app := testReportApp("myproduct", "regulated", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "restricted"},
	})

	// Member without expiry on restricted domain
	m1 := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m1"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "alice@co.com", Role: "developer",
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: "Active"},
	}

	// Expired member
	pastTime := metav1.Time{Time: time.Now().Add(-48 * time.Hour)}
	m2 := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m2"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "bob@co.com", Role: "viewer",
			ExpiresAt: &pastTime,
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: "Expired"},
	}

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, m1, m2).Build()
	q := query.NewQuerier(fc)

	result, err := MembershipAuditReport(context.Background(), q, "myproduct")
	if err != nil {
		t.Fatalf("MembershipAuditReport error: %v", err)
	}

	if result.ExpiredCount == 0 {
		t.Error("expected at least 1 expired membership")
	}
	if result.StaleCount == 0 {
		t.Error("expected at least 1 no-expiry-on-restricted membership")
	}

	identities := map[string]bool{}
	for _, e := range result.Entries {
		identities[e.Identity] = true
	}
	if !identities["alice@co.com"] {
		t.Error("alice should be flagged (no expiry on restricted domain)")
	}
	if !identities["bob@co.com"] {
		t.Error("bob should be flagged (expired)")
	}
}

func testNamespace(podSecurity string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "myproduct-payments",
		Labels: map[string]string{"pod-security.kubernetes.io/enforce": podSecurity},
	}}
}

func testPolicy(name string, spec networkingv1.NetworkPolicySpec) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "myproduct-payments"}, Spec: spec,
	}
}

// TestComplianceReport_LooksAtTheCluster gives each check a cluster where the
// control holds, one where it doesn't, and one where nobody can tell.
func TestComplianceReport_LooksAtTheCluster(t *testing.T) {
	ns := testNamespace("restricted")
	both := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	deny := testPolicy("default-deny", networkingv1.NetworkPolicySpec{PolicyTypes: both})
	gp3 := "gp3"
	made := metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))
	claim := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data", Namespace: ns.Name, UID: "1"},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: &gp3, VolumeName: "pv1"},
	}
	unbound := claim.DeepCopy()
	unbound.Spec.VolumeName = ""
	// volume is what the driver of gp3 makes for the claim, with changes.
	volume := func(changes ...func(*corev1.PersistentVolume)) *corev1.PersistentVolume {
		pv := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv1", CreationTimestamp: made,
				Annotations: map[string]string{"pv.kubernetes.io/provisioned-by": "ebs.csi.aws.com"}},
			Spec: corev1.PersistentVolumeSpec{
				StorageClassName: gp3,
				ClaimRef:         &corev1.ObjectReference{Namespace: ns.Name, Name: "data", UID: "1"},
				PersistentVolumeSource: corev1.PersistentVolumeSource{
					CSI: &corev1.CSIPersistentVolumeSource{Driver: "ebs.csi.aws.com", VolumeHandle: "vol-1"},
				},
			},
		}
		for _, change := range changes {
			change(pv)
		}
		return pv
	}
	class := func(params map[string]string) *storagev1.StorageClass {
		return &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: gp3, CreationTimestamp: metav1.NewTime(made.Add(-time.Hour))},
			Provisioner: "ebs.csi.aws.com", Parameters: params,
		}
	}
	encrypted := class(map[string]string{"encrypted": "true"})
	replaced := encrypted.DeepCopy()
	replaced.CreationTimestamp = metav1.NewTime(made.Add(time.Minute))
	member := func(expires *metav1.Time) *choristerv1alpha1.ChoDomainMembership {
		return &choristerv1alpha1.ChoDomainMembership{
			ObjectMeta: metav1.ObjectMeta{Name: "m1", Namespace: query.ControlPlaneNamespace, UID: "uid-1"},
			Spec: choristerv1alpha1.ChoDomainMembershipSpec{
				Application: "myproduct", Domain: "payments", Identity: "alice@co.com", Role: "viewer", ExpiresAt: expires,
			},
		}
	}
	nextYear := metav1.NewTime(time.Now().AddDate(1, 0, 0))
	lastYear, anHourAgo := metav1.NewTime(time.Now().AddDate(-1, 0, 0)), metav1.NewTime(time.Now().Add(-time.Hour))
	renewed := member(&nextYear)
	renewed.Name = "m2"
	binding := func(name, namespace, user, membership string) *rbacv1.RoleBinding {
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: user}},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"},
		}
		if membership != "" {
			rb.Labels = map[string]string{"chorister.dev/membership": membership,
				"chorister.dev/membership-namespace": query.ControlPlaneNamespace, "chorister.dev/membership-uid": "uid-1",
				"chorister.dev/application": "myproduct", "chorister.dev/domain": "payments"}
		}
		return rb
	}
	changed := func(rb *rbacv1.RoleBinding, change func(*rbacv1.RoleBinding)) *rbacv1.RoleBinding {
		change(rb)
		return rb
	}
	prod := func(user string) *rbacv1.RoleBinding {
		return binding("membership-m1-prod", "myproduct-payments", user, "m1")
	}
	bySubject := func(kind, namespace, name string) *rbacv1.RoleBinding {
		return changed(binding("ops", "myproduct-payments", name, ""), func(rb *rbacv1.RoleBinding) {
			rb.Subjects[0].Kind, rb.Subjects[0].Namespace = kind, namespace
		})
	}
	label := func(rb *rbacv1.RoleBinding, name, value string) *rbacv1.RoleBinding {
		return changed(rb, func(rb *rbacv1.RoleBinding) { rb.Labels["chorister.dev/membership-"+name] = value })
	}
	deprovisioned, elsewhere, refused := member(&nextYear), member(&nextYear), member(&nextYear)
	refused.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "NamespaceRefused"}}
	deprovisioned.Status.Phase = "Deprovisioned"
	elsewhere.Namespace = "team"
	clusterWith := func(bench, tetragon string) *choristerv1alpha1.ChoCluster {
		return &choristerv1alpha1.ChoCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "main"},
			Status: choristerv1alpha1.ChoClusterStatus{
				CISBenchmark: bench, OperatorStatus: map[string]string{"tetragon": tetragon},
			},
		}
	}

	tests := []struct {
		name     string
		control  string
		objects  []client.Object
		status   string
		evidence string
	}{
		{"non-root not enforced", "CC-1", []client.Object{testNamespace("baseline")}, CheckFail, "level baseline"},
		{"non-root without namespace", "CC-1", nil, CheckUnknown, "not found"},
		{"default-deny", "CC-2", []client.Object{ns, deny}, CheckPass, "ok: myproduct-payments"},
		{"no policies", "CC-2", []client.Object{ns}, CheckFail, "no policy denies ingress for all pods"},
		{"deny on some pods", "CC-2", []client.Object{ns, testPolicy("some", networkingv1.NetworkPolicySpec{
			PolicyTypes: both, PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
		})}, CheckFail, "no policy denies egress for all pods"},
		{"deny undone", "CC-2", []client.Object{ns, deny, testPolicy("open", networkingv1.NetworkPolicySpec{
			PolicyTypes: both[:1], Ingress: []networkingv1.NetworkPolicyIngressRule{{}},
		})}, CheckFail, "policy open allows all ingress"},
		{"deny undone to the internet", "CC-2", []client.Object{ns, deny, testPolicy("out", networkingv1.NetworkPolicySpec{
			PolicyTypes: both[1:], Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}},
			}},
		})}, CheckFail, "policy out allows egress with 1 address range(s), the widest 0.0.0.0/0"},
		{"no namespace", "CC-2", nil, CheckUnknown, "not found"},
		{"encrypted volume", "CC-3", []client.Object{ns, claim, volume(), encrypted}, CheckPass, "myproduct-payments/data"},
		{"encryption off", "CC-3", []client.Object{ns, claim, volume(), class(map[string]string{"encrypted": "false"})}, CheckFail, "turns encryption off"},
		{"class doesn't say", "CC-3", []client.Object{ns, claim, volume(), class(nil)}, CheckUnknown, "doesn't say"},
		{"mount secret proves nothing", "CC-3", []client.Object{ns, claim, volume(), class(map[string]string{
			"csi.storage.k8s.io/node-stage-secret-name": "ceph",
		})}, CheckUnknown, "doesn't say"},
		{"claim not bound", "CC-3", []client.Object{ns, unbound, encrypted}, CheckUnknown, "not bound"},
		{"volume gone", "CC-3", []client.Object{ns, claim, encrypted}, CheckUnknown, "not found"},
		{"volume of another claim", "CC-3", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Spec.ClaimRef.UID = "2"
		})}, CheckUnknown, "not bound to this claim"},
		{"volume without class", "CC-3", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Spec.StorageClassName = ""
		})}, CheckUnknown, "no StorageClass"},
		{"directory on a node under an encrypted class", "CC-3", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Spec.CSI, pv.Spec.HostPath = nil, &corev1.HostPathVolumeSource{Path: "/data"}
		})}, CheckUnknown, "not made by the driver"},
		{"disk registered by hand", "CC-3", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Annotations = nil
		})}, CheckUnknown, "not made by the driver"},
		{"class replaced after the volume was made", "CC-3", []client.Object{ns, claim, volume(), replaced}, CheckUnknown, "newer than volume"},
		{"database without volume", "CC-3", []client.Object{ns, &choristerv1alpha1.ChoDatabase{
			ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: ns.Name},
			Spec:       choristerv1alpha1.ChoDatabaseSpec{Domain: "payments"},
		}}, CheckUnknown, "ledger (no volume found)"},
		{"no storage", "CC-3", []client.Object{ns}, CheckNotApplicable, ""},
		{"storage without namespace", "CC-3", nil, CheckUnknown, "not found"},
		{"benchmark only scheduled", "CC-4", []client.Object{clusterWith("kube-bench scheduled weekly", "")}, CheckUnknown, "no benchmark result"},
		{"no cluster", "CC-4", nil, CheckUnknown, "no cluster resource found"},
		{"tetragon runs", "A.12.4.1", []client.Object{clusterWith("", "Ready")}, CheckUnknown, "not checked"},
		{"tetragon not available", "A.12.4.1", []client.Object{clusterWith("", "Deployed")}, CheckFail, "Deployed"},
		{"nothing unbuilt in use", "spec-enforced", []client.Object{ns}, CheckNotApplicable, "not looked at"},
		{"a cache without copies", "spec-enforced", []client.Object{ns, &choristerv1alpha1.ChoCache{
			ObjectMeta: metav1.ObjectMeta{Name: "sessions", Namespace: "myproduct-payments"}, Spec: choristerv1alpha1.ChoCacheSpec{HA: true},
		}}, CheckUnknown, "ChoCache myproduct-payments/sessions: spec.ha"},
		{"a membership from a group", "spec-enforced", []client.Object{ns, &choristerv1alpha1.ChoDomainMembership{
			ObjectMeta: metav1.ObjectMeta{Name: "m1", Namespace: member(nil).Namespace},
			Spec:       choristerv1alpha1.ChoDomainMembershipSpec{Application: "myproduct", Source: "oidc-group"},
		}}, CheckUnknown, "/m1: spec.oidcGroup"},
		{"settings without namespace", "spec-enforced", nil, CheckUnknown, "not found"},
		{"membership expires", "A.9.4.1", []client.Object{member(&nextYear)}, CheckPass, "0 of 1"},
		{"access ended with the membership", "A.9.4.1", []client.Object{member(&lastYear), binding("other", "myproduct-orders", "bob@co.com", "")}, CheckPass, "expired: 1"},
		{"access of a current member", "A.9.4.1", []client.Object{member(&nextYear), prod("alice@co.com"), binding("membership-m1", "sandbox", "alice@co.com", "m1")}, CheckPass, "0 of 1"},
		{"access of a removed member", "A.9.4.1", []client.Object{prod("bob@co.com")}, CheckFail, "bob@co.com through RoleBinding myproduct-payments/membership-m1-prod"},
		{"access to a sandbox of a removed member", "A.9.4.1", []client.Object{binding("membership-m1", "sandbox", "bob@co.com", "m1")}, CheckFail, "bob@co.com through RoleBinding sandbox/membership-m1"},
		{"access without any membership", "A.9.4.1", []client.Object{binding("mine", "myproduct-payments", "bob@co.com", "")}, CheckFail, "bob@co.com through RoleBinding myproduct-payments/mine"},
		{"more access next to a membership", "A.9.4.1", []client.Object{member(&nextYear), prod("alice@co.com"), binding("mine", "myproduct-payments", "alice@co.com", "")}, CheckFail, "payments/mine"},
		{"somebody else under the label of a member", "A.9.4.1", []client.Object{member(&nextYear), prod("bob@co.com")}, CheckFail, "bob@co.com through"},
		{"a member who may write", "A.9.4.1", []client.Object{member(&nextYear), changed(prod("alice@co.com"), func(rb *rbacv1.RoleBinding) { rb.RoleRef.Name = "admin" })}, CheckFail, "(admin)"},
		{"a member who left the company", "A.9.4.1", []client.Object{deprovisioned, prod("alice@co.com")}, CheckFail, "alice@co.com through"},
		{"a member of another application of that name", "A.9.4.1", []client.Object{elsewhere, prod("alice@co.com")}, CheckFail, "alice@co.com through"},
		{"a sandbox of another application of that name", "A.9.4.1", []client.Object{label(binding("membership-m1", "sandbox", "bob@co.com", "m1"), "namespace", "team")}, CheckPass, "0 of 0"},
		{"access of another application's member in the domain", "A.9.4.1", []client.Object{member(&nextYear), label(prod("alice@co.com"), "namespace", "team")}, CheckFail, "alice@co.com through"},
		{"left behind by an earlier membership of that name", "A.9.4.1", []client.Object{member(&nextYear), label(prod("alice@co.com"), "uid", "uid-0")}, CheckFail, "alice@co.com through"},
		{"left behind in a sandbox by an earlier membership", "A.9.4.1", []client.Object{member(&nextYear), label(binding("membership-m1", "sandbox", "alice@co.com", "m1"), "uid", "uid-0")}, CheckFail, "sandbox/membership-m1"},
		{"a member who was refused", "A.9.4.1", []client.Object{refused, prod("alice@co.com")}, CheckFail, "alice@co.com through"},
		{"a group", "A.9.4.1", []client.Object{bySubject(rbacv1.GroupKind, "", "sre")}, CheckPass, "doesn't judge: group sre through RoleBinding myproduct-payments/ops"},
		{"a service account", "A.9.4.1", []client.Object{bySubject(rbacv1.ServiceAccountKind, "cho-system", "chorister")}, CheckPass, "service account cho-system/chorister through"},
		{"a part of Kubernetes", "A.9.4.1", []client.Object{bySubject(rbacv1.UserKind, "", "system:kube-scheduler")}, CheckPass, "user system:kube-scheduler through"},
		{"expired an hour ago", "A.9.4.1", []client.Object{member(&anHourAgo), binding("membership-m1-prod", "myproduct-payments", "alice@co.com", "m1")},
			CheckFail, "alice@co.com through RoleBinding myproduct-payments/membership-m1-prod"},
		{"expired with access to a sandbox", "A.9.4.1", []client.Object{member(&lastYear), binding("membership-m1", "sandbox", "alice@co.com", "m1")}, CheckFail, "sandbox/membership-m1"},
		{"expired with access given by hand", "A.9.4.1", []client.Object{member(&lastYear), binding("mine", "myproduct-payments", "alice@co.com", "")}, CheckFail, "myproduct-payments/mine"},
		{"expired and renewed", "A.9.4.1", []client.Object{member(&lastYear), renewed, binding("membership-m2-prod", "myproduct-payments", "alice@co.com", "m2")}, CheckPass, "0 of 2"},
		{"membership never expires", "A.9.4.1", []client.Object{member(nil)}, CheckFail, "alice@co.com as viewer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fc := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(tt.objects...).Build()
			got := complianceCheck(t, fc, tt.control)
			if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, tt.status, tt.evidence)
			}
		})
	}
}

// TestComplianceReport_DefaultDenyExceptions adds one policy to a namespace that
// denies by default. Who may get in has to be said, whichever way it is written.
func TestComplianceReport_DefaultDenyExceptions(t *testing.T) {
	const in, out = networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress
	tcp, udp := corev1.ProtocolTCP, corev1.ProtocolUDP
	port := func(protocol *corev1.Protocol, first int32, last ...int32) networkingv1.NetworkPolicyPort {
		number := intstr.FromInt32(first)
		p := networkingv1.NetworkPolicyPort{Protocol: protocol, Port: &number}
		if len(last) > 0 {
			p.EndPort = &last[0]
		}
		return p
	}
	dns := []networkingv1.NetworkPolicyPort{port(&udp, 53), port(&tcp, 53)}
	web := []networkingv1.NetworkPolicyPort{port(&tcp, 8080)}
	cidrs := func(list ...string) (peers []networkingv1.NetworkPolicyPeer) {
		for _, cidr := range list {
			peers = append(peers, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr}})
		}
		return peers
	}
	from := func(namespaces, pods *metav1.LabelSelector) []networkingv1.NetworkPolicyPeer {
		return []networkingv1.NetworkPolicyPeer{{NamespaceSelector: namespaces, PodSelector: pods}}
	}
	where := func(key string, op metav1.LabelSelectorOperator, values ...string) *metav1.LabelSelector {
		return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: key, Operator: op, Values: values}}}
	}
	all, api := &metav1.LabelSelector{}, where("app", metav1.LabelSelectorOpIn, "api")
	named := &metav1.LabelSelector{MatchLabels: map[string]string{corev1.LabelMetadataName: "myproduct-auth"}}
	allBut := cidrs("0.0.0.0/0")
	allBut[0].IPBlock.Except = []string{"10.0.0.1/32"}
	for _, tt := range []struct {
		name      string
		direction networkingv1.PolicyType
		peers     []networkingv1.NetworkPolicyPeer
		ports     []networkingv1.NetworkPolicyPort
		status    string
		evidence  string
	}{
		{"all TCP and UDP ports", in, nil, []networkingv1.NetworkPolicyPort{{Protocol: &tcp}, {Protocol: &udp}}, CheckFail, "policy web-ingress allows ingress with anybody"},
		{"ports 1 to 65535", in, nil, []networkingv1.NetworkPolicyPort{port(&tcp, 1, 65535)}, CheckFail, "with anybody"},
		{"one port", in, nil, web, CheckFail, "with anybody"},
		{"one port out", out, nil, web, CheckFail, "allows egress with anybody"},
		{"every namespace", in, from(all, nil), nil, CheckFail, "allows all ingress"},
		{"every namespace that has a name", in, from(where(corev1.LabelMetadataName, metav1.LabelSelectorOpExists), nil), nil, CheckFail, "allows all ingress"},
		{"every namespace but one", in, from(where(corev1.LabelMetadataName, metav1.LabelSelectorOpNotIn, "x"), nil), nil, CheckFail, "allows all ingress"},
		{"every pod without a label", in, from(all, where("x", metav1.LabelSelectorOpDoesNotExist)), nil, CheckFail, "allows all ingress"},
		{"labelled pods of every namespace", in, from(all, api), web, CheckUnknown, "pods of any namespace"},
		{"namespaces by label", in, from(where("team", metav1.LabelSelectorOpExists), nil), web, CheckUnknown, "namespaces chosen by labels"},
		{"selector that can't be read", in, from(where("team", "Like", "a"), nil), web, CheckUnknown, "can't be told"},
		{"empty peer", in, from(nil, nil), web, CheckUnknown, "doesn't describe"},
		{"two halves of the internet", in, cidrs("0.0.0.0/1", "128.0.0.0/1"), nil, CheckFail, "2 address range(s), the widest 0.0.0.0/1"},
		{"all addresses but one", out, allBut, web, CheckFail, "0.0.0.0/0"},
		{"all of IPv6", out, cidrs("2000::/3"), web, CheckFail, "2000::/3"},
		{"two /8 networks", in, cidrs("10.0.0.0/8", "11.0.0.0/8"), web, CheckFail, "2 address range(s)"},
		{"range that may hold every pod", in, cidrs("10.0.0.0/8", "10.1.0.0/16"), web, CheckUnknown, "1 address range(s), the widest 10.0.0.0/8"},
		{"range that can't be read", in, cidrs("everywhere"), web, CheckUnknown, "can't be read"},
		{"DNS out", out, nil, dns, CheckFail, "with anybody"},
		{"DNS in", in, nil, dns, CheckFail, "with anybody"},
		{"DNS and more", out, nil, append([]networkingv1.NetworkPolicyPort{port(&tcp, 443)}, dns...), CheckFail, "with anybody"},
		{"DNS and up", out, nil, []networkingv1.NetworkPolicyPort{port(&udp, 53, 65535)}, CheckFail, "with anybody"},

		// These say who they are for, but nobody declared them.
		{"one address", out, cidrs("203.0.113.7/32"), web, CheckUnknown, "allows some egress that chorister didn't declare"},
		{"same namespace", in, from(nil, all), nil, CheckUnknown, "allows some ingress that chorister didn't declare"},
		{"one namespace out", out, from(named, api), web, CheckUnknown, "allows some egress that chorister didn't declare"},
		{"one namespace in", in, from(named, nil), web, CheckUnknown, "allows some ingress that chorister didn't declare"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{tt.direction}}
			if tt.direction == in {
				spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: tt.peers, Ports: tt.ports}}
			} else {
				spec.Egress = []networkingv1.NetworkPolicyEgressRule{{To: tt.peers, Ports: tt.ports}}
			}
			objects := []client.Object{
				testNamespace("restricted"), testPolicy("web-ingress", spec),
				testPolicy("default-deny", networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{in, out}}),
			}
			fc := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(objects...).Build()
			got := complianceCheck(t, fc, "CC-2")
			if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, tt.status, tt.evidence)
			}
		})
	}
}

// TestComplianceReport_AuditLogging verifies that a retention in the policy is
// not enough: the controller has to say that events reach Loki.
func TestComplianceReport_AuditLogging(t *testing.T) {
	head := func(checked time.Time) string {
		data, err := json.Marshal(audit.Head{Chain: "c", Seq: 1, Hash: "h", Began: time.Now(), Checked: checked})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	now := head(time.Now())
	for _, tt := range []struct {
		reason    string
		ready     metav1.ConditionStatus
		retention string
		head      string
		status    string
		evidence  string
	}{
		{"Loki", metav1.ConditionTrue, "2y", now, CheckPass, "auditRetention=2y"},
		{"Loki", metav1.ConditionTrue, "2y", now, CheckPass, "Loki took a line at 20"},
		{"Loki", metav1.ConditionTrue, "2y", head(time.Now().Add(-6 * time.Minute)), CheckUnknown, "is it running?"},
		{"Loki", metav1.ConditionTrue, "2y", head(time.Now().Add(time.Hour)), CheckUnknown, "is it running?"},
		{"Loki", metav1.ConditionTrue, "2y", head(time.Time{}), CheckUnknown, "nothing says when"},
		{"Loki", metav1.ConditionTrue, "2y", "", CheckUnknown, "nothing says when"},
		{"Loki", metav1.ConditionTrue, "2y", "{}", CheckUnknown, "damaged"},
		{"Loki", metav1.ConditionTrue, "", now, CheckFail, "auditRetention is not set"},
		{"Disabled", metav1.ConditionFalse, "2y", now, CheckFail, "not stored: Disabled"},
		{"StdoutOnly", metav1.ConditionFalse, "2y", now, CheckFail, "not stored: StdoutOnly"},
		{"AuditWriteFailed", metav1.ConditionFalse, "2y", now, CheckFail, "not stored: AuditWriteFailed"},
		{"SomethingElse", metav1.ConditionTrue, "2y", now, CheckUnknown, "SomethingElse"},
		{"Loki", metav1.ConditionUnknown, "2y", now, CheckUnknown, "AuditReady is Unknown"},
		{"", "", "2y", now, CheckUnknown, "hasn't said"},
	} {
		app := testReportApp("myproduct", "standard", nil)
		app.Spec.Policy.AuditRetention = tt.retention
		if tt.ready != "" {
			app.Status.Conditions = []metav1.Condition{{Type: "AuditReady", Status: tt.ready, Reason: tt.reason}}
		}
		b := fake.NewClientBuilder().WithScheme(testReportScheme())
		if tt.head != "" {
			b = b.WithObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"},
				Data: map[string]string{"head": tt.head}})
		}
		fc := b.Build()
		if got := findCheck(t, fc, app, "CC-6.1"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s %s: got %s %q, want %s with %q", tt.ready, tt.reason, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

// TestComplianceReport_AuditLogAccess verifies that the audit log only counts as closed
// when chorister's own policy is there and no other one lets somebody in.
func TestComplianceReport_AuditLogAccess(t *testing.T) {
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main"}}
	off := cluster.DeepCopy()
	off.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Enabled: new(bool)}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-monitoring"}}
	policy := func(name string, change func(*networkingv1.NetworkPolicySpec)) client.Object {
		p := compiler.CompileMonitoringPolicies(ns.Name, nil)[0]
		p.Name = name
		change(&p.Spec)
		return p
	}
	closed := policy("loki", func(*networkingv1.NetworkPolicySpec) {})
	everybody := func(s *networkingv1.NetworkPolicySpec) { s.Ingress[0].From = nil }
	cilium := func(kind, namespace string, selector map[string]any) client.Object {
		p := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"endpointSelector": selector}}}
		p.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind})
		p.SetNamespace(namespace)
		p.SetName("other")
		return p
	}
	elsewhere := map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "shop"}}
	for name, tt := range map[string]struct {
		objects          []client.Object
		status, evidence string
	}{
		"closed":                {[]client.Object{cluster, ns, closed}, CheckPass, "admin audit verify"},
		"no policy":             {[]client.Object{cluster, ns}, CheckFail, "no policy limits"},
		"changed":               {[]client.Object{cluster, ns, policy("loki", everybody)}, CheckFail, "no policy limits"},
		"a second one opens it": {[]client.Object{cluster, ns, closed, policy("mine", everybody)}, CheckUnknown, "cho-monitoring/mine"},
		"a second one for others": {[]client.Object{cluster, ns, closed, policy("mine", func(s *networkingv1.NetworkPolicySpec) {
			everybody(s)
			s.PodSelector.MatchExpressions[0].Values[0] = "x"
		})}, CheckPass, "ok"},
		"a Cilium policy":            {[]client.Object{cluster, ns, closed, cilium(kindCiliumPolicy, ns.Name, map[string]any{})}, CheckUnknown, "CiliumNetworkPolicy other"},
		"cluster-wide":               {[]client.Object{cluster, ns, closed, cilium(kindCiliumClusterPolicy, "", map[string]any{})}, CheckUnknown, "CiliumClusterwideNetworkPolicy other"},
		"cluster-wide for elsewhere": {[]client.Object{cluster, ns, closed, cilium(kindCiliumClusterPolicy, "", elsewhere)}, CheckPass, "ok"},
		"no Loki":                    {[]client.Object{off, ns, closed}, CheckUnknown, "runs no Loki"},
		"no namespace":               {[]client.Object{cluster}, CheckUnknown, "not found"},
	} {
		app := testReportApp("myproduct", "standard", nil)
		fc := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(tt.objects...).Build()
		if got := findCheck(t, fc, app, "CC-6.6"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", name, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

// That rules which are all there pass is tested against a real API server, which adds
// defaults to them: see internal/webhook/v1alpha1/admission_policy_test.go.
func TestComplianceReport_AdmissionRulesMissing(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(testReportScheme()).Build()
	if got := findCheck(t, c, testReportApp("myproduct", "essential", nil), "CC-2.1"); got.Status != CheckFail || !strings.Contains(got.Evidence, "chorister-network-policies is missing") {
		t.Errorf("got %s %q", got.Status, got.Evidence)
	}
}

func TestComplianceReport_EncryptionInTransit(t *testing.T) {
	node := func(key int64) []client.Object {
		cilium := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"encryption": map[string]any{"key": key}}}}
		cilium.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNode"})
		cilium.SetName("a")
		return []client.Object{cilium, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "a"}}, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
			Spec:       corev1.PodSpec{NodeName: "a", HostNetwork: true},
			Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}}
	}
	for _, tt := range []struct {
		sensitivity      string
		objects          []client.Object
		status, evidence string
	}{
		{"restricted", node(3), CheckPass, "doesn't encrypt between pods on the same node"},
		{"confidential", node(0), CheckFail, "encryption.enabled=true"},
		{"restricted", nil, CheckUnknown, "no nodes found"},
		{"internal", node(0), CheckNotApplicable, "none is confidential"},
	} {
		app := testReportApp("myproduct", "essential", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: tt.sensitivity}})
		c := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(tt.objects...).Build()
		if got := findCheck(t, c, app, "CC-5"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", tt.sensitivity, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

func TestComplianceReport_Scans(t *testing.T) {
	scan := func(age time.Duration) client.Object {
		return &choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "cho-system"},
			Spec:   choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "myproduct", Domain: "payments", Trigger: "periodic"},
			Status: choristerv1alpha1.ChoVulnerabilityReportStatus{ScannedAt: &metav1.Time{Time: time.Now().Add(-age)}}}
	}
	for _, tt := range []struct {
		name      string
		scanning  string // status/reason/message of the condition
		criticals string
		report    client.Object
		status    string
		evidence  string
	}{
		{"scanned and clean", "True/ScanCompleted/Scanned 1 images", "True/NoneFound/x", scan(time.Hour), CheckPass, "Scanned 1 images"},
		{"a hole", "True/ScanCompleted/x", "False/CriticalFindings/CVE-1 in good:1", scan(time.Hour), CheckFail, "CVE-1 in good:1"},
		{"a hole and an image that can't be scanned", "False/ScanFailed/UNAUTHORIZED", "False/CriticalFindings/CVE-1", scan(time.Hour), CheckFail, "UNAUTHORIZED"},
		{"no scanner", "False/ScannerUnavailable/no trivy", "Unknown/NotScanned/x", nil, CheckFail, "no trivy"},
		{"a new image", "Unknown/ScanPending/Not scanned yet: good:2", "Unknown/NotScanned/x", nil, CheckUnknown, "good:2"},
		{"nothing to scan", "Unknown/NothingToScan/x", "Unknown/NotScanned/x", nil, CheckNotApplicable, ""},
		{"the controller is gone", "True/ScanCompleted/x", "True/NoneFound/x", scan(48 * time.Hour), CheckUnknown, "domain payments: no scan in the last 26h"},
		{"no condition", "", "", nil, CheckUnknown, "hasn't said"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app := testReportApp("myproduct", "standard", []choristerv1alpha1.DomainSpec{{Name: "payments"}})
			app.Namespace = "cho-system"
			for kind, text := range map[string]string{"VulnerabilityScanningReady": tt.scanning, "NoCriticalVulnerabilities": tt.criticals} {
				if c := strings.SplitN(text, "/", 3); text != "" {
					app.Status.Conditions = append(app.Status.Conditions, metav1.Condition{Type: kind, Status: metav1.ConditionStatus(c[0]), Reason: c[1], Message: c[2]})
				}
			}
			b := fake.NewClientBuilder().WithScheme(testReportScheme())
			if tt.report != nil {
				b = b.WithObjects(tt.report)
			}
			got := findCheck(t, b.Build(), app, "CC-7.1")
			if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, tt.status, tt.evidence)
			}
		})
	}
}

// TestComplianceReport_ErrorIsUnknown verifies that a check that couldn't read
// the cluster says so, with the error, for every check that reads it.
func TestComplianceReport_ErrorIsUnknown(t *testing.T) {
	denied := fmt.Errorf("access denied")
	fc := fake.NewClientBuilder().WithScheme(testReportScheme()).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return denied
		},
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return denied
		},
	}).Build()
	for _, control := range []string{"CC-1", "CC-2", "CC-3", "CC-4", "CC-5", "CC-6.6", "CC-7.1", "A.12.4.1", "A.9.4.1", "spec-enforced"} {
		got := complianceCheck(t, fc, control)
		if got.Status != CheckUnknown || !strings.Contains(got.Evidence, "access denied") {
			t.Errorf("%s: got %s %q, want Unknown with the error", control, got.Status, got.Evidence)
		}
	}
}

func complianceCheck(t *testing.T, c client.Client, control string) ComplianceCheck {
	t.Helper()
	app := testReportApp("myproduct", "regulated", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "restricted"}})
	app.Spec.Policy.Promotion.RequireSecurityScan = true
	return findCheck(t, c, app, control)
}

func findCheck(t *testing.T, c client.Client, app *choristerv1alpha1.ChoApplication, control string) ComplianceCheck {
	t.Helper()
	result, err := ComplianceReport(context.Background(), query.NewQuerier(c), app)
	if err != nil {
		t.Fatalf("ComplianceReport error: %v", err)
	}
	for _, check := range result.Checks {
		if check.ControlID == control {
			return check
		}
	}
	t.Fatalf("no check %s in the report", control)
	return ComplianceCheck{}
}

func TestComplianceStatusSummary_UnknownIsNotCompliant(t *testing.T) {
	ss := ComplianceStatusSummary(&ComplianceResult{Checks: []ComplianceCheck{{Status: CheckPass}, {Status: CheckUnknown}}})
	if ss.Phase != "Unverified" || ss.Details["Pass"] != "1" || ss.Details["Unknown"] != "1" || ss.Details["Total Checks"] != "2" {
		t.Errorf("got phase %q, details %v", ss.Phase, ss.Details)
	}
}

func TestComplianceReport_ApplicationSettingNotEnforced(t *testing.T) {
	app := testReportApp("myproduct", "regulated", nil)
	app.Spec.Policy.Promotion.RequireTicketRef = true
	got := findCheck(t, fake.NewClientBuilder().WithScheme(testReportScheme()).Build(), app, "spec-enforced")
	if got.Status != CheckUnknown || !strings.Contains(got.Evidence, "spec.policy.promotion.requireTicketRef") {
		t.Errorf("got %s %q, want Unknown with the name of the field", got.Status, got.Evidence)
	}
}
