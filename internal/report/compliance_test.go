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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/config/admission"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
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

// testCluster is a cluster of one node, whose Cilium agent runs.
func testCluster(objects ...client.Object) *fake.ClientBuilder {
	return fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(objects...).WithObjects(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "a"}}, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "kube-system", Labels: map[string]string{"k8s-app": "cilium"}},
			Spec:       corev1.PodSpec{NodeName: "a", HostNetwork: true},
			Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		})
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
			CISBenchmark: "Pass",
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, cluster, testNamespace("restricted")).Build()
	q := query.NewQuerier(fc)

	result, err := ComplianceReport(context.Background(), q, nil, app)
	if err != nil {
		t.Fatalf("ComplianceReport error: %v", err)
	}
	if result.Profile != "essential" {
		t.Errorf("expected profile=essential, got %q", result.Profile)
	}
	if len(result.Checks) == 0 {
		t.Fatal("expected at least one compliance check")
	}

	// pod-security-restricted passes because the namespace enforces it.
	found := false
	for _, c := range result.Checks {
		if c.ControlID == "pod-security-restricted" {
			found = true
			if c.Status != "Pass" {
				t.Errorf("pod-security-restricted should Pass when the namespace enforces restricted, got %q", c.Status)
			}
		}
	}
	if !found {
		t.Error("expected pod-security-restricted check to be present")
	}
}

// TestComplianceStatusSummary verifies what the summary says when checks pass or fail.
func TestComplianceStatusSummary_Passed(t *testing.T) {
	result := &ComplianceResult{
		AppName: "myproduct",
		Profile: "essential",
		Checks: []ComplianceCheck{
			{ControlID: "pod-security-restricted", Status: "Pass", Description: "test"},
			{ControlID: "network-default-deny", Status: "Pass", Description: "test"},
		},
	}
	ss := ComplianceStatusSummary(result)
	if ss.Phase != "Passed" {
		t.Errorf("expected Passed, got %q", ss.Phase)
	}
	if ss.Details["Fail"] != "0" {
		t.Errorf("expected Fail=0, got %q", ss.Details["Fail"])
	}
}

func TestComplianceStatusSummary_Failed(t *testing.T) {
	result := &ComplianceResult{
		AppName: "myproduct",
		Profile: "essential",
		Checks: []ComplianceCheck{
			{ControlID: "pod-security-restricted", Status: "Pass"},
			{ControlID: "network-default-deny", Status: "Fail"},
		},
	}
	ss := ComplianceStatusSummary(result)
	if ss.Phase != "Failed" {
		t.Errorf("expected Failed, got %q", ss.Phase)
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
		t.Error("expected at least 1 no-expiry membership")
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
		Name:        "myproduct-payments",
		Labels:      map[string]string{"pod-security.kubernetes.io/enforce": podSecurity},
		Annotations: map[string]string{ownership.Annotation: "ChoApplication/" + query.ControlPlaneNamespace + "/myproduct"},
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
	pinned := func(version string) *corev1.Namespace {
		ns := testNamespace("restricted")
		ns.Labels["pod-security.kubernetes.io/enforce-version"] = version
		return ns
	}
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
	local := encrypted.DeepCopy() // Knows no parameter "encrypted".
	local.Provisioner = "disk.example.com"
	declared := local.DeepCopy()
	declared.Annotations = map[string]string{"storageclass.kubernetes.io/is-encrypted": "true"}
	localVolume := volume(func(pv *corev1.PersistentVolume) {
		pv.Spec.CSI.Driver, pv.Annotations["pv.kubernetes.io/provisioned-by"] = local.Provisioner, local.Provisioner
	})
	inNamespace := metav1.ObjectMeta{Name: "x", Namespace: ns.Name}
	queue, cache := &choristerv1alpha1.ChoQueue{ObjectMeta: inNamespace}, &choristerv1alpha1.ChoCache{ObjectMeta: inNamespace}
	keeps := cache.DeepCopy()
	keeps.Spec.Persistence = &choristerv1alpha1.CachePersistenceSpec{Enabled: true}
	storage := func(variant string) client.Object {
		return &choristerv1alpha1.ChoStorage{ObjectMeta: inNamespace, Spec: choristerv1alpha1.ChoStorageSpec{Variant: variant}}
	}
	// claimed is the encrypted volume of a claim with this name.
	// backedUp is a database whose last backup is that old, if it has one.
	backedUp := func(status metav1.ConditionStatus, ago time.Duration, archived bool) client.Object {
		db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "myproduct-payments"}}
		if archived {
			db.Status.ArchivedAt = &metav1.Time{Time: time.Now()}
		}
		if status != "" {
			db.Status.Conditions = []metav1.Condition{{Type: "BackedUp", Status: status, Message: "chorister says how it is"}}
		}
		if ago > 0 {
			db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{StartedAt: metav1.NewTime(time.Now().Add(-ago)), Path: "s3://safe/x"}
		}
		return db
	}
	twice := backedUp(metav1.ConditionTrue, time.Hour, false).(*choristerv1alpha1.ChoDatabase)
	twice.Spec.HA = true
	// noMore is an archived one of which StackGres can't make another backup.
	noMore := func(status metav1.ConditionStatus, ago time.Duration) client.Object {
		db := backedUp(status, ago, true).(*choristerv1alpha1.ChoDatabase)
		db.Status.Conditions = append(db.Status.Conditions, metav1.Condition{Type: "ChangesSaved", Reason: "NoLastBackup", Message: "It gets no last backup"})
		return db
	}
	// sent is one with a backup of today, whose later changes are in the bucket up to noon, as chorister saw so long ago.
	sent := func(status metav1.ConditionStatus, ago time.Duration) client.Object {
		db := backedUp(metav1.ConditionTrue, time.Hour, false).(*choristerv1alpha1.ChoDatabase)
		db.Status.Conditions = append(db.Status.Conditions, metav1.Condition{Type: "ChangesSaved", Status: status, Message: "changes up to noon"})
		db.Status.Changes = &choristerv1alpha1.SavedChanges{CheckedAt: metav1.NewTime(time.Now().Add(-ago))}
		return db
	}
	claimed := func(name string, more ...client.Object) []client.Object {
		c := claim.DeepCopy()
		c.Name = name
		return append(more, ns, c, encrypted, volume(func(pv *corev1.PersistentVolume) { pv.Spec.ClaimRef.Name = name }))
	}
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
	// everywhere gives somebody a role in the whole cluster.
	everywhere := func(kind, name string, role *rbacv1.ClusterRole, more ...client.Object) []client.Object {
		s := rbacv1.Subject{Kind: kind, Name: name}
		if kind == rbacv1.ServiceAccountKind {
			s.Namespace = "ops"
		}
		return append(more, role, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "all-" + role.Name}, Subjects: []rbacv1.Subject{s},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: role.Name}})
	}
	can := func(name, group, resource, verb string) *rbacv1.ClusterRole {
		return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{group}, Resources: []string{resource}, Verbs: []string{verb}}}}
	}
	reader, master := can("reader", "", "pods/log", "get"), can("master", "*", "*", "*")
	const farAway = "2999-01-01"
	end, _ := time.Parse(time.DateOnly, farAway)
	never := metav1.NewTime(end)
	deprovisioned, elsewhere, refused := member(&nextYear), member(&nextYear), member(&nextYear)
	refused.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "NamespaceRefused"}}
	deprovisioned.Status.Phase = "Deprovisioned"
	elsewhere.Namespace = "team"
	clusterWith := func(bench, tetragon string) *choristerv1alpha1.ChoCluster {
		return &choristerv1alpha1.ChoCluster{
			ObjectMeta: metav1.ObjectMeta{Name: "main"},
			Status: choristerv1alpha1.ChoClusterStatus{
				CISBenchmark: bench, Requirements: []choristerv1alpha1.RequirementStatus{{Name: "tetragon", State: tetragon, Message: "Tetragon: " + tetragon}},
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
		{"non-root not enforced", "pod-security-restricted", []client.Object{testNamespace("baseline")}, CheckFail, "level baseline"},
		{"non-root without namespace", "pod-security-restricted", nil, CheckUnknown, "not found"},
		{"non-root", "pod-security-restricted", []client.Object{ns}, CheckPass, "ok: myproduct-payments"},
		{"the newest rules", "pod-security-restricted", []client.Object{pinned("latest")}, CheckPass, "ok: myproduct-payments"},
		{"old rules", "pod-security-restricted", []client.Object{pinned("v1.7")}, CheckUnknown, "myproduct-payments (the rules of Kubernetes v1.7"},
		{"default-deny", "network-default-deny", []client.Object{ns, deny}, CheckPass, "ok: myproduct-payments"},
		{"no policies", "network-default-deny", []client.Object{ns}, CheckFail, "no policy denies ingress for all pods"},
		{"deny on some pods", "network-default-deny", []client.Object{ns, testPolicy("some", networkingv1.NetworkPolicySpec{
			PolicyTypes: both, PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
		})}, CheckFail, "no policy denies egress for all pods"},
		{"deny undone", "network-default-deny", []client.Object{ns, deny, testPolicy("open", networkingv1.NetworkPolicySpec{
			PolicyTypes: both[:1], Ingress: []networkingv1.NetworkPolicyIngressRule{{}},
		})}, CheckFail, "policy open allows all ingress"},
		{"deny undone to the internet", "network-default-deny", []client.Object{ns, deny, testPolicy("out", networkingv1.NetworkPolicySpec{
			PolicyTypes: both[1:], Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}},
			}},
		})}, CheckFail, "policy out allows egress with 1 address range(s), the widest 0.0.0.0/0"},
		{"no namespace", "network-default-deny", nil, CheckUnknown, "not found"},
		{"encrypted volume", "volumes-encrypted", []client.Object{ns, claim, volume(), encrypted}, CheckPass, "myproduct-payments/data"},
		{"encryption off", "volumes-encrypted", []client.Object{ns, claim, volume(), class(map[string]string{"encrypted": "false"})}, CheckFail, "turns encryption off"},
		{"class doesn't say", "volumes-encrypted", []client.Object{ns, claim, volume(), class(nil)}, CheckUnknown, "doesn't say"},
		{"mount secret proves nothing", "volumes-encrypted", []client.Object{ns, claim, volume(), class(map[string]string{
			"csi.storage.k8s.io/node-stage-secret-name": "ceph",
		})}, CheckUnknown, "doesn't say"},
		{"claim not bound", "volumes-encrypted", []client.Object{ns, unbound, encrypted}, CheckUnknown, "not bound"},
		{"volume gone", "volumes-encrypted", []client.Object{ns, claim, encrypted}, CheckUnknown, "not found"},
		{"volume of another claim", "volumes-encrypted", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Spec.ClaimRef.UID = "2"
		})}, CheckUnknown, "not bound to this claim"},
		{"volume without class", "volumes-encrypted", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Spec.StorageClassName = ""
		})}, CheckUnknown, "no StorageClass"},
		{"directory on a node under an encrypted class", "volumes-encrypted", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Spec.CSI, pv.Spec.HostPath = nil, &corev1.HostPathVolumeSource{Path: "/data"}
		})}, CheckUnknown, "has no CSI driver"},
		{"disk registered by hand", "volumes-encrypted", []client.Object{ns, claim, encrypted, volume(func(pv *corev1.PersistentVolume) {
			pv.Annotations = nil
		})}, CheckUnknown, "not made by the driver"},
		{"class replaced after the volume was made", "volumes-encrypted", []client.Object{ns, claim, volume(), replaced}, CheckUnknown, "newer than volume"},
		{"database without volume", "volumes-encrypted", []client.Object{ns, &choristerv1alpha1.ChoDatabase{
			ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: ns.Name},
			Spec:       choristerv1alpha1.ChoDatabaseSpec{Domain: "payments"},
		}}, CheckUnknown, "ledger (no volume found)"},
		{"driver that knows no parameter for it", "volumes-encrypted", []client.Object{ns, claim, localVolume, local}, CheckUnknown, "doesn't know whether its driver disk.example.com acts on that"},
		{"such a driver, but an administrator vouches", "volumes-encrypted", []client.Object{ns, claim, localVolume, declared}, CheckPass, "myproduct-payments/data"},
		{"queue without volume", "volumes-encrypted", []client.Object{ns, queue}, CheckUnknown, "queue myproduct-payments/x (no volume found)"},
		{"queue beside a volume of something else", "volumes-encrypted", claimed("data-x-y-0", queue), CheckUnknown, "queue myproduct-payments/x (no volume found)"},
		{"queue", "volumes-encrypted", claimed("data-x-0", queue), CheckPass, "myproduct-payments/data-x-0"},
		{"cache that keeps nothing", "volumes-encrypted", []client.Object{ns, cache}, CheckNotApplicable, ""},
		{"cache without volume", "volumes-encrypted", []client.Object{ns, keeps}, CheckUnknown, "cache myproduct-payments/x (no volume found)"},
		{"file storage without volume", "volumes-encrypted", claimed("data", storage("file")), CheckUnknown, "file storage myproduct-payments/x (no volume found)"},
		{"block storage", "volumes-encrypted", claimed("x", storage("block")), CheckPass, "myproduct-payments/x"},
		{"object storage", "volumes-encrypted", claimed("x", storage("object")), CheckUnknown, "object storage myproduct-payments/x (chorister doesn't look at buckets)"},
		{"backup of today", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionTrue, time.Hour, false)}, CheckPass, "ok: myproduct-payments/main (of 20"},
		{"one instance", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionTrue, time.Hour, false)}, CheckPass, "No backup was restored for this. ok: "},
		{"two instances", "databases-backed-up", []client.Object{ns, twice}, CheckPass, "for this. myproduct-payments/main has ha: it asks for a second instance on another node, which takes over by itself if it runs. This is best effort: "},
		{"backup that failed", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionFalse, time.Hour, false)}, CheckFail, "myproduct-payments/main (chorister says how it is)"},
		{"old backup of a controller that stopped", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionTrue, 49*time.Hour, false)}, CheckFail, "its last backup is of"},
		{"changes in the bucket", "databases-backed-up", []client.Object{ns, sent(metav1.ConditionTrue, time.Minute)}, CheckPass, "in s3://safe/x. changes up to noon)"},
		{"changes that didn't arrive", "databases-backed-up", []client.Object{ns, sent(metav1.ConditionFalse, time.Minute)}, CheckFail, "in s3://safe/x. changes up to noon)"},
		{"changes that nobody looked for since", "databases-backed-up", []client.Object{ns, sent(metav1.ConditionTrue, time.Hour)}, CheckFail, "chorister hasn't looked since"},
		{"a look at the changes that is still to come", "databases-backed-up", []client.Object{ns, sent(metav1.ConditionTrue, -1000*time.Hour)}, CheckFail, "Nobody knows when chorister last looked"},
		{"no backup yet", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionUnknown, 0, false)}, CheckUnknown, "chorister says how it is"},
		{"nobody looked at the backups", "databases-backed-up", []client.Object{ns, backedUp("", 0, false)}, CheckUnknown, "hasn't said anything"},
		{"archived database", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionTrue, time.Hour, true)}, CheckPass, "archived"},
		{"archived database without backups", "databases-backed-up", []client.Object{ns, backedUp(metav1.ConditionFalse, 0, true)}, CheckFail, "myproduct-payments/main (chorister says how it is)"},
		{"archived database with a problem that gets no last backup", "databases-backed-up", []client.Object{ns, noMore(metav1.ConditionFalse, time.Hour)}, CheckFail, "myproduct-payments/main (chorister says how it is)"},
		{"archived database without SGCluster", "databases-backed-up", []client.Object{ns, noMore(metav1.ConditionTrue, time.Hour)}, CheckPass, "in s3://safe/x. It gets no last backup)"},
		{"archived database without SGCluster and backup", "databases-backed-up", []client.Object{ns, noMore(metav1.ConditionTrue, 0)}, CheckFail, "myproduct-payments/main (it has no backup. It gets no last backup)"},
		{"no database to back up", "databases-backed-up", []client.Object{ns}, CheckNotApplicable, ""},
		{"no storage", "volumes-encrypted", []client.Object{ns}, CheckNotApplicable, ""},
		{"storage without namespace", "volumes-encrypted", nil, CheckUnknown, "not found"},
		{"benchmark only scheduled", "kube-bench-result", []client.Object{clusterWith("kube-bench scheduled weekly", "")}, CheckUnknown, "No benchmark result"},
		{"no cluster", "kube-bench-result", nil, CheckUnknown, "no cluster resource found"},
		{"tetragon runs", "runtime-monitoring", []client.Object{clusterWith("", choristerv1alpha1.RequirementWorks)}, CheckUnknown, "not checked"},
		{"tetragon not there", "runtime-monitoring", []client.Object{clusterWith("", choristerv1alpha1.RequirementMissing)}, CheckFail, "Missing"},
		{"tetragon can't be judged", "runtime-monitoring", []client.Object{clusterWith("", choristerv1alpha1.RequirementUnknown)}, CheckUnknown, "Unknown"},
		{"nothing unbuilt in use", "spec-enforced", []client.Object{ns}, CheckNotApplicable, "not looked at"},
		{"a cache without copies", "spec-enforced", []client.Object{ns, &choristerv1alpha1.ChoCache{
			ObjectMeta: metav1.ObjectMeta{Name: "sessions", Namespace: "myproduct-payments"}, Spec: choristerv1alpha1.ChoCacheSpec{HA: true},
		}}, CheckUnknown, "ChoCache myproduct-payments/sessions: spec.ha"},
		{"a membership from a group", "spec-enforced", []client.Object{ns, &choristerv1alpha1.ChoDomainMembership{
			ObjectMeta: metav1.ObjectMeta{Name: "m1", Namespace: member(nil).Namespace},
			Spec:       choristerv1alpha1.ChoDomainMembershipSpec{Application: "myproduct", Source: "oidc-group"},
		}}, CheckUnknown, "/m1: spec.oidcGroup"},
		{"settings without namespace", "spec-enforced", nil, CheckUnknown, "not found"},
		{"membership expires", "restricted-access-expires", []client.Object{member(&nextYear)}, CheckPass, "0 of 1"},
		{"access ended with the membership", "restricted-access-expires", []client.Object{member(&lastYear), binding("other", "myproduct-orders", "bob@co.com", "")}, CheckPass, "expired: 1"},
		{"access of a current member", "restricted-access-expires", []client.Object{member(&nextYear), prod("alice@co.com"), binding("membership-m1", "sandbox", "alice@co.com", "m1")}, CheckPass, "0 of 1"},
		{"access of a removed member", "restricted-access-expires", []client.Object{prod("bob@co.com")}, CheckFail, "bob@co.com through RoleBinding myproduct-payments/membership-m1-prod"},
		{"access to a sandbox of a removed member", "restricted-access-expires", []client.Object{binding("membership-m1", "sandbox", "bob@co.com", "m1")}, CheckFail, "bob@co.com through RoleBinding sandbox/membership-m1"},
		{"access without any membership", "restricted-access-expires", []client.Object{binding("mine", "myproduct-payments", "bob@co.com", "")}, CheckFail, "bob@co.com through RoleBinding myproduct-payments/mine"},
		{"more access next to a membership", "restricted-access-expires", []client.Object{member(&nextYear), prod("alice@co.com"), binding("mine", "myproduct-payments", "alice@co.com", "")}, CheckFail, "payments/mine"},
		{"somebody else under the label of a member", "restricted-access-expires", []client.Object{member(&nextYear), prod("bob@co.com")}, CheckFail, "bob@co.com through"},
		{"a member who may write", "restricted-access-expires", []client.Object{member(&nextYear), changed(prod("alice@co.com"), func(rb *rbacv1.RoleBinding) { rb.RoleRef.Name = "admin" })}, CheckFail, "(admin)"},
		{"a member who left the company", "restricted-access-expires", []client.Object{deprovisioned, prod("alice@co.com")}, CheckFail, "alice@co.com through"},
		{"a member of another application of that name", "restricted-access-expires", []client.Object{elsewhere, prod("alice@co.com")}, CheckFail, "alice@co.com through"},
		{"a sandbox of another application of that name", "restricted-access-expires", []client.Object{label(binding("membership-m1", "sandbox", "bob@co.com", "m1"), "namespace", "team")}, CheckPass, "0 of 0"},
		{"access of another application's member in the domain", "restricted-access-expires", []client.Object{member(&nextYear), label(prod("alice@co.com"), "namespace", "team")}, CheckFail, "alice@co.com through"},
		{"left behind by an earlier membership of that name", "restricted-access-expires", []client.Object{member(&nextYear), label(prod("alice@co.com"), "uid", "uid-0")}, CheckFail, "alice@co.com through"},
		{"left behind in a sandbox by an earlier membership", "restricted-access-expires", []client.Object{member(&nextYear), label(binding("membership-m1", "sandbox", "alice@co.com", "m1"), "uid", "uid-0")}, CheckFail, "sandbox/membership-m1"},
		{"a member who was refused", "restricted-access-expires", []client.Object{refused, prod("alice@co.com")}, CheckFail, "alice@co.com through"},
		{"a group", "restricted-access-expires", []client.Object{bySubject(rbacv1.GroupKind, "", "sre")}, CheckPass, "doesn't judge: group sre through RoleBinding myproduct-payments/ops"},
		{"a service account", "restricted-access-expires", []client.Object{bySubject(rbacv1.ServiceAccountKind, "cho-system", "chorister")}, CheckPass, "service account cho-system/chorister through"},
		{"a part of Kubernetes", "restricted-access-expires", []client.Object{bySubject(rbacv1.UserKind, "", "system:kube-scheduler")}, CheckPass, "user system:kube-scheduler through"},
		{"expired an hour ago", "restricted-access-expires", []client.Object{member(&anHourAgo), binding("membership-m1-prod", "myproduct-payments", "alice@co.com", "m1")},
			CheckFail, "alice@co.com through RoleBinding myproduct-payments/membership-m1-prod"},
		{"expired with access to a sandbox", "restricted-access-expires", []client.Object{member(&lastYear), binding("membership-m1", "sandbox", "alice@co.com", "m1")}, CheckFail, "sandbox/membership-m1"},
		{"expired with access given by hand", "restricted-access-expires", []client.Object{member(&lastYear), binding("mine", "myproduct-payments", "alice@co.com", "")}, CheckFail, "myproduct-payments/mine"},
		{"expired and renewed", "restricted-access-expires", []client.Object{member(&lastYear), renewed, binding("membership-m2-prod", "myproduct-payments", "alice@co.com", "m2")}, CheckPass, "0 of 2"},
		{"membership that ends when nobody is left", "restricted-access-expires", []client.Object{member(&never)}, CheckFail, "ends more than a year from now: alice@co.com as viewer on " + farAway},
		{"everybody with a login", "restricted-access-expires", []client.Object{bySubject(rbacv1.GroupKind, "", "system:authenticated")}, CheckFail, "everybody in system:authenticated through RoleBinding myproduct-payments/ops"},
		{"everybody without a login", "restricted-access-expires", []client.Object{bySubject(rbacv1.GroupKind, "", "system:unauthenticated")}, CheckFail, "everybody in system:unauthenticated"},
		{"every account", "restricted-access-expires", []client.Object{bySubject(rbacv1.GroupKind, "", "system:serviceaccounts")}, CheckFail, "everybody in system:serviceaccounts"},
		{"a person in the whole cluster", "restricted-access-expires", everywhere(rbacv1.UserKind, "eve", reader), CheckFail, "access to every domain without an end: eve through ClusterRoleBinding all-reader (reader)"},
		{"a member in the whole cluster", "restricted-access-expires", everywhere(rbacv1.UserKind, "alice@co.com", reader, member(&nextYear)), CheckFail, "alice@co.com through ClusterRoleBinding"},
		{"everybody in the whole cluster", "restricted-access-expires", everywhere(rbacv1.GroupKind, "system:authenticated", reader), CheckFail, "everybody in system:authenticated through ClusterRoleBinding"},
		{"everybody is administrator", "restricted-access-expires", everywhere(rbacv1.GroupKind, "system:authenticated", master), CheckFail, "everybody in system:authenticated through ClusterRoleBinding"},
		{"a person who only sees nodes", "restricted-access-expires", everywhere(rbacv1.UserKind, "eve", can("nodes", "", "nodes/status", "get"), member(&nextYear)), CheckPass, "0 of 1"},
		{"a person who only sees requests to open", "restricted-access-expires", everywhere(rbacv1.UserKind, "eve", can("requests", "chorister.dev", "choopeningrequests", "list"), member(&nextYear)), CheckPass, "0 of 1"},
		{"an administrator", "restricted-access-expires", everywhere(rbacv1.UserKind, "root", master, everywhere(rbacv1.UserKind, "root", reader)...), CheckPass,
			"Administrators, whose access has no end and doesn't count here: user root through ClusterRoleBinding all-master (master), user root through ClusterRoleBinding all-reader (reader)"},
		{"a group in the whole cluster", "restricted-access-expires", everywhere(rbacv1.GroupKind, "sre", reader), CheckPass, "doesn't judge: group sre through ClusterRoleBinding all-reader (reader)"},
		{"an operator", "restricted-access-expires", everywhere(rbacv1.ServiceAccountKind, "operator", reader, member(&nextYear)), CheckPass, "0 of 1"},
		{"membership never expires", "restricted-access-expires", []client.Object{member(nil)}, CheckFail, "alice@co.com as viewer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fc := testCluster(tt.objects...).Build()
			got := complianceCheck(t, fc, tt.control)
			if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
				t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, tt.status, tt.evidence)
			}
		})
	}
}

// Kubernetes made a claim for a pod that restarted while its SGCluster was being deleted. chorister has it on no record and leaves it, so the evidence has to name it.
func TestEvidenceNamesWhatADatabaseLeft(t *testing.T) {
	const left = "myproduct-payments/payments-main-data-payments-main-0 (the volume claim of an SGCluster payments-main"
	key := "PersistentVolumeClaim/myproduct-payments/payments-main-data-payments-main-0"
	const unread = "nobody can say which databases there are"
	database := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "myproduct-payments"}, Spec: choristerv1alpha1.ChoDatabaseSpec{Domain: "payments"}}
	for name, tt := range map[string]struct {
		says   bool
		change func(app *choristerv1alpha1.ChoApplication, claim *corev1.PersistentVolumeClaim) []client.Object
	}{
		"the database is gone": {true, func(*choristerv1alpha1.ChoApplication, *corev1.PersistentVolumeClaim) []client.Object { return nil }},
		"another one with its name was there": {true, func(app *choristerv1alpha1.ChoApplication, _ *corev1.PersistentVolumeClaim) []client.Object {
			app.Status.Volumes = map[string]choristerv1alpha1.PromotedVolume{key: {UID: "before"}}
			return nil
		}},
		"its time is over, and it has no owner": {true, func(_ *choristerv1alpha1.ChoApplication, claim *corev1.PersistentVolumeClaim) []client.Object {
			claim.Annotations = map[string]string{"chorister.dev/expired": "true"}
			return nil
		}},
		"Kubernetes is about to collect it": {false, func(_ *choristerv1alpha1.ChoApplication, claim *corev1.PersistentVolumeClaim) []client.Object {
			claim.Annotations = map[string]string{"chorister.dev/expired": "true"}
			claim.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "payments-main", UID: "gone"}}
			return nil
		}},
		"it is going": {false, func(_ *choristerv1alpha1.ChoApplication, claim *corev1.PersistentVolumeClaim) []client.Object {
			claim.DeletionTimestamp, claim.Finalizers = &metav1.Time{Time: time.Now()}, []string{"kubernetes.io/pvc-protection"}
			return nil
		}},
		"the database is there": {false, func(*choristerv1alpha1.ChoApplication, *corev1.PersistentVolumeClaim) []client.Object {
			return []client.Object{database}
		}},
		"somebody deleted the database past the rules, and a promotion brings it back": {false, func(app *choristerv1alpha1.ChoApplication, _ *corev1.PersistentVolumeClaim) []client.Object {
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"payments": {Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: "ChoDatabase", Name: "main"}, UID: "missing"}}}}
			return nil
		}},
		"chorister has it on record, and deletes it": {false, func(app *choristerv1alpha1.ChoApplication, claim *corev1.PersistentVolumeClaim) []client.Object {
			app.Status.Volumes = map[string]choristerv1alpha1.PromotedVolume{key: {UID: string(claim.UID)}}
			return nil
		}},
		"it is of something else": {false, func(_ *choristerv1alpha1.ChoApplication, claim *corev1.PersistentVolumeClaim) []client.Object {
			claim.Labels = nil
			return nil
		}},
		unread: {false, func(*choristerv1alpha1.ChoApplication, *corev1.PersistentVolumeClaim) []client.Object { return nil }},
	} {
		t.Run(name, func(t *testing.T) {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "myproduct", Namespace: query.ControlPlaneNamespace},
				Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}}}}
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "payments-main-data-payments-main-0", Namespace: "myproduct-payments", UID: "claim",
				Labels: map[string]string{"stackgres.io/cluster-name": "payments-main"}}}
			objects := append(tt.change(app, claim), app, claim, testNamespace("restricted"))
			check := checkEncryptionAtRest(t.Context(), testCluster(objects...).WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*choristerv1alpha1.ChoDatabaseList); ok && name == unread {
					return errors.New("not now")
				}
				return c.List(ctx, list, opts...)
			}}).Build(), app)
			if strings.Contains(check.Evidence, left) != tt.says {
				t.Errorf("says %q", check.Evidence)
			}
			if check.Status != CheckUnknown || strings.Contains(check.Reason(), "SGCluster") {
				t.Errorf("%s: %q: it says nothing about encryption", check.Status, check.Reason())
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
			fc := testCluster(objects...).Build()
			got := complianceCheck(t, fc, "network-default-deny")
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
		b := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(withRoom(metav1.ConditionTrue, "10% of 9.8 GiB are in use"))
		if tt.head != "" {
			b = b.WithObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"},
				Data: map[string]string{"head": tt.head}})
		}
		fc := b.Build()
		if got := findCheck(t, fc, app, "audit-log-stored"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s %s: got %s %q, want %s with %q", tt.ready, tt.reason, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

// withRoom returns a ChoCluster that says how full the volume of the audit log is.
func withRoom(status metav1.ConditionStatus, message string) *choristerv1alpha1.ChoCluster {
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main"}}
	if status != "" {
		cluster.Status.Conditions = []metav1.Condition{{Type: choristerv1alpha1.AuditLogHasRoom, Status: status, Message: message}}
	}
	return cluster
}

// A volume that fills up is in the evidence before the audit log loses anything.
func TestComplianceReport_AuditLogHasRoom(t *testing.T) {
	off := withRoom("", "")
	off.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{Enabled: new(bool)}
	for name, tt := range map[string]struct {
		cluster          *choristerv1alpha1.ChoCluster
		status, evidence string
		unsaid           bool
	}{
		"room":              {withRoom(metav1.ConditionTrue, "10% in use"), CheckPass, "10% in use", false},
		"almost full":       {withRoom(metav1.ConditionFalse, "81% in use"), CheckFail, "81% in use", false},
		"nobody knows":      {withRoom(metav1.ConditionUnknown, "no pod of it runs"), CheckUnknown, "no pod of it runs", false},
		"nobody has looked": {withRoom("", ""), CheckUnknown, "hasn't said how full", false},
		"a Loki elsewhere":  {off, CheckPass, "how full the disk of a Loki elsewhere is", true},
		"it says nothing":   {withRoom(metav1.ConditionTrue, "10% in use"), CheckUnknown, "doesn't say whether it could write", true},
	} {
		app := testReportApp("myproduct", "standard", nil)
		app.Spec.Policy.AuditRetention = "2y"
		app.Status.Conditions = []metav1.Condition{{Type: "AuditReady", Status: metav1.ConditionTrue, Reason: "Loki"}}
		data, err := json.Marshal(audit.Head{Chain: "c", Seq: 1, Hash: "h", Began: time.Now(), Checked: time.Now(), Disk: audit.Disk{Unsaid: tt.unsaid}})
		if err != nil {
			t.Fatal(err)
		}
		head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"},
			Data: map[string]string{"head": string(data)}}
		fc := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(tt.cluster, head).Build()
		if got := findCheck(t, fc, app, "audit-log-stored"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", name, got.Status, got.Evidence, tt.status, tt.evidence)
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
	loki := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "loki-1", Namespace: ns.Name, Labels: map[string]string{"app": "loki", "pod-template-hash": "6ccd"}}}
	running := loki.DeepCopy()
	running.Status.Phase = corev1.PodRunning
	policy := func(name string, change func(*networkingv1.NetworkPolicySpec)) client.Object {
		p := compiler.CompileMonitoringPolicies(ns.Name, nil)[0]
		p.Name = name
		change(&p.Spec)
		return p
	}
	closed := policy("loki", func(*networkingv1.NetworkPolicySpec) {})
	everybody := func(s *networkingv1.NetworkPolicySpec) { s.Ingress[0].From = nil }
	// Everybody who got to Grafana could read the log through it.
	withGrafana := policy("loki", func(s *networkingv1.NetworkPolicySpec) {
		controller := s.Ingress[0].From[len(s.Ingress[0].From)-1]
		grafana := networkingv1.NetworkPolicyPeer{PodSelector: s.PodSelector.DeepCopy()}
		grafana.PodSelector.MatchExpressions[0].Values = []string{"grafana"}
		s.Ingress[0].From = []networkingv1.NetworkPolicyPeer{grafana, controller}
	})
	cilium := func(kind, namespace string, selector map[string]any) client.Object {
		p := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"endpointSelector": selector,
			"ingress": []any{map[string]any{"fromEndpoints": []any{map[string]any{}}}}}}}
		p.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind})
		p.SetNamespace(namespace)
		p.SetName("other")
		return p
	}
	onlyOut := cilium(kindCiliumPolicy, ns.Name, map[string]any{})
	onlyOut.(*unstructured.Unstructured).Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{"toEntities": []any{"world"}}}}
	pods := func(label, value string) map[string]any {
		return map[string]any{"matchLabels": map[string]any{label: value}}
	}
	elsewhere := map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "shop"}}
	for name, tt := range map[string]struct {
		objects          []client.Object
		status, evidence string
	}{
		"closed":                     {[]client.Object{cluster, ns, loki, closed}, CheckPass, "admin audit verify"},
		"no policy":                  {[]client.Object{cluster, ns, loki}, CheckFail, "no policy limits"},
		"changed":                    {[]client.Object{cluster, ns, loki, policy("loki", everybody)}, CheckFail, "no policy limits"},
		"Grafana gets in too":        {[]client.Object{cluster, ns, loki, withGrafana}, CheckFail, "no policy limits"},
		"a second one opens it":      {[]client.Object{cluster, ns, loki, closed, policy("mine", everybody)}, CheckFail, "policy cho-monitoring/mine isn't chorister's and lets somebody in"},
		"a second one for chorister": {[]client.Object{cluster, ns, loki, closed, policy("mine", func(s *networkingv1.NetworkPolicySpec) { s.Ingress[0].Ports = nil })}, CheckPass, "ok"},
		"a second one for the way out": {[]client.Object{cluster, ns, loki, closed, policy("mine", func(s *networkingv1.NetworkPolicySpec) {
			everybody(s)
			s.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
		})}, CheckPass, "ok"},
		"a second one for others": {[]client.Object{cluster, ns, loki, closed, policy("mine", func(s *networkingv1.NetworkPolicySpec) {
			everybody(s)
			s.PodSelector.MatchExpressions[0].Values[0] = "x"
		})}, CheckPass, "ok"},
		"a second one names it by another label": {[]client.Object{cluster, ns, loki, closed, policy("mine", func(s *networkingv1.NetworkPolicySpec) {
			everybody(s)
			s.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"pod-template-hash": "6ccd"}}
		})}, CheckFail, "cho-monitoring/mine"},
		"Loki doesn't run":           {[]client.Object{cluster, ns, closed}, CheckUnknown, "no pod of it is in cho-monitoring"},
		"Cilium doesn't know Loki":   {[]client.Object{cluster, ns, running, closed}, CheckUnknown, "pod cho-monitoring/loki-1, because Cilium doesn't know it"},
		"a Cilium policy":            {[]client.Object{cluster, ns, loki, closed, cilium(kindCiliumPolicy, ns.Name, map[string]any{})}, CheckFail, "CiliumNetworkPolicy other isn't chorister's and lets"},
		"a Cilium policy for Loki":   {[]client.Object{cluster, ns, loki, closed, cilium(kindCiliumPolicy, ns.Name, pods("k8s:app", "loki"))}, CheckFail, "CiliumNetworkPolicy other"},
		"a Cilium policy for others": {[]client.Object{cluster, ns, loki, closed, cilium(kindCiliumPolicy, ns.Name, pods("app", "x"))}, CheckPass, "ok"},
		"Cilium, by the account":     {[]client.Object{cluster, ns, loki, closed, cilium(kindCiliumPolicy, ns.Name, pods("io.cilium.k8s.policy.serviceaccount", "default"))}, CheckUnknown, "may let somebody in"},
		"Cilium, for the way out":    {[]client.Object{cluster, ns, loki, closed, onlyOut}, CheckPass, "ok"},
		"cluster-wide":               {[]client.Object{cluster, ns, loki, closed, cilium(kindCiliumClusterPolicy, "", map[string]any{})}, CheckFail, "CiliumClusterwideNetworkPolicy other"},
		"cluster-wide for elsewhere": {[]client.Object{cluster, ns, loki, closed, cilium(kindCiliumClusterPolicy, "", elsewhere)}, CheckPass, "ok"},
		"no Loki":                    {[]client.Object{off, ns, closed}, CheckUnknown, "runs no Loki"},
		"no namespace":               {[]client.Object{cluster}, CheckUnknown, "not found"},
	} {
		app := testReportApp("myproduct", "standard", nil)
		fc := testCluster(tt.objects...).Build()
		if got := findCheck(t, fc, app, "audit-log-access"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", name, got.Status, got.Evidence, tt.status, tt.evidence)
		} else if got.Status != CheckPass && strings.Contains(got.Evidence, labelPassed) {
			t.Errorf("%s: %s, but the evidence calls the only Loki ok: %q", name, got.Status, got.Evidence)
		}
	}
}

// Policies that are right close nothing where Cilium doesn't do what they say.
func TestComplianceReport_NetworkNotEnforced(t *testing.T) {
	both := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	objects := []client.Object{testNamespace("restricted"), testPolicy("default-deny", networkingv1.NetworkPolicySpec{PolicyTypes: both}),
		&choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "main"}}, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-monitoring"}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "loki-1", Namespace: "cho-monitoring", Labels: map[string]string{"app": "loki"}}},
		compiler.CompileMonitoringPolicies("cho-monitoring", nil)[0]}
	app := testReportApp("myproduct", "standard", []choristerv1alpha1.DomainSpec{{Name: "payments"}})
	pod := func(change func(*corev1.Pod)) client.Object {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}}
		change(p)
		return p
	}
	for _, control := range []string{"network-default-deny", "audit-log-access"} {
		for _, tt := range []struct {
			name             string
			agent            bool
			setting, value   string
			status, evidence string
		}{
			{"enforced", true, "enable-policy", "default", CheckPass, "ok"},
			{"only logged", true, "policy-audit-mode", "true", CheckFail, "policy-audit-mode: true), on the node a"},
			{"never", true, "enable-policy", "never", CheckFail, "enable-policy: never"},
			{"no agent", false, "enable-policy", "default", CheckUnknown, "no agent of Cilium is ready there: a"},
		} {
			c := testCluster()
			if !tt.agent {
				c = fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "a"}})
			}
			got := findCheckWith(t, c.WithObjects(objects...).Build(), app, control, tt.setting, tt.value)
			if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
				t.Errorf("%s, %s: got %s %q, want %s with %q", control, tt.name, got.Status, got.Evidence, tt.status, tt.evidence)
			}
		}
	}
	for age, want := range map[time.Duration]string{time.Minute: CheckUnknown, 6 * time.Minute: CheckPass} {
		c := testCluster(objects...).Build()
		agent := &corev1.Pod{}
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: "kube-system", Name: "agent"}, agent); err != nil {
			t.Fatal(err)
		}
		agent.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "cilium-agent", ContainerID: "containerd://1",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(time.Now().Add(-age))}}}}
		if err := c.Status().Update(context.Background(), agent); err != nil {
			t.Fatal(err)
		}
		for _, control := range []string{"network-default-deny", "audit-log-access"} {
			got := findCheck(t, c, app, control)
			if got.Status != want || strings.Contains(got.Evidence, "started less than 5 minutes ago") != (want == CheckUnknown) {
				t.Errorf("%s, agent started %s ago: got %s %q, want %s", control, age, got.Status, got.Evidence, want)
			}
		}
	}
	for _, tt := range []struct {
		pod              client.Object
		status, evidence string
	}{
		{pod(func(*corev1.Pod) {}), CheckUnknown, "pod myproduct-payments/api, because Cilium doesn't know it"},
		{pod(func(p *corev1.Pod) { p.Spec.HostNetwork = true }), CheckFail, "uses the network of its node"},
	} {
		got := findCheck(t, testCluster(append(objects, tt.pod)...).Build(), app, "network-default-deny")
		if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("got %s %q, want %s with %q", got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

// That rules which are all there pass is tested against a real API server, which adds
// defaults to them: see internal/webhook/v1alpha1/admission_policy_test.go.
func TestComplianceReport_AdmissionRulesMissing(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(testReportScheme()).Build()
	if got := findCheck(t, c, testReportApp("myproduct", "essential", nil), "admission-rules-installed"); got.Status != CheckFail || !strings.Contains(got.Evidence, "chorister-network-policies is missing") {
		t.Errorf("got %s %q", got.Status, got.Evidence)
	}
}

func TestComplianceReport_OwnProtection(t *testing.T) {
	role, err := admission.Rights()
	if err != nil {
		t.Fatal(err)
	}
	service, err := admission.WebhookService("cho-system")
	if err != nil {
		t.Fatal(err)
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"}, meta.RESTScopeNamespace)
	check := func(role *rbacv1.ClusterRole, service *corev1.Service, also ...client.Object) ComplianceCheck {
		binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "chorister"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: role.Name},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: "cho-system", Name: "chorister-controller-manager"}}}
		c := fake.NewClientBuilder().WithScheme(testReportScheme()).WithRESTMapper(mapper).WithObjects(append(also, role, binding, service)...).Build()
		return findCheck(t, c, testReportApp("myproduct", "essential", nil), OwnProtectionControl)
	}
	if got := check(role, service); got.Status != CheckPass {
		t.Errorf("with everything as installed: %s %q", got.Status, got.Evidence)
	}
	less := role.DeepCopy()
	less.Rules = slices.DeleteFunc(less.Rules, func(r rbacv1.PolicyRule) bool { return slices.Contains(r.Resources, "networkpolicies") })
	if got := check(less, service); got.Status != CheckFail || !strings.Contains(got.Evidence, "chorister can't close links") {
		t.Errorf("without rights for network policies: %s %q", got.Status, got.Evidence)
	}
	elsewhere := service.DeepCopy()
	elsewhere.Spec.Selector = map[string]string{"app": "mine"}
	foreign := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "sneaky", Labels: map[string]string{discoveryv1.LabelServiceName: service.Name}}}
	if got := check(role, elsewhere, foreign); got.Status != CheckFail || !strings.Contains(got.Evidence, "selector app=mine") || !strings.Contains(got.Evidence, "EndpointSlice sneaky") {
		t.Errorf("with a Service that leads elsewhere: %s %q", got.Status, got.Evidence)
	}
}

// Each way past the rules is a role of its own here, bound to one person or account.
func TestComplianceReport_WhoGetsRoundTheRules(t *testing.T) {
	binding := func(role, kind, namespace, name string) *rbacv1.ClusterRoleBinding {
		return &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "b-" + role + "-" + strings.ReplaceAll(name, ":", ".")},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: role}, Subjects: []rbacv1.Subject{{Kind: kind, Namespace: namespace, Name: name}}}
	}
	inNamespace := func(namespace, role, name string) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "b-" + name}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: role},
			Subjects: []rbacv1.Subject{{Kind: "User", Name: name}}}
	}
	role := func(name, group, resource, verb string) *rbacv1.ClusterRole {
		return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{group}, Resources: []string{resource}, Verbs: []string{verb}}}}
	}
	view := role("view", "", "pods", "get")
	// Kubernetes makes these two when it starts.
	manager, controller := binding("system:kube-controller-manager", "User", "", "system:kube-controller-manager"), binding("system:controller:job-controller", "ServiceAccount", "kube-system", "job-controller")
	manager.Name, controller.Name = manager.RoleRef.Name, controller.RoleRef.Name
	base := []client.Object{role("cluster-admin", "*", "*", "*"), view, binding("cluster-admin", "Group", "", "system:masters"),
		binding("cluster-admin", "ServiceAccount", "cho-system", "chorister"), role(manager.RoleRef.Name, "", "secrets", "get"), manager,
		role(controller.RoleRef.Name, "batch", "jobs", "update"), controller, binding("view", "User", "", "reader")}
	of := func(object client.Object, namespace, name string) client.Object {
		s := []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: namespace, Name: name}}
		switch b := object.(type) {
		case *rbacv1.RoleBinding:
			b.Subjects = s
		case *rbacv1.ClusterRoleBinding:
			b.Subjects = s
		}
		return object
	}
	named := func(name string, r *rbacv1.ClusterRole) *rbacv1.ClusterRole {
		r.Rules[0].ResourceNames = []string{name}
		return r
	}
	madeAnew := binding("r", "User", "", "system:kube-scheduler")
	madeAnew.Name = "system:kube-scheduler"
	sandbox := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-web-sandbox-ada", Annotations: map[string]string{ownership.Annotation: "shop"}}}
	for name, tt := range map[string]struct {
		objects  []client.Object
		status   string
		evidence string
	}{
		"administrators only": {nil, CheckPass, "switch the rules off: group system:masters through"},
		"accounts of kube-system, tokens": {[]client.Object{role("r", "", "serviceaccounts/token", "create"), binding("r", "User", "", "eddie")},
			CheckFail, "user eddie through ClusterRoleBinding b-r-eddie (r) may take tokens"},
		"impersonation":        {[]client.Object{role("r", "", "serviceaccounts", "impersonate"), binding("r", "Group", "", "devs")}, CheckFail, "group devs through ClusterRoleBinding b-r-devs (r) may impersonate"},
		"everybody":            {[]client.Object{role("r", "apps", "deployments", "create"), binding("r", "Group", "", "system:authenticated")}, CheckFail, "group system:authenticated through"},
		"shells":               {[]client.Object{role("r", "", "*/exec", "create"), binding("r", "User", "", "eddie")}, CheckFail, "may get into pods"},
		"nodes":                {[]client.Object{role("r", "", "nodes/proxy", "get"), binding("r", "User", "", "eddie")}, CheckFail, "through their node"},
		"roles":                {[]client.Object{role("r", rbacv1.GroupName, "clusterroles", "bind"), binding("r", "User", "", "eddie")}, CheckFail, "give out any right"},
		"an operator is named": {[]client.Object{role("r", "", "pods", "create"), binding("r", "ServiceAccount", "cert-manager", "cm")}, CheckPass, "for you to judge: cert-manager/cm through"},
		"in kube-system":       {[]client.Object{role("r", "", "pods", "create"), inNamespace("kube-system", "r", "eddie")}, CheckFail, "RoleBinding kube-system/b-eddie"},
		"beside an operator": {[]client.Object{role("r", "", "pods", "create"), binding("r", "ServiceAccount", "cert-manager", "cm"), inNamespace("cert-manager", "r", "eddie")},
			CheckFail, "RoleBinding cert-manager/b-eddie"},
		"in a namespace of no account":        {[]client.Object{role("r", "", "pods", "create"), inNamespace("elsewhere", "r", "eddie")}, CheckPass, "nobody else"},
		"in chorister's own":                  {[]client.Object{role("r", "", "pods", "create"), inNamespace("cho-system", "r", "eddie")}, CheckPass, "nobody else"},
		"secrets in chorister's own":          {[]client.Object{role("r", "", "secrets", "get"), inNamespace("cho-system", "r", "eddie")}, CheckFail, "RoleBinding cho-system/b-eddie (r) may read secrets"},
		"an account of a domain":              {[]client.Object{binding("cluster-admin", "ServiceAccount", "myproduct-payments", "default")}, CheckFail, "account myproduct-payments/default of a domain through"},
		"an account of a sandbox":             {[]client.Object{sandbox, role("r", "", "pods", "create"), binding("r", "ServiceAccount", sandbox.Name, "default")}, CheckFail, "account shop-web-sandbox-ada/default of a domain"},
		"an account written as a user":        {[]client.Object{role("r", "", "pods", "create"), binding("r", "User", "", "system:serviceaccount:myproduct-payments:default")}, CheckFail, "account myproduct-payments/default of a domain"},
		"a person with a system name":         {[]client.Object{role("r", "", "pods", "create"), binding("r", "User", "", "system:eve")}, CheckUnknown, "a part of the cluster or a person: user system:eve"},
		"more than Kubernetes gives":          {[]client.Object{role("r", "", "pods", "create"), binding("r", "User", "", "system:kube-scheduler")}, CheckUnknown, "user system:kube-scheduler through"},
		"the binding of Kubernetes made anew": {[]client.Object{role("r", "", "pods", "create"), madeAnew}, CheckUnknown, "user system:kube-scheduler through ClusterRoleBinding system:kube-scheduler (r)"},
		"everybody is administrator":          {[]client.Object{binding("cluster-admin", "Group", "", "system:authenticated")}, CheckFail, "group system:authenticated through"},
		"a component in kube-system":          {[]client.Object{role("r", "", "pods", "create"), binding("r", "ServiceAccount", "kube-system", "cilium")}, CheckPass, "for you to judge: kube-system/cilium through"},
		"beside an account with rights in kube-system": {[]client.Object{role("r", "", "pods", "create"), of(inNamespace("kube-system", "r", "x"), "tools", "x"), inNamespace("tools", "r", "eddie")},
			CheckFail, "RoleBinding tools/b-eddie"},
		"certificates of one's own signer": {[]client.Object{named("example.com/mine", role("r", "certificates.k8s.io", "signers", "approve")), binding("r", "User", "", "eddie")}, CheckPass, "nobody else"},
		"policies that change what others write": {[]client.Object{role("r", "admissionregistration.k8s.io", "mutatingadmissionpolicies", "create"), binding("r", "User", "", "eddie")},
			CheckPass, "user eddie through ClusterRoleBinding b-r-eddie (r)"},
		"their bindings": {[]client.Object{role("r", "admissionregistration.k8s.io", "mutatingadmissionpolicybindings", "delete"), binding("r", "User", "", "eddie")},
			CheckPass, "user eddie through ClusterRoleBinding b-r-eddie (r)"},
		"certificates of people": {[]client.Object{named("kubernetes.io/kube-apiserver-client", role("r", "certificates.k8s.io", "signers", "approve")), binding("r", "User", "", "eddie")}, CheckFail, "may approve certificates"},
	} {
		c := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(append(tt.objects, base...)...).Build()
		got := findCheck(t, c, testReportApp("myproduct", "essential", []choristerv1alpha1.DomainSpec{{Name: "payments"}}), "only-admins-bypass-rules")
		if got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) || strings.Contains(got.Evidence, "reader") {
			t.Errorf("%s: got %s %q", name, got.Status, got.Evidence)
		}
	}
	// Each right by itself, for the whole cluster and in kube-system only. A RoleBinding can't
	// give rights to what has no namespace.
	const rbac, certificates = rbacv1.GroupName, "certificates.k8s.io"
	for _, tt := range []struct{ group, resource, verb, way, inKubeSystem string }{
		{"", "secrets", "get", "may read secrets", CheckFail},
		{"", "secrets", "create", "may make secrets", CheckFail},
		{certificates, "signers", "approve", "may approve certificates", CheckPass},
		{"", "persistentvolumes", "create", "may make volumes on the disk of a node", CheckPass},
		{"", "services", "update", "may lead the traffic of services elsewhere", CheckFail},
		{"", "endpoints", "update", "may lead the traffic of services elsewhere", CheckFail},
		{"", "pods/portforward", "create", "may reach pods past the network policies", CheckFail},
		{"", "services/proxy", "get", "may reach pods past the network policies", CheckFail},
		{rbac, "clusterroles", "bind", "may give out any right", CheckFail},
		{rbac, "roles", "escalate", "may give out any right", CheckFail},
		{"", "nodes", "patch", "may change nodes", CheckPass},
		{"", "nodes/status", "update", "may change nodes", CheckPass},
		{"apiextensions.k8s.io", "customresourcedefinitions", "delete", "may change what the cluster knows", CheckPass},
		{"apiregistration.k8s.io", "apiservices", "create", "may change what the cluster knows", CheckPass},
	} {
		for _, where := range []struct {
			binding client.Object
			status  string
		}{{binding("r", "User", "", "eddie"), CheckFail}, {inNamespace("kube-system", "r", "eddie"), tt.inKubeSystem}} {
			c := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(append(base, role("r", tt.group, tt.resource, tt.verb), where.binding)...).Build()
			got := findCheck(t, c, testReportApp("myproduct", "essential", nil), "only-admins-bypass-rules")
			if got.Status != where.status || (got.Status == CheckFail) != strings.Contains(got.Evidence, "(r) "+tt.way) {
				t.Errorf("%s %s, %T: got %s %q, want %s", tt.verb, tt.resource, where.binding, got.Status, got.Evidence, where.status)
			}
		}
	}
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testReportScheme()).Build(), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*rbacv1.ClusterRoleList); ok {
				return errors.New("forbidden")
			}
			return c.List(ctx, list, opts...)
		}})
	if got := findCheck(t, c, testReportApp("myproduct", "essential", nil), "only-admins-bypass-rules"); got.Status != CheckUnknown {
		t.Errorf("not readable: got %s %q", got.Status, got.Evidence)
	}
}

// Every cluster has these, so naming them each time would hide the ones that matter.
func TestComplianceReport_AccessThatGoesWithoutSaying(t *testing.T) {
	never := metav1.NewTime(time.Now().AddDate(1000, 0, 0))
	objects := make([]client.Object, 0, 9)
	// Whoever sees these sees nothing of a domain.
	objects = append(objects, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "policies"}, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{"admissionregistration.k8s.io"}, Resources: []string{"mutatingadmissionpolicies", "mutatingadmissionpolicybindings"}, Verbs: []string{"list"}}}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "policies"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "policies"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "auditor"}}})
	for name, s := range map[string]rbacv1.Subject{
		"system:kube-scheduler": {Kind: rbacv1.UserKind, Name: "system:kube-scheduler"},
		"operator":              {Kind: rbacv1.ServiceAccountKind, Namespace: "ops", Name: "operator"},
		"operator-2":            {Kind: rbacv1.UserKind, Name: "system:serviceaccount:ops:operator"},
	} {
		objects = append(objects, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}},
			&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: name}, Subjects: []rbacv1.Subject{s}})
	}
	if got := complianceCheck(t, testCluster(objects...).Build(), "restricted-access-expires"); got.Status != CheckPass || strings.Contains(got.Evidence, "ClusterRoleBinding ") {
		t.Errorf("got %s %q", got.Status, got.Evidence)
	}
	objects = append(objects, &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: query.ControlPlaneNamespace},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "myproduct", Domain: "payments", Identity: "eve", Role: "viewer", ExpiresAt: &never}})
	if got := complianceCheck(t, testCluster(objects...).Build(), "restricted-access-expires"); got.Status != CheckFail || strings.Contains(got.Evidence, labelPassed) {
		t.Errorf("a domain with a failure is also ok: %q", got.Evidence)
	}
}

// In a regulated application no membership gives anything without an end, whatever its domain is.
func TestARegulatedApplicationAsksForAnEndEverywhere(t *testing.T) {
	member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: query.ControlPlaneNamespace},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "myproduct", Domain: "web", Identity: "alice@co.com", Role: "developer"}}
	for compliance, issues := range map[string]int{"standard": 0, "regulated": 1} {
		app := testReportApp("myproduct", compliance, []choristerv1alpha1.DomainSpec{{Name: "web", Sensitivity: "internal"}})
		app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(app).Text(), Generation: 1}
		app.Spec.Policy.Compliance = "essential" // Nobody has approved that yet.
		q := query.NewQuerier(testCluster(app, member).Build())
		result, err := MembershipAuditReport(t.Context(), q, "myproduct")
		if err != nil || result.StaleCount != issues || len(result.Entries) != issues {
			t.Errorf("%s: %d without an end (%v), want %d: %+v", compliance, result.StaleCount, err, issues, result.Entries)
		}
	}
	app := testReportApp("myproduct", "regulated", []choristerv1alpha1.DomainSpec{{Name: "web", Sensitivity: "internal"}})
	if got := findCheck(t, testCluster(member).Build(), app, "restricted-access-expires"); got.Status != CheckFail || !strings.Contains(got.Evidence, "web (no expiry: alice@co.com as developer)") {
		t.Errorf("got %s %q", got.Status, got.Evidence)
	}
}

// A membership in a restricted domain needs an end in every application, so the check is there for every one.
func TestRestrictedAccessIsCheckedInEveryApplication(t *testing.T) {
	member := &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: query.ControlPlaneNamespace},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "myproduct", Domain: "pay", Identity: "alice@co.com", Role: "developer"}}
	for _, profile := range []string{"essential", "standard"} {
		for sensitivity, want := range map[string]string{"restricted": CheckFail, "confidential": CheckNotApplicable} {
			app := testReportApp("myproduct", profile, []choristerv1alpha1.DomainSpec{{Name: "pay", Sensitivity: sensitivity}})
			if got := findCheck(t, testCluster(member).Build(), app, "restricted-access-expires"); got.Status != want {
				t.Errorf("%s, %s: got %s %q, want %s", profile, sensitivity, got.Status, got.Evidence, want)
			}
		}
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
		{"confidential", append(node(0), &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "b"}}), CheckFail, "encryption.enabled=true"},
		{"internal", nil, CheckUnknown, "no nodes found"},
		{"internal", append(node(0), &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "b"}}), CheckFail, "encryption.enabled=true"},
		{"internal", node(0), CheckPass, "one node"},
	} {
		app := testReportApp("myproduct", "essential", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: tt.sensitivity}})
		c := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(tt.objects...).Build()
		if got := findCheck(t, c, app, "traffic-encrypted"); got.Status != tt.status || !strings.Contains(got.Evidence, tt.evidence) {
			t.Errorf("%s: got %s %q, want %s with %q", tt.sensitivity, got.Status, got.Evidence, tt.status, tt.evidence)
		}
	}
}

// TestComplianceReport_EncryptionElsewhere verifies that this cluster doesn't answer for the one where production is.
func TestComplianceReport_EncryptionElsewhere(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "a"}},
		&choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "cho-system"}, Spec: choristerv1alpha1.ChoClusterSpec{
			Clusters: []choristerv1alpha1.ClusterRegistryEntry{{Name: "near", Role: "sandbox"}, {Name: "far", Role: "production"}}}}).Build()
	app := testReportApp("myproduct", "essential", []choristerv1alpha1.DomainSpec{{Name: "payments"}})
	if got := findCheck(t, c, app, "traffic-encrypted"); got.Status != CheckUnknown || !strings.Contains(got.Evidence, "the cluster far") || strings.Contains(got.Evidence, "one node") {
		t.Errorf("got %s %q, want Unknown for the cluster far", got.Status, got.Evidence)
	}
}

func TestComplianceReport_Scans(t *testing.T) {
	scan := func(age time.Duration, criticals ...string) client.Object {
		r := &choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "cho-system"},
			Spec:   choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "myproduct", Domain: "payments", Trigger: "periodic", Images: []string{"good:1"}},
			Status: choristerv1alpha1.ChoVulnerabilityReportStatus{ScannedAt: &metav1.Time{Time: time.Now().Add(-age)}, Findings: []choristerv1alpha1.VulnerabilityFinding{{ID: "CVE-0", Severity: "HIGH", Image: "good:1"}}}}
		for _, id := range criticals {
			r.Status.Findings = append(r.Status.Findings, choristerv1alpha1.VulnerabilityFinding{ID: id, Severity: "Critical", Image: "good:1"})
		}
		return r
	}
	changed := func(change func(*choristerv1alpha1.ChoVulnerabilityReportSpec)) client.Object {
		r := scan(time.Hour).(*choristerv1alpha1.ChoVulnerabilityReport)
		change(&r.Spec)
		return r
	}
	compute := func(image string) client.Object {
		return &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments"}, Spec: choristerv1alpha1.ChoComputeSpec{Image: image}}
	}
	pod := func(phase corev1.PodPhase, change func(*corev1.PodSpec)) client.Object {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "myproduct-payments"}, Status: corev1.PodStatus{Phase: phase},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Image: "good:1"}}}}
		change(&p.Spec)
		return p
	}
	ns, api := testNamespace("restricted"), compute("good:1")
	const done, clean = "True/ScanCompleted/Scanned 1 images", "True/NoneFound/x"
	for _, tt := range []struct {
		name      string
		scanning  string // status/reason/message of the condition
		criticals string
		objects   []client.Object
		status    string
		evidence  string
	}{
		{"scanned and clean", done, clean, []client.Object{ns, api, scan(time.Hour), pod(corev1.PodRunning, func(*corev1.PodSpec) {})}, CheckPass, "Scanned 1 images"},
		{"a hole", done, "False/CriticalFindings/CVE-1 in good:1", []client.Object{ns, api, scan(time.Hour)}, CheckFail, "CVE-1 in good:1"},
		{"a hole that only the report knows", done, clean, []client.Object{ns, api, scan(time.Hour, "CVE-2")}, CheckFail, "domain payments: CVE-2 in good:1"},
		{"a hole and an image that can't be scanned", "False/ScanFailed/UNAUTHORIZED", "False/CriticalFindings/CVE-1", []client.Object{ns, scan(time.Hour)}, CheckFail, "UNAUTHORIZED"},
		{"no scanner", "False/ScannerUnavailable/no trivy", "Unknown/NotScanned/x", []client.Object{ns}, CheckFail, "no trivy"},
		{"a new image", "Unknown/ScanPending/Not scanned yet: good:2", "Unknown/NotScanned/x", []client.Object{ns}, CheckUnknown, "good:2"},
		{"nothing to scan", "Unknown/NothingToScan/x", "Unknown/NotScanned/x", []client.Object{ns}, CheckNotApplicable, ""},
		{"no namespace", "Unknown/NothingToScan/x", "Unknown/NotScanned/x", nil, CheckUnknown, "which images run"},
		{"the controller is gone", done, clean, []client.Object{ns, api, scan(48 * time.Hour)}, CheckUnknown, "domain payments: no scan in the last 26h"},
		{"a scan in the future", done, clean, []client.Object{ns, api, scan(-48 * time.Hour)}, CheckUnknown, "domain payments: no scan in the last 26h"},
		{"no condition", "", "", []client.Object{ns}, CheckUnknown, "hasn't said"},
		{"nothing about critical ones", done, "", []client.Object{ns, api, scan(time.Hour)}, CheckUnknown, "found something critical"},
		{"no report", done, clean, []client.Object{ns}, CheckUnknown, "there is no report of a scan"},
		{"the report of a promotion", done, clean, []client.Object{ns, api, changed(func(s *choristerv1alpha1.ChoVulnerabilityReportSpec) { s.Trigger = "promotion" })}, CheckUnknown, "no report is about: good:1"},
		{"the report of another domain", done, clean, []client.Object{ns, api, changed(func(s *choristerv1alpha1.ChoVulnerabilityReportSpec) { s.Domain = "auth" })}, CheckUnknown, "domain payments: runs images that no report is about: good:1"},
		{"an image that isn't in the report", done, clean, []client.Object{ns, compute("evil:9"), scan(time.Hour)}, CheckUnknown, "no report is about: evil:9"},
		{"a pod that no ChoCompute asked for", done, clean, []client.Object{ns, api, scan(time.Hour), pod(corev1.PodRunning, func(p *corev1.PodSpec) { p.Containers[0].Image = "nats:2" })}, CheckUnknown, "no report is about: nats:2"},
		{"a hole in what comes with chorister", done, "False/CriticalFindings/CVE-3 in good:1", []client.Object{ns, api, func() client.Object {
			r := scan(time.Hour, "CVE-3").(*choristerv1alpha1.ChoVulnerabilityReport)
			r.Status.Findings[1].From = "chorister"
			return r
		}()}, CheckFail, "failed: domain payments: CVE-3 in good:1 (comes with chorister); What comes with chorister can only change"},
		{"a container added to a pod", done, clean, []client.Object{ns, api, scan(time.Hour), pod(corev1.PodPending, func(p *corev1.PodSpec) {
			p.InitContainers = []corev1.Container{{Image: "init:1"}}
			p.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Image: "debug:1"}}}
		})}, CheckUnknown, "no report is about: debug:1, init:1"},
		{"a pod that has ended", done, clean, []client.Object{ns, api, scan(time.Hour), pod(corev1.PodSucceeded, func(p *corev1.PodSpec) { p.Containers[0].Image = "old:1" })}, CheckPass, "Scanned 1 images"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app := testReportApp("myproduct", "standard", []choristerv1alpha1.DomainSpec{{Name: "payments"}})
			for kind, text := range map[string]string{"VulnerabilityScanningReady": tt.scanning, "NoCriticalVulnerabilities": tt.criticals} {
				if c := strings.SplitN(text, "/", 3); text != "" {
					app.Status.Conditions = append(app.Status.Conditions, metav1.Condition{Type: kind, Status: metav1.ConditionStatus(c[0]), Reason: c[1], Message: c[2]})
				}
			}
			got := findCheck(t, fake.NewClientBuilder().WithScheme(testReportScheme()).WithObjects(tt.objects...).Build(), app, "images-scanned")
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
	for _, control := range []string{"pod-security-restricted", "network-default-deny", "volumes-encrypted", "databases-backed-up", "kube-bench-result", "traffic-encrypted", "audit-log-access", "images-scanned", "runtime-monitoring", "restricted-access-expires", "spec-enforced"} {
		got := complianceCheck(t, fc, control)
		if got.Status != CheckUnknown || !strings.Contains(got.Evidence, "access denied") {
			t.Errorf("%s: got %s %q, want Unknown with the error", control, got.Status, got.Evidence)
		}
	}
}

// TestComplianceReport_NamespaceOfSomebodyElse: application "a-b" with domain "c" and
// application "a" with domain "b-c" want the same namespace, and one of them has it.
func TestComplianceReport_NamespaceOfSomebodyElse(t *testing.T) {
	both := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	for owner, reason := range map[string]string{"ChoApplication/cho-system/other": "belongs to ChoApplication/cho-system/other", "": "without the annotation"} {
		ns := testNamespace("restricted")
		ns.Annotations[ownership.Annotation] = owner
		c := testCluster(ns, testPolicy("default-deny", networkingv1.NetworkPolicySpec{PolicyTypes: both})).Build()
		for _, control := range []string{"pod-security-restricted", "network-default-deny", "volumes-encrypted", "databases-backed-up", "spec-enforced", "restricted-access-expires", "images-scanned"} {
			got := complianceCheck(t, c, control)
			if got.Status != CheckUnknown || !strings.Contains(got.Evidence, reason) {
				t.Errorf("%s, owner %q: got %s %q, want Unknown with %q", control, owner, got.Status, got.Evidence, reason)
			}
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
	return findCheckWith(t, c, app, control, "enable-policy", "default")
}

// findCheckWith is findCheck where the Cilium agent said that it started with a setting.
func findCheckWith(t *testing.T, c client.Client, app *choristerv1alpha1.ChoApplication, control, setting, value string) ComplianceCheck {
	t.Helper()
	settings := map[string]string{"enable-policy": "default", "kube-proxy-replacement": "true"}
	settings[setting] = value
	var log strings.Builder
	log.WriteString("msg=\"Memory\"\n")
	for name, value := range settings {
		fmt.Fprintf(&log, "msg=\"  --%s='%s'\"\n", name, value)
	}
	log.WriteString("msg=\"     _ _ _\"\n")
	logs := &access.AgentLogs{Read: func(context.Context, string, string, string) (string, error) { return log.String(), nil }}
	result, err := ComplianceReport(context.Background(), query.NewQuerier(c), logs, app)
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

func TestComplianceStatusSummary_UnknownIsNotPassed(t *testing.T) {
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
