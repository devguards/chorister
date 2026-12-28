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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/report"
	"github.com/chorister-dev/chorister/internal/scanning"
	"github.com/chorister-dev/chorister/internal/vouch"
	"github.com/chorister-dev/chorister/internal/web"
	webhookv1alpha1 "github.com/chorister-dev/chorister/internal/webhook/v1alpha1"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// ---------------------------------------------------------------------------
// 1A.19 — CLI argument parsing and safety rails
// ---------------------------------------------------------------------------

// executeCmd runs a root command tree with the given args and returns combined output + error.
func executeCmd(args ...string) (string, error) {
	root := newRootCmd()
	buf := new(bytes.Buffer)
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs(args)
	err := root.Execute()
	return buf.String(), err
}

func testScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = choristerv1alpha1.AddToScheme(s)
	_ = corev1.AddToScheme(s)
	return s
}

// testUsername is the authenticated identity injected into CLI tests in place
// of the SelfSubjectReview lookup.
const testUsername = "test-user@chorister.dev"

// executeCmdWithClient runs a root command with a fake client injected via context.
func executeCmdWithClient(fc client.Client, args ...string) (string, error) {
	return executeCmdAs(fc, testUsername, args...)
}

// executeCmdAs runs a root command with a fake client and a specific
// authenticated username injected via context.
func executeCmdAs(fc client.Client, username string, args ...string) (string, error) {
	root := newRootCmd()
	buf := new(bytes.Buffer)
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs(args)

	ctx := context.WithValue(context.Background(), clientContextKey, fc)
	ctx = context.WithValue(ctx, usernameContextKey, username)
	root.SetContext(ctx)

	err := root.Execute()
	return buf.String(), err
}

// executeCmdWithClientAndKube runs a root command with both a fake controller-runtime
// client and a fake kubernetes clientset injected via context.
func executeCmdWithClientAndKube(fc client.Client, kcs kubernetes.Interface, args ...string) (string, error) {
	root := newRootCmd()
	buf := new(bytes.Buffer)
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs(args)

	ctx := context.WithValue(context.Background(), clientContextKey, fc)
	ctx = context.WithValue(ctx, kubeClientsetContextKey, kcs)
	ctx = context.WithValue(ctx, usernameContextKey, testUsername)
	root.SetContext(ctx)

	err := root.Execute()
	return buf.String(), err
}

func testApp(name string, domains []choristerv1alpha1.DomainSpec, phase string, compliance string) *choristerv1alpha1.ChoApplication {
	return &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         controlPlaneNamespace,
			CreationTimestamp: metav1.Now(),
		},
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
		Status: choristerv1alpha1.ChoApplicationStatus{
			Phase: phase,
			DomainNamespaces: func() map[string]string {
				m := make(map[string]string)
				for _, d := range domains {
					m[d.Name] = name + "-" + d.Name
				}
				return m
			}(),
		},
	}
}

func TestCLI_ApplyRefusesProductionNamespace(t *testing.T) {
	_, err := executeCmd("apply", "--domain", "payments", "--sandbox", "production")
	if err == nil {
		t.Fatal("expected apply to refuse production target, got nil error")
	}
	if !strings.Contains(err.Error(), "production") {
		t.Fatalf("error should mention 'production', got: %s", err.Error())
	}

	// Also test "prod"
	_, err = executeCmd("apply", "--domain", "payments", "--sandbox", "prod")
	if err == nil {
		t.Fatal("expected apply to refuse 'prod' target, got nil error")
	}
	if !strings.Contains(err.Error(), "production") {
		t.Fatalf("error should mention 'production', got: %s", err.Error())
	}
}

func TestCLI_ApplyRequiresSandboxFlag(t *testing.T) {
	_, err := executeCmd("apply", "--domain", "payments")
	if err == nil {
		t.Fatal("expected error when --sandbox is omitted")
	}
	if !strings.Contains(err.Error(), "--sandbox") {
		t.Fatalf("error should mention --sandbox, got: %s", err.Error())
	}
}

func TestCLI_SandboxCreateRequiresDomain(t *testing.T) {
	_, err := executeCmd("sandbox", "create", "--name", "alice")
	if err == nil {
		t.Fatal("expected error when --domain is omitted for sandbox create")
	}
	if !strings.Contains(err.Error(), "--domain") {
		t.Fatalf("error should mention --domain, got: %s", err.Error())
	}
}

func TestCLI_SandboxCreateBudgetExceeded(t *testing.T) {
	t.Skip("budget enforcement is controller-side (ChoSandbox reconciler rejects); CLI sandbox create requires cluster connection")

	// sandbox create rejected when estimated monthly cost would exceed domain budget
	_, err := executeCmd("sandbox", "create", "--domain", "payments", "--name", "expensive")
	if err == nil {
		t.Fatal("expected budget exceeded error")
	}
}

func TestCLI_DiffOutputFormat(t *testing.T) {
	// Set up resources: sandbox has an extra compute, production has a different image
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "internal"},
	}, "Active", "essential")

	sandboxCompute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments-sandbox-alice"},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "registry/api:v2"},
	}
	sandboxDB := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "orders", Namespace: "myproduct-payments-sandbox-alice"},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Application: "myproduct", Domain: "payments", Engine: "postgres"},
	}
	prodCompute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments"},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "registry/api:v1"},
	}

	fc := fake.NewClientBuilder().WithScheme(testScheme()).
		WithObjects(app, sandboxCompute, sandboxDB, prodCompute).
		Build()

	out, err := executeCmdWithClient(fc, "diff", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct")
	if err != nil {
		t.Fatalf("diff should not error: %v", err)
	}

	// Sandbox has extra DB (Added) and changed image on api (Changed)
	if !strings.Contains(out, "Added") {
		t.Errorf("diff output should contain Added for new database, got:\n%s", out)
	}
	if !strings.Contains(out, "Changed") {
		t.Errorf("diff output should contain Changed for image diff, got:\n%s", out)
	}
}

func TestCLI_DiffNoDifferences(t *testing.T) {
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "internal"},
	}, "Active", "essential")

	sandboxCompute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments-sandbox-alice"},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "registry/api:v1"},
	}
	prodCompute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments"},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "registry/api:v1"},
	}

	fc := fake.NewClientBuilder().WithScheme(testScheme()).
		WithObjects(app, sandboxCompute, prodCompute).
		Build()

	out, err := executeCmdWithClient(fc, "diff", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct")
	if err != nil {
		t.Fatalf("diff should not error: %v", err)
	}
	if !strings.Contains(out, "No differences") {
		t.Errorf("expected 'No differences', got:\n%s", out)
	}
}

func TestCLI_DiffOutputIncludesCompilationRevision(t *testing.T) {
	t.Skip("diff command requires cluster connection; compiledWithRevision tracking is implemented in controller (Phase 19.3)")

	// diff surfaces controller revision drift when manifests change without DSL edits
	out, err := executeCmd("diff", "--domain", "payments", "--sandbox", "alice")
	if err != nil {
		t.Fatalf("diff should not error: %v", err)
	}
	if !strings.Contains(out, "compiledWithRevision") {
		t.Errorf("diff output should include compiledWithRevision, got:\n%s", out)
	}
}

func TestCLI_PromoteCreatesCRD(t *testing.T) {
	t.Skip("awaiting Phase 8: promote command → ChoPromotionRequest creation")

	// promote command creates ChoPromotionRequest CRD
	_, err := executeCmd("promote", "--domain", "payments", "--sandbox", "alice")
	if err != nil {
		t.Fatalf("promote should not error: %v", err)
	}
	// Assert ChoPromotionRequest was created (requires k8s client stub)
}

func TestCLI_ExportOutputsValidYAML(t *testing.T) {
	s := testScheme()
	ns := "myproduct-payments"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct", Namespace: controlPlaneNamespace, CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"payments": ns},
		},
	}
	compute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: ns, CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoComputeSpec{Image: "echo-api:latest"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app, compute).Build()

	tmpDir := t.TempDir()
	out, err := executeCmdWithClient(fc, "export", "--domain", "payments", "--app", "myproduct", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export should not error: %v", err)
	}
	if out == "" {
		t.Fatal("export should produce output")
	}

	// Verify the file is created with valid YAML content.
	data, err := os.ReadFile(filepath.Join(tmpDir, "payments.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("export output should not be empty")
	}
	if !strings.Contains(string(data), "ChoCompute") {
		t.Errorf("exported YAML should contain ChoCompute kind, got:\n%s", string(data))
	}
}

func TestCLI_ExportMultiResourceTypes(t *testing.T) {
	s := testScheme()
	ns := "multiapp-payments"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "multiapp", Namespace: controlPlaneNamespace, CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"payments": ns},
		},
	}
	compute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: ns, CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoComputeSpec{Image: "echo-api:latest"},
	}
	db := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "orders-db", Namespace: ns, CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Engine: "postgres"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app, compute, db).Build()

	tmpDir := t.TempDir()
	out, err := executeCmdWithClient(fc, "export", "--domain", "payments", "--app", "multiapp", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export should not error: %v", err)
	}
	if !strings.Contains(out, "2 resource(s)") {
		t.Errorf("expected 2 resources in output, got: %s", out)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "payments.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "ChoCompute") {
		t.Errorf("exported YAML should contain ChoCompute")
	}
	if !strings.Contains(content, "ChoDatabase") {
		t.Errorf("exported YAML should contain ChoDatabase")
	}
	if !strings.Contains(content, "---") {
		t.Errorf("exported YAML should contain document separators")
	}
}

func TestCLI_ExportStripsRuntimeMetadata(t *testing.T) {
	s := testScheme()
	ns := "stripapp-payments"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "stripapp", Namespace: controlPlaneNamespace, CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"payments": ns},
		},
	}
	compute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "api",
			Namespace:         ns,
			ResourceVersion:   "12345",
			UID:               "abc-123-def",
			Generation:        3,
			CreationTimestamp: metav1.Now(),
		},
		Spec: choristerv1alpha1.ChoComputeSpec{Image: "echo-api:latest"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app, compute).Build()

	tmpDir := t.TempDir()
	_, err := executeCmdWithClient(fc, "export", "--domain", "payments", "--app", "stripapp", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export should not error: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "payments.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "resourceVersion") {
		t.Errorf("exported YAML should not contain resourceVersion")
	}
	if strings.Contains(content, "uid:") {
		t.Errorf("exported YAML should not contain uid")
	}
}

func TestCLI_ExportEmptyDomain(t *testing.T) {
	s := testScheme()
	ns := "emptyapp-payments"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "emptyapp", Namespace: controlPlaneNamespace, CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"payments": ns},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app).Build()

	tmpDir := t.TempDir()
	_, err := executeCmdWithClient(fc, "export", "--domain", "payments", "--app", "emptyapp", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export should not error for empty domain: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "payments.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist: %v", err)
	}
	if !strings.Contains(string(data), "No Cho CRDs found") {
		t.Errorf("expected empty domain placeholder comment, got:\n%s", string(data))
	}
}

func TestCLI_ExportRequiresDomainFlag(t *testing.T) {
	_, err := executeCmd("export")
	if err == nil {
		t.Fatal("expected error when --domain is missing")
	}
	if !strings.Contains(err.Error(), "--domain is required") {
		t.Fatalf("expected domain required error, got: %v", err)
	}
}

func TestCLI_AdminMemberAudit_FlagsStale(t *testing.T) {
	t.Skip("awaiting membership audit implementation")

	// admin member audit reports stale memberships / expired access
	_, err := executeCmd("admin", "member", "audit")
	if err != nil {
		t.Fatalf("admin member audit should not error: %v", err)
	}
}

func TestPrintPromotionContent_ShowsArchives(t *testing.T) {
	until := metav1.Date(2027, 1, 23, 12, 0, 0, 0, time.UTC)
	pr := &choristerv1alpha1.ChoPromotionRequest{}
	pr.Status.Content = &choristerv1alpha1.PromotionContent{
		RestorePoints: []choristerv1alpha1.RestorePoint{{Database: "main", Path: "s3://safe/x",
			Backup: "base_1", CompletedAt: &until, Time: metav1.Date(2027, 1, 23, 15, 30, 0, 0, time.FixedZone("", 3600))}},
		Warnings: []string{"ChoDatabase main gets no backups"},
		Removes:  []choristerv1alpha1.PromotedResource{{Kind: "ChoNetwork", Name: "web"}},
		Archives: []choristerv1alpha1.ArchivedResource{{Kind: "ChoDatabase", Name: "orders", DeletableAfter: &until}},
		Resources: []choristerv1alpha1.PromotedResource{
			{Kind: "ChoCompute", Name: "web"}, {Kind: "ChoCompute", Name: "new"}, {Kind: "ChoCache", Name: "hot"}},
		Changes: []choristerv1alpha1.ComponentChange{
			{Kind: "ChoCompute", Name: "new", Fields: []choristerv1alpha1.FieldChange{{Path: "image", To: `"new:1"`}}},
			{Kind: "ChoCompute", Name: "web", Replaces: "abc", NotShown: 3, Fields: []choristerv1alpha1.FieldChange{
				{Path: "args", To: `["-v"]`}, {Path: "replicas", From: "1", To: "2"}}}},
		StartsWith: []choristerv1alpha1.FoundClaim{
			{Component: "ChoCache/hot", Claim: "data-hot-1", DataOf: "ChoCache/hot", CreatedAt: until}},
		Leaves:   []choristerv1alpha1.LeftClaim{{Component: "ChoCache/warm", Claim: "data-warm-1", DeletableAfter: until}},
		Archived: []choristerv1alpha1.ArchivedResource{{Kind: "ChoDatabase", Name: "ledger", DeletableAfter: &until}},
		Ways: []string{"may reach api in domain auth, port 8080: ChoCompute cart of domain web",
			"may reach main in domain pay of application bank, port 5432: all programs of domain web"}}
	pr.Status.Conditions = []metav1.Condition{{
		Type: "TrafficEncrypted", Status: metav1.ConditionFalse, Message: "it begins only when every node encrypts",
	}}
	var out bytes.Buffer
	if err := printPromotionContent(&out, pr); err != nil {
		t.Fatal(err)
	}
	want := ":\n  ChoDatabase/main begins as it was at 2027-01-23T14:30:00Z with the backup s3://safe/x " +
		"(from base_1, complete since 2027-01-23T12:00:00Z)\n" +
		"  removes from production: ChoNetwork/web, which the sandbox doesn't have\n" +
		"  archives in production: ChoDatabase/orders, kept at least until 2027-01-23. The sandbox doesn't have it\n" +
		"  note: it begins only when every node encrypts\n" +
		"  note: ChoDatabase main gets no backups\n" +
		"  old data: ChoCache/hot starts with the data of ChoCache/hot on volume claim data-hot-1 of 2027-01-23\n" +
		"  doesn't use any more in production: ChoCache/warm: volume claim data-warm-1, kept at least until 2027-01-23\n" +
		"  may reach api in domain auth, port 8080: ChoCompute cart of domain web\n" +
		"  may reach main in domain pay of application bank, port 5432: all programs of domain web\n" +
		"  adds ChoCompute/new\n    image: \"new:1\"\n" +
		"  changes ChoCompute/web\n    args: not set -> [\"-v\"]\n    replicas: 1 -> 2\n" +
		"    and 3 more fields, for which the request has no room: compare the sandbox with production\n" +
		"  components that stay as they are in production: 1\n" +
		"  archived in production before: ChoDatabase/ledger, kept at least until 2027-01-23\n"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("expected %q in:\n%s", want, out.String())
	}
}

func TestCLI_AdminResourceDeleteArchived(t *testing.T) {
	// admin resource delete --archived requires explicit target
	_, err := executeCmd("admin", "resource", "delete")
	if err == nil {
		t.Fatal("expected error when --archived is omitted")
	}
	if !strings.Contains(err.Error(), "--archived") {
		t.Fatalf("error should mention --archived, got: %s", err.Error())
	}

	// Whoever may not is told who does it. A refusal by an admission rule speaks for itself.
	queue := &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: "shop-pay"}}
	for refusal, want := range map[string]bool{
		`User "olga" cannot delete resource "choqueues"`:                               true,
		"denied request: production changes only by promotion. Change it in a sandbox": false,
	} {
		refuse := interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "choqueues"}, "jobs", errors.New(refusal))
			}}
		fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(queue.DeepCopy()).
			WithInterceptorFuncs(refuse).Build()
		_, err := executeCmdWithClient(fc, "admin", "resource", "delete", "--archived", "jobs", "--type", "queue",
			"--namespace", "shop-pay")
		if err == nil || !strings.Contains(err.Error(), refusal) ||
			strings.Contains(err.Error(), "a platform admin does this") != want {
			t.Errorf("got %v", err)
		}
	}
}

func TestCLI_AdminUpgradeBlueGreen(t *testing.T) {
	// admin upgrade manages revision install / promote / rollback flags safely
	_, err := executeCmd("admin", "upgrade")
	if err == nil {
		t.Fatal("expected error when no flag provided")
	}
	if !strings.Contains(err.Error(), "--revision") && !strings.Contains(err.Error(), "--promote") && !strings.Contains(err.Error(), "--rollback") {
		t.Fatalf("error should mention required flags, got: %s", err.Error())
	}

	s := testScheme()
	cluster := &choristerv1alpha1.ChoCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "chorister-cluster", Namespace: "cho-system"},
		Spec:       choristerv1alpha1.ChoClusterSpec{ControllerRevision: "v1.0.0"},
	}

	// --revision records a canary
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(cluster.DeepCopy()).Build()
	out, err := executeCmdWithClient(fc, "admin", "upgrade", "--revision", "v2.0.0")
	if err != nil {
		t.Fatalf("--revision should not error: %v", err)
	}
	if !strings.Contains(out, "canary") || !strings.Contains(out, "v2.0.0") ||
		!strings.Contains(out, "doesn't deploy it") {
		t.Fatalf("output should mention canary and revision, got: %s", out)
	}

	// --promote makes a revision stable (start with a canary already set)
	clusterWithCanary := cluster.DeepCopy()
	clusterWithCanary.Annotations = map[string]string{"chorister.dev/canary-revision": "v2.0.0"}
	fc2 := fake.NewClientBuilder().WithScheme(s).WithObjects(clusterWithCanary).Build()
	out, err = executeCmdWithClient(fc2, "admin", "upgrade", "--promote", "v2.0.0")
	if err != nil {
		t.Fatalf("--promote should not error: %v", err)
	}
	if !strings.Contains(out, "stable") {
		t.Fatalf("output should mention stable, got: %s", out)
	}

	// --rollback removes a canary
	fc3 := fake.NewClientBuilder().WithScheme(s).WithObjects(clusterWithCanary.DeepCopy()).Build()
	out, err = executeCmdWithClient(fc3, "admin", "upgrade", "--rollback", "v2.0.0")
	if err != nil {
		t.Fatalf("--rollback should not error: %v", err)
	}
	if !strings.Contains(out, "v2.0.0") {
		t.Fatalf("output should mention revision, got: %s", out)
	}
}

func TestCLI_ErrorMessages_Actionable(t *testing.T) {
	t.Skip("awaiting Phase 2+: actionable error message framework")

	// User-facing errors include blocked action, violated invariant, and next remediation step
	_, err := executeCmd("apply", "--domain", "payments")
	if err == nil {
		t.Fatal("expected error")
	}

	errMsg := err.Error()
	// Error should contain actionable hint
	if !strings.Contains(errMsg, "sandbox") {
		t.Errorf("error should contain remediation hint mentioning 'sandbox', got: %s", errMsg)
	}
}

// ---------------------------------------------------------------------------
// CLI-1.1 — admin app list
// ---------------------------------------------------------------------------

func TestCLI_AdminAppList(t *testing.T) {
	s := testScheme()
	app1 := testApp("product-a", []choristerv1alpha1.DomainSpec{{Name: "payments"}, {Name: "auth"}}, "Ready", "essential")
	app2 := testApp("product-b", []choristerv1alpha1.DomainSpec{{Name: "billing"}}, "Pending", "regulated")
	app3 := testApp("product-c", []choristerv1alpha1.DomainSpec{{Name: "orders"}}, "Ready", "standard")

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app1, app2, app3).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "list")
	if err != nil {
		t.Fatalf("admin app list error: %v", err)
	}

	for _, name := range []string{"product-a", "product-b", "product-c"} {
		if !strings.Contains(out, name) {
			t.Errorf("output should contain %q:\n%s", name, out)
		}
	}
	if !strings.Contains(out, "NAME") {
		t.Errorf("output should contain table header NAME:\n%s", out)
	}
}

func TestCLI_AdminAppList_JSON(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "list", "--output", "json")
	if err != nil {
		t.Fatalf("admin app list --output json error: %v", err)
	}
	if !strings.Contains(out, `"myproduct"`) && !strings.Contains(out, "myproduct") {
		t.Errorf("JSON output should contain app name:\n%s", out)
	}
}

func TestCLI_AdminAppList_Empty(t *testing.T) {
	s := testScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "list")
	if err != nil {
		t.Fatalf("admin app list error: %v", err)
	}
	// Should still print headers
	if !strings.Contains(out, "NAME") {
		t.Errorf("output should contain header even with no apps:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-1.2 — admin app get
// ---------------------------------------------------------------------------

func TestCLI_AdminAppGet(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "confidential"},
		{Name: "auth", Sensitivity: "internal"},
	}, "Ready", "standard")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "get", "myproduct")
	if err != nil {
		t.Fatalf("admin app get error: %v", err)
	}

	for _, want := range []string{"myproduct", "standard", "Domains:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

func TestCLI_AdminAppGet_NotFound(t *testing.T) {
	s := testScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()

	_, err := executeCmdWithClient(fc, "admin", "app", "get", "nonexistent")
	if err == nil {
		t.Fatal("Expected error for nonexistent app")
	}
}

// ---------------------------------------------------------------------------
// CLI-1.3 — admin app delete
// ---------------------------------------------------------------------------

func TestCLI_AdminAppDelete_RequiresConfirm(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "app", "delete", "myproduct")
	if err == nil {
		t.Fatal("Expected error without --confirm")
	}
	if !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("Error should mention --confirm, got: %s", err.Error())
	}
}

func TestCLI_AdminAppDelete_DryRun(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}, {Name: "auth"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "delete", "myproduct", "--dry-run")
	if err != nil {
		t.Fatalf("admin app delete --dry-run error: %v", err)
	}
	if !strings.Contains(out, "Dry run") {
		t.Errorf("Output should mention dry run:\n%s", out)
	}
	if !strings.Contains(out, "payments") {
		t.Errorf("Output should list domains:\n%s", out)
	}
}

func TestCLI_AdminAppDelete_ListsWhatGoesWithIt(t *testing.T) {
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "cho-system"} }
	builder := fake.NewClientBuilder().WithScheme(testScheme()).
		WithObjects(testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "Ready", "essential"))
	for i, app := range []string{"shop", "other"} {
		builder.WithObjects(
			&choristerv1alpha1.ChoSandbox{ObjectMeta: meta(app + "-sb"),
				Spec: choristerv1alpha1.ChoSandboxSpec{
					Application: app, Domain: "pay", Name: fmt.Sprintf("sb%d", i), Owner: "dana"}},
			&choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta(app + "-m"),
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{
					Application: app, Domain: "pay", Identity: "erin", Role: "developer"}},
			&choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta(app + "-pr"),
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app, Domain: "pay"}},
			&choristerv1alpha1.ChoOpeningRequest{ObjectMeta: meta(app + "-opens"),
				Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: app}})
	}
	all := builder.Build()
	out, err := executeCmdWithClient(all, "admin", "app", "delete", "shop", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	want := `Sandboxes to be deleted: 1
  - sb0 in domain pay, of dana
Memberships to be deleted: 1
  - erin, developer in domain pay
Promotion requests to be deleted: 1
  - shop-pr (Pending)
Requests for links to be deleted: 1
  - shop-opens (Pending)
`
	if !strings.Contains(out, want) {
		t.Errorf("got:\n%s\nwant in it:\n%s", out, want)
	}

	// Who may delete applications, but not list what goes with them, nor read a namespace.
	editor := interceptor.NewClient(all, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
			opts ...client.GetOption) error {
			if _, namespace := obj.(*corev1.Namespace); namespace {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, key.Name, errors.New("no access"))
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, sandboxes := list.(*choristerv1alpha1.ChoSandboxList); sandboxes {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "chosandboxes"}, "", errors.New("no access"))
			}
			return c.List(ctx, list, opts...)
		}})
	out, err = executeCmdWithClient(editor, "admin", "app", "delete", "shop", "--confirm")
	want = "Sandboxes to be deleted: all of the application. You may not list them: "
	if err != nil || !strings.Contains(out, want) || !strings.Contains(out, "Memberships to be deleted: 1\n") ||
		!strings.Contains(out, "you may not see whether they have a last backup") {
		t.Errorf("got %v:\n%s\nwant in it:\n%s", err, out, want)
	}
	key := client.ObjectKey{Namespace: "cho-system", Name: "shop"}
	err = all.Get(t.Context(), key, &choristerv1alpha1.ChoApplication{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("the application is still there: %v", err)
	}
}

func TestCLI_DeletingSaysThatProductionDataWouldGo(t *testing.T) {
	app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}, {Name: "web"}}, "Ready", "essential")
	claim := ownership.ForDomain(app, "pay")
	owned := metav1.ObjectMeta{Name: claim.Namespace, Annotations: map[string]string{ownership.Annotation: claim.Owner}}
	volume := metav1.ObjectMeta{Name: "x", Namespace: claim.Namespace,
		Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app,
		&corev1.Namespace{ObjectMeta: owned}, &corev1.PersistentVolumeClaim{ObjectMeta: volume}).Build()
	for _, args := range [][]string{
		{"admin", "app", "delete", "shop"}, {"admin", "domain", "delete", "pay", "--app", "shop"},
	} {
		for _, how := range []string{"--dry-run", "--confirm"} {
			_, err := executeCmdWithClient(fc, append(args, how)...)
			if err == nil || !strings.Contains(err.Error(), "no last backup of database pay/main") {
				t.Errorf("%v %s: %v", args, how, err)
			}
		}
	}
}

func TestCLI_AdminAppDelete_Confirm(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "delete", "myproduct", "--confirm")
	if err != nil {
		t.Fatalf("admin app delete --confirm error: %v", err)
	}
	if !strings.Contains(out, "deleted") {
		t.Errorf("Output should confirm deletion:\n%s", out)
	}

	// Verify app is gone
	_, err = executeCmdWithClient(fc, "admin", "app", "get", "myproduct")
	if err == nil {
		t.Fatal("Expected error after deletion")
	}
}

func TestCLI_AdminAppCreate(t *testing.T) {
	s := testScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()

	out, err := executeCmdWithClient(fc, "admin", "app", "create", "newapp",
		"--owners", "admin@corp.com",
		"--compliance", "standard",
		"--domains", "payments,auth")
	if err != nil {
		t.Fatalf("admin app create should succeed: %v", err)
	}
	if !strings.Contains(out, "Application newapp created") {
		t.Errorf("expected creation message, got: %s", out)
	}
	if !strings.Contains(out, "2 domain(s)") {
		t.Errorf("expected 2 domains, got: %s", out)
	}

	// Verify the app exists by listing
	out2, err := executeCmdWithClient(fc, "admin", "app", "list")
	if err != nil {
		t.Fatalf("list should succeed: %v", err)
	}
	if !strings.Contains(out2, "newapp") {
		t.Errorf("created app should appear in list, got: %s", out2)
	}
}

func TestCLI_AdminAppCreate_RequiresOwners(t *testing.T) {
	_, err := executeCmd("admin", "app", "create", "newapp")
	if err == nil {
		t.Fatal("expected error when --owners is missing")
	}
	if !strings.Contains(err.Error(), "--owners") {
		t.Fatalf("error should mention --owners, got: %s", err.Error())
	}
}

func TestCLI_AdminDomainCreate(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "internal"},
	}, "Active", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "create", "billing",
		"--app", "myproduct", "--sensitivity", "confidential")
	if err != nil {
		t.Fatalf("admin domain create should succeed: %v", err)
	}
	if !strings.Contains(out, "Domain billing added") {
		t.Errorf("expected creation message, got: %s", out)
	}
}

func TestCLI_AdminDomainCreate_Duplicate(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "internal"},
	}, "Active", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "domain", "create", "payments", "--app", "myproduct")
	if err == nil {
		t.Fatal("expected error when creating duplicate domain")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("error should mention 'already exists', got: %s", err.Error())
	}
}

func TestCLI_AdminMemberRemove(t *testing.T) {
	s := testScheme()
	membership := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "myproduct-payments-alice",
			Namespace: "cho-system",
		},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct",
			Domain:      "payments",
			Identity:    "alice@corp.com",
			Role:        "developer",
			Source:      "manual",
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(membership).Build()

	// Without --confirm, should fail
	_, err := executeCmdWithClient(fc, "admin", "member", "remove",
		"--app", "myproduct", "--domain", "payments", "--identity", "alice@corp.com")
	if err == nil {
		t.Fatal("expected error without --confirm")
	}

	// With --confirm, should succeed
	out, err := executeCmdWithClient(fc, "admin", "member", "remove",
		"--app", "myproduct", "--domain", "payments", "--identity", "alice@corp.com", "--confirm")
	if err != nil {
		t.Fatalf("admin member remove should succeed with --confirm: %v", err)
	}
	if !strings.Contains(out, "removed") {
		t.Errorf("expected removal message, got: %s", out)
	}
}

func TestCLI_AdminMemberRemove_NotFound(t *testing.T) {
	s := testScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()

	_, err := executeCmdWithClient(fc, "admin", "member", "remove",
		"--app", "myproduct", "--domain", "payments", "--identity", "nobody@corp.com", "--confirm")
	if err == nil {
		t.Fatal("expected error when membership not found")
	}
	if !strings.Contains(err.Error(), "no membership found") {
		t.Fatalf("error should mention 'no membership found', got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-1.4 — admin domain list
// ---------------------------------------------------------------------------

func TestCLI_AdminDomainList(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "confidential"},
		{Name: "auth", Sensitivity: "internal"},
		{Name: "billing"},
	}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "list")
	if err != nil {
		t.Fatalf("admin domain list error: %v", err)
	}
	for _, name := range []string{"payments", "auth", "billing"} {
		if !strings.Contains(out, name) {
			t.Errorf("output should contain domain %q:\n%s", name, out)
		}
	}
}

func TestCLI_AdminDomainList_FilterByApp(t *testing.T) {
	s := testScheme()
	app1 := testApp("app1", []choristerv1alpha1.DomainSpec{{Name: "payments"}, {Name: "auth"}}, "Ready", "essential")
	app2 := testApp("app2", []choristerv1alpha1.DomainSpec{{Name: "orders"}}, "Ready", "standard")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app1, app2).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "list", "--app", "app1")
	if err != nil {
		t.Fatalf("admin domain list --app error: %v", err)
	}
	if !strings.Contains(out, "payments") || !strings.Contains(out, "auth") {
		t.Errorf("output should contain app1's domains:\n%s", out)
	}
	if strings.Contains(out, "orders") {
		t.Errorf("output should NOT contain app2's domains:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-1.5 — admin domain get
// ---------------------------------------------------------------------------

func TestCLI_AdminDomainGet(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments", Sensitivity: "confidential"},
	}, "Ready", "standard")

	compute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments"},
		Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments", Image: "api:v1"},
	}
	db := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: "myproduct-payments"},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Application: "myproduct", Domain: "payments", Engine: "postgres"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, compute, db).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "get", "payments", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin domain get error: %v", err)
	}

	for _, want := range []string{"payments", "confidential", "Compute", "Database"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

func TestCLI_AdminDomainGet_RequiresApp(t *testing.T) {
	s := testScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()

	_, err := executeCmdWithClient(fc, "admin", "domain", "get", "payments")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
	if !strings.Contains(err.Error(), "--app") {
		t.Fatalf("Error should mention --app, got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-1.6 — admin domain delete
// ---------------------------------------------------------------------------

func TestCLI_AdminDomainDelete_RequiresConfirm(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments"},
		{Name: "auth"},
	}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "domain", "delete", "payments", "--app", "myproduct")
	if err == nil {
		t.Fatal("Expected error without --confirm")
	}
	if !strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("Error should mention --confirm, got: %s", err.Error())
	}
}

func TestCLI_AdminDomainDelete_DryRun(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments"},
		{Name: "auth"},
	}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "delete", "payments", "--app", "myproduct", "--dry-run")
	if err != nil {
		t.Fatalf("admin domain delete --dry-run error: %v", err)
	}
	if !strings.Contains(out, "Dry run") {
		t.Errorf("Output should mention dry run:\n%s", out)
	}
}

func TestCLI_AdminDomainDelete_Confirm(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments"},
		{Name: "auth"},
	}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "delete", "payments", "--app", "myproduct", "--confirm")
	if err != nil {
		t.Fatalf("admin domain delete --confirm error: %v", err)
	}
	if !strings.Contains(out, "removed") {
		t.Errorf("Output should confirm removal:\n%s", out)
	}
}

func TestCLI_AdminDomainDelete_NotFound(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "auth"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "domain", "delete", "nonexistent", "--app", "myproduct", "--confirm")
	if err == nil {
		t.Fatal("Expected error for nonexistent domain")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("Error should mention not found, got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-2.1 — admin cluster status
// ---------------------------------------------------------------------------

func TestCLI_AdminClusterStatus(t *testing.T) {
	s := testScheme()
	cluster := &choristerv1alpha1.ChoCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "chorister"},
		Spec: choristerv1alpha1.ChoClusterSpec{
			ControllerRevision: "v1.0.0",
		},
		Status: choristerv1alpha1.ChoClusterStatus{
			Phase:              "Ready",
			ObservabilityReady: true,
			CISBenchmark:       "Pass",
			Requirements: []choristerv1alpha1.RequirementStatus{
				{Name: "stackgres", State: choristerv1alpha1.RequirementMissing},
			},
		},
	}

	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(cluster).Build()
	out, err := executeCmdWithClient(fc, "admin", "cluster", "status")
	if err != nil {
		t.Fatalf("admin cluster status error: %v", err)
	}
	for _, want := range []string{"chorister", "Ready", "stackgres", "Missing"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

// ---------------------------------------------------------------------------
// CLI-2.2 — admin cluster requirements
// ---------------------------------------------------------------------------

func TestCLI_AdminClusterRequirements(t *testing.T) {
	cluster := &choristerv1alpha1.ChoCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "chorister"},
		Status: choristerv1alpha1.ChoClusterStatus{Requirements: []choristerv1alpha1.RequirementStatus{
			{Name: "stackgres", State: choristerv1alpha1.RequirementMissing,
				Message: "StackGres isn't installed", Commands: []string{"helm upgrade"}},
		}},
	}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cluster).Build()
	for output, want := range map[string]string{"table": "StackGres isn't installed", "yaml": "helm upgrade"} {
		out, err := executeCmdWithClient(fc, "admin", "cluster", "requirements", "--output", output)
		if err != nil {
			t.Fatalf("admin cluster requirements: %v", err)
		}
		if !strings.Contains(out, "stackgres") || !strings.Contains(out, want) {
			t.Errorf("--output %s must say %q:\n%s", output, want, out)
		}
	}
}

// ---------------------------------------------------------------------------
// CLI-3.1 — Enhanced status command
// ---------------------------------------------------------------------------

func TestCLI_Status_AllDomains(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments"},
		{Name: "auth"},
	}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "status", "--app", "myproduct")
	if err != nil {
		t.Fatalf("status error: %v", err)
	}
	for _, want := range []string{"payments", "auth"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain domain %q:\n%s", want, out)
		}
	}
}

func TestCLI_Status_SingleDomain(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{
		{Name: "payments"},
	}, "Ready", "essential")
	sb := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "cho-system", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active", Namespace: "myproduct-payments-sandbox-alice"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, sb).Build()

	out, err := executeCmdWithClient(fc, "status", "payments", "--app", "myproduct")
	if err != nil {
		t.Fatalf("status payments error: %v", err)
	}
	if !strings.Contains(out, "payments") {
		t.Errorf("output should contain domain name:\n%s", out)
	}
	if !strings.Contains(out, "Sandboxes:") {
		t.Errorf("output should contain sandbox section:\n%s", out)
	}
	if !strings.Contains(out, "alice") {
		t.Errorf("output should contain sandbox name:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-3.2 — logs command
// ---------------------------------------------------------------------------

func TestCLI_Logs_RequiresSandbox(t *testing.T) {
	_, err := executeCmd("logs", "--domain", "payments")
	if err == nil {
		t.Fatal("Expected error without --sandbox")
	}
	if !strings.Contains(err.Error(), "--sandbox") {
		t.Fatalf("Error should mention --sandbox, got: %s", err.Error())
	}
}

func TestCLI_Logs_NoComponent(t *testing.T) {
	s := testScheme()
	sbNs := "myproduct-payments-sandbox-alice"
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	sb := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "cho-system"},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Namespace: sbNs, Phase: "Active"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, sb).Build()
	// Empty kubernetes clientset: no pods in the sandbox namespace.
	kcs := kubernetesfake.NewSimpleClientset()

	out, err := executeCmdWithClientAndKube(fc, kcs, "logs", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct")
	if err != nil {
		t.Fatalf("logs without component should not error: %v", err)
	}
	if !strings.Contains(out, "No components found") {
		t.Errorf("output should mention no components found:\n%s", out)
	}
}

func TestCLI_Logs(t *testing.T) {
	namespace := "myproduct-payments-sandbox-alice"
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(
		testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential"),
		&choristerv1alpha1.ChoSandbox{
			ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "cho-system"},
			Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice"},
			Status:     choristerv1alpha1.ChoSandboxStatus{Namespace: namespace, Phase: "Active"},
		}).Build()
	// The labels that the controller gives the pods of a component, and a pod of somebody else
	kube := kubernetesfake.NewClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: namespace, Labels: map[string]string{
			"app": "api", ownership.LabelApplication: "myproduct", ownership.LabelDomain: "payments"}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "stray", Namespace: namespace,
			Labels: map[string]string{"app": "stray"}}})

	logs := []string{"logs", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct"}
	out, err := executeCmdWithClientAndKube(c, kube, logs...)
	if err != nil || !strings.Contains(out, "  api\n") || strings.Contains(out, "stray") {
		t.Errorf("want api alone in the list, got %v\n%s", err, out)
	}
	out, err = executeCmdWithClientAndKube(c, kube, append(logs, "api")...)
	if err != nil || out != "fake logs" {
		t.Errorf("want the log of the pod, got %v\n%s", err, out)
	}
	if _, err = executeCmdWithClientAndKube(c, kube, append(logs, "stray")...); err == nil {
		t.Error("a pod that isn't a component has no log here")
	}
}

// ---------------------------------------------------------------------------
// CLI-3.3 — sandbox status
// ---------------------------------------------------------------------------

func TestCLI_SandboxStatus(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	sb := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "cho-system", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co.com"},
		Status: choristerv1alpha1.ChoSandboxStatus{
			Phase:                "Active",
			Namespace:            "myproduct-payments-sandbox-alice",
			EstimatedMonthlyCost: "15.00",
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, sb).Build()

	out, err := executeCmdWithClient(fc, "sandbox", "status", "--domain", "payments", "--name", "alice", "--app", "myproduct")
	if err != nil {
		t.Fatalf("sandbox status error: %v", err)
	}
	if !strings.Contains(out, "alice") {
		t.Errorf("output should contain sandbox name:\n%s", out)
	}
	if !strings.Contains(out, "15.00") {
		t.Errorf("output should contain cost:\n%s", out)
	}
}

func TestCLI_SandboxStatus_RequiresDomain(t *testing.T) {
	_, err := executeCmd("sandbox", "status", "--name", "alice")
	if err == nil {
		t.Fatal("Expected error without --domain")
	}
}

// ---------------------------------------------------------------------------
// CLI-3.4 — sandbox list with cost/age
// ---------------------------------------------------------------------------

func TestCLI_SandboxList(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	sb1 := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "cho-system", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active", EstimatedMonthlyCost: "12.50"},
	}
	sb2 := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-bob", Namespace: "cho-system", CreationTimestamp: metav1.Now()},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "bob", Owner: "bob@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{Phase: "Active", EstimatedMonthlyCost: "8.00"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, sb1, sb2).Build()

	out, err := executeCmdWithClient(fc, "sandbox", "list", "--domain", "payments", "--app", "myproduct")
	if err != nil {
		t.Fatalf("sandbox list error: %v", err)
	}
	for _, want := range []string{"NAME", "COST/MO", "alice", "bob"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

// ---------------------------------------------------------------------------
// CLI-3.5 — events command
// ---------------------------------------------------------------------------

func TestCLI_Events(t *testing.T) {
	s := testScheme()
	_ = corev1.AddToScheme(s)
	_ = eventsv1.AddToScheme(s)

	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	// Events command with empty namespace should work (shows empty table)
	event := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Name: "seen", Namespace: "myproduct-payments-sandbox-alice"}, Reason: "SeenInSandbox",
		LastTimestamp: metav1.Now(), InvolvedObject: corev1.ObjectReference{Kind: "ChoCompute", Name: "api"}}
	box := fake.NewClientBuilder().WithScheme(s).WithObjects(event).Build()
	inBox, err := executeCmdWithClient(box, "events", "--domain", "payments", "--app", "myproduct", "--sandbox", "alice")
	if err != nil || !strings.Contains(inBox, "SeenInSandbox") {
		t.Errorf("events of a sandbox: got %v, %s", err, inBox)
	}
	mine := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice"}}
	elsewhere := event.DeepCopy()
	elsewhere.Name, elsewhere.Namespace, elsewhere.Reason = "elsewhere", "myproduct-payments", "SeenElsewhere"
	box = fake.NewClientBuilder().WithScheme(s).WithObjects(event.DeepCopy(), elsewhere, mine).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "chosandboxes"}, "x", errors.New("no access"))
			}}).Build()
	inBox, err = executeCmdWithClient(box, "events", "--app", "myproduct", "--sandbox", "alice")
	if err != nil || !strings.Contains(inBox, "SeenInSandbox") || strings.Contains(inBox, "SeenElsewhere") {
		t.Errorf("events of a sandbox without its domain: got %v, %s", err, inBox)
	}
	_, err = executeCmdWithClient(box,
		"sandbox", "destroy", "--app", "myproduct", "--domain", "payments", "--name", "alice")
	if err == nil || !strings.Contains(err.Error(), "a platform admin destroys sandboxes") {
		t.Errorf("who may not destroy a sandbox should read who can, got %v", err)
	}
	unseen := interceptor.NewClient(box, interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "chosandboxes"}, "", errors.New("no access"))
		}})
	_, err = executeCmdWithClient(unseen,
		"sandbox", "destroy", "--app", "myproduct", "--domain", "payments", "--name", "alice")
	if err == nil || !strings.Contains(err.Error(), "a platform admin destroys sandboxes") {
		t.Errorf("who may not even read a sandbox should read who can destroy it, got %v", err)
	}

	out, err := executeCmdWithClient(fc, "events", "--domain", "payments", "--app", "myproduct")
	if err != nil {
		t.Fatalf("events error: %v", err)
	}
	if !strings.Contains(out, "TIME") {
		t.Errorf("output should contain table headers:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-4.1 — Enhanced requests with filtering
// ---------------------------------------------------------------------------

func TestCLI_Requests(t *testing.T) {
	s := testScheme()
	pr1 := &choristerv1alpha1.ChoPromotionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-1", Namespace: "cho-system", CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: "myproduct", Domain: "payments", Sandbox: "alice", RequestedBy: "alice@co.com",
		},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: "Pending"},
	}
	pr2 := &choristerv1alpha1.ChoPromotionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-2", Namespace: "cho-system", CreationTimestamp: metav1.Now()},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: "myproduct", Domain: "auth", Sandbox: "bob", RequestedBy: "bob@co.com",
		},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: "Approved"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(pr1, pr2).Build()

	// All requests
	out, err := executeCmdWithClient(fc, "requests")
	if err != nil {
		t.Fatalf("requests error: %v", err)
	}
	if !strings.Contains(out, "pr-1") || !strings.Contains(out, "pr-2") {
		t.Errorf("output should contain both requests:\n%s", out)
	}

	// Filter by status
	out, err = executeCmdWithClient(fc, "requests", "--status", "Pending")
	if err != nil {
		t.Fatalf("requests --status error: %v", err)
	}
	if !strings.Contains(out, "pr-1") {
		t.Errorf("output should contain pr-1:\n%s", out)
	}
	if strings.Contains(out, "pr-2") {
		t.Errorf("output should not contain pr-2 (Approved):\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// promote — rollback flag removed (no controller implementation exists)
// ---------------------------------------------------------------------------

func TestCLI_Promote_RollbackFlagRemoved(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "promote", "--domain", "payments", "--rollback", "--app", "myproduct")
	if err == nil {
		t.Fatal("expected unknown flag error for removed --rollback")
	}
	if !strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("error should be unknown flag, got: %s", err.Error())
	}
}

func TestCLI_Promote_StampsAuthenticatedRequester(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	defer func(before time.Duration) { contentWait = before }(contentWait)
	contentWait = 0 // Nobody looks into the sandbox here.
	out, err := executeCmdWithClient(fc, "promote", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct")
	if err != nil {
		t.Fatalf("promote error: %v", err)
	}
	if !strings.Contains(out, "chorister hasn't looked into the sandbox yet. See it later with: chorister get promotion") {
		t.Errorf("should say how to see the changes later:\n%s", out)
	}

	prs := &choristerv1alpha1.ChoPromotionRequestList{}
	if err := fc.List(context.Background(), prs); err != nil {
		t.Fatalf("list promotion requests: %v", err)
	}
	if len(prs.Items) != 1 {
		t.Fatalf("expected 1 promotion request, got %d", len(prs.Items))
	}
	if prs.Items[0].Spec.RequestedBy != testUsername {
		t.Errorf("RequestedBy should be the authenticated user %q, got %q", testUsername, prs.Items[0].Spec.RequestedBy)
	}

	// chorister has looked, and can't show it to anybody.
	problem := "This can't be approved until it is known which images the tags stand for: no answer"
	waits := interceptor.NewClient(fc, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch,
		key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		err := c.Get(ctx, key, obj, opts...)
		if pr, ok := obj.(*choristerv1alpha1.ChoPromotionRequest); ok {
			pr.Status.Conditions = []metav1.Condition{
				{Type: approval.ConditionImagesResolved, Status: metav1.ConditionFalse, Message: problem}}
		}
		return err
	}})
	contentWait = time.Second
	_, err = executeCmdWithClient(waits, "promote", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct")
	if err == nil || !strings.Contains(err.Error(), "nobody can approve it yet: "+problem) {
		t.Errorf("should fail and say what the request waits for, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// approve — identity from authenticated caller, role from membership
// ---------------------------------------------------------------------------

func testPendingPR(name, requestedBy string) *choristerv1alpha1.ChoPromotionRequest {
	return &choristerv1alpha1.ChoPromotionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoPromotionRequestSpec{
			Application: "myproduct",
			Domain:      "payments",
			Sandbox:     "alice",
			RequestedBy: requestedBy,
		},
		Status: choristerv1alpha1.ChoPromotionRequestStatus{Phase: "Pending", Content: &choristerv1alpha1.PromotionContent{
			Hash: "abc123",
			Resources: []choristerv1alpha1.PromotedResource{
				{Kind: "ChoCompute", Name: "api", Image: "good:1"}, {Kind: "ChoDatabase", Name: "main"},
			},
			Changes: []choristerv1alpha1.ComponentChange{
				{Kind: "ChoCompute", Name: "api", Replaces: "abc", Fields: []choristerv1alpha1.FieldChange{
					{Path: "image", From: `"good:0"`, To: `"good:1"`}}},
				{Kind: "ChoDatabase", Name: "main"},
			},
		}},
	}
}

func testApproverMembership(identity, role string) *choristerv1alpha1.ChoDomainMembership {
	return &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m-" + identity, Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct",
			Domain:      "payments",
			Identity:    identity,
			Role:        role,
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Audited: &choristerv1alpha1.AuditedState{}},
	}
}

// testApprovalApp is the application of testPendingPR.
func testApprovalApp(allowedRoles ...string) *choristerv1alpha1.ChoApplication {
	app := &choristerv1alpha1.ChoApplication{}
	app.Name, app.Namespace = "myproduct", controlPlaneNamespace
	app.Spec.Policy.Promotion.AllowedRoles = allowedRoles
	return app
}

func TestCLI_Reject_RecordsWhoRejected(t *testing.T) {
	cases := map[string]struct {
		requestedBy string
		membership  string // identity that holds one
		wantRole    string
		wantErr     bool
	}{
		"member":                     {"someone-else@chorister.dev", testUsername, "developer", false},
		"requester withdraws":        {testUsername, "someone-else@chorister.dev", "", false},
		"stranger may not reject it": {"someone-else@chorister.dev", "someone-else@chorister.dev", "", true},
		"role that doesn't count":    {"someone-else@chorister.dev", testUsername, "", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pr := testPendingPR("pr-1", tc.requestedBy)
			counted := "developer"
			if tc.wantErr {
				counted = "org-admin"
			}
			fc := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(pr).
				WithObjects(pr, testApproverMembership(tc.membership, "developer"), testApprovalApp(counted)).Build()

			_, err := executeCmdWithClient(fc, "reject", "pr-1")
			got := &choristerv1alpha1.ChoPromotionRequest{}
			if getErr := fc.Get(context.Background(), client.ObjectKeyFromObject(pr), got); getErr != nil {
				t.Fatal(getErr)
			}
			if tc.wantErr {
				if err == nil || got.Status.Phase != "Pending" {
					t.Fatalf("expected a refusal, got err=%v phase=%q", err, got.Status.Phase)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			r := got.Status.Rejection
			if got.Status.Phase != "Rejected" || r == nil || r.RejectedBy != testUsername || r.Role != tc.wantRole {
				t.Fatalf("phase=%q rejection=%+v", got.Status.Phase, r)
			}
		})
	}
}

func TestCLI_Approve_UsesAuthenticatedIdentityAndMembershipRole(t *testing.T) {
	s := testScheme()
	pr := testPendingPR("pr-1", "someone-else@chorister.dev")
	m := testApproverMembership(testUsername, "domain-admin")
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(pr).
		WithObjects(pr, m, testApprovalApp("domain-admin")).Build()

	out, err := executeCmdWithClient(fc, "approve", "pr-1", "--confirm")
	if err != nil {
		t.Fatalf("approve error: %v", err)
	}
	if !strings.Contains(out, testUsername) || !strings.Contains(out, "domain-admin") {
		t.Errorf("output should record identity and membership role:\n%s", out)
	}

	got := &choristerv1alpha1.ChoPromotionRequest{}
	if err := fc.Get(context.Background(), types.NamespacedName{Name: "pr-1", Namespace: controlPlaneNamespace}, got); err != nil {
		t.Fatalf("get pr: %v", err)
	}
	if len(got.Status.Approvals) != 1 || got.Status.Approvals[0].Approver != testUsername || got.Status.Approvals[0].Role != "domain-admin" {
		t.Fatalf("unexpected approvals: %+v", got.Status.Approvals)
	}
}

// Somebody else, or the controller, writes to the request between the reading and the writing.
func TestCLI_DecidesAgainAfterAConflict(t *testing.T) {
	bobApproves := func(pr *choristerv1alpha1.ChoPromotionRequest) {
		pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{
			{Approver: "bob", Role: "org-admin", ApprovedAt: metav1.Now()}}
	}
	for name, tc := range map[string]struct {
		command   []string
		meanwhile func(*choristerv1alpha1.ChoPromotionRequest)
		wantErr   string
	}{
		"another approval": {[]string{"approve", "pr-1", "--confirm"}, bobApproves, ""},
		"other content": {[]string{"approve", "pr-1", "--confirm"}, func(pr *choristerv1alpha1.ChoPromotionRequest) {
			pr.Status.Content.Hash = "def456"
		}, "isn't what you were shown"},
		"it is over": {[]string{"approve", "pr-1", "--confirm"}, func(pr *choristerv1alpha1.ChoPromotionRequest) {
			pr.Status.Phase = choristerv1alpha1.PromotionRejected
		}, "Rejected"},
		"rejection": {[]string{"reject", "pr-1"}, bobApproves, ""},
	} {
		t.Run(name, func(t *testing.T) {
			pr := testPendingPR("pr-1", "someone-else@chorister.dev")
			writes := 0
			member := testApproverMembership(testUsername, "domain-admin")
			server := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(pr).
				WithObjects(pr, member, testApprovalApp("domain-admin")).Build()
			fc := interceptor.NewClient(server, interceptor.Funcs{
				SubResourceUpdate: func(
					ctx context.Context, c client.Client, _ string, obj client.Object, opts ...client.SubResourceUpdateOption,
				) error {
					if writes++; writes == 1 {
						other := &choristerv1alpha1.ChoPromotionRequest{}
						if err := c.Get(ctx, client.ObjectKeyFromObject(obj), other); err != nil {
							return err
						}
						tc.meanwhile(other)
						if err := c.Status().Update(ctx, other); err != nil {
							return err
						}
					}
					return c.Status().Update(ctx, obj, opts...)
				}})
			out, err := executeCmdWithClient(fc, tc.command...)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || writes != 1 {
					t.Errorf("want %q after one attempt, got %v after %d", tc.wantErr, err, writes)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v:\n%s", err, out)
			}
			got := &choristerv1alpha1.ChoPromotionRequest{}
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(pr), got); err != nil {
				t.Fatal(err)
			}
			approvals := got.Status.Approvals
			decided := got.Status.Rejection != nil && len(approvals) == 1 ||
				len(approvals) == 2 && approvals[1].Approver == testUsername
			if !decided || approvals[0].Approver != "bob" {
				t.Errorf("want bob's approval and this decision, got %+v, %+v", approvals, got.Status.Rejection)
			}
		})
	}
}

func TestCLI_Approve_ShowsWhatIsApprovedFirst(t *testing.T) {
	pr := testPendingPR("pr-1", "someone-else@chorister.dev")
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(pr).
		WithObjects(pr, testApproverMembership(testUsername, "domain-admin"), testApprovalApp("domain-admin")).Build()

	out, err := executeCmdWithClient(fc, "approve", "pr-1")
	const want = "nothing is approved yet. If this is what should go into production, run it again with --confirm"
	if err == nil || err.Error() != want {
		t.Fatalf("want the same words as for a link, got %v", err)
	}
	for _, want := range []string{
		`image: "good:0" -> "good:1"`, "ChoDatabase/main", "abc123", "someone-else@chorister.dev"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	err = fc.Get(context.Background(), client.ObjectKeyFromObject(pr), pr)
	if err != nil || len(pr.Status.Approvals) != 0 {
		t.Fatalf("approved without --confirm: %+v, %v", pr.Status.Approvals, err)
	}
}

// What an approver reads comes from the author of the change, who could erase a line with the
// control codes of the terminal, or add one.
func TestApprover_ReadsEveryLine(t *testing.T) {
	const erases = "\x1b[1A\x1b[2K\r  nothing\n  harmless"
	scheme := testScheme()
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "default"},
		Spec:       choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "web"}}},
	}
	app.Spec.Policy.Promotion.RequiredApprovers = 1
	app.Spec.Policy.Promotion.AllowedRoles = []string{"domain-admin"}
	member := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "ben", Namespace: "default"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "shop", Domain: "web", Identity: "ben", Role: "domain-admin"},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{
			Phase: "Active", Audited: &choristerv1alpha1.AuditedState{Facts: []string{"state=Active"}}},
	}
	req := &choristerv1alpha1.ChoOpeningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "default"},
		Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: "shop", Opens: []choristerv1alpha1.Opening{
			{Domain: "web", Text: "web may reach bank/vault"}, {Domain: "web", Text: erases}}},
		Status: choristerv1alpha1.ChoOpeningRequestStatus{WrittenBy: []string{erases}, Remarks: erases},
	}
	pr := &choristerv1alpha1.ChoPromotionRequest{Spec: choristerv1alpha1.ChoPromotionRequestSpec{RequestedBy: erases}}
	pr.Status.Content = &choristerv1alpha1.PromotionContent{
		Removes:  []choristerv1alpha1.PromotedResource{{Kind: "ChoCompute", Name: erases}},
		Warnings: []string{erases}, Ways: []string{erases}, Hash: erases,
	}

	cmd, link, promotion := newApproveCmd(), &bytes.Buffer{}, &bytes.Buffer{}
	cmd.SetOut(link)
	cmd.SetContext(t.Context())
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(req).WithObjects(app, member, req).Build()
	err := decideOpening(cmd, c, "default", "r", "ben", true)
	if err == nil || !strings.Contains(err.Error(), "--confirm") {
		t.Fatal(err)
	}
	if err := printPromotionContent(promotion, pr); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[*bytes.Buffer]int{link: 5, promotion: 6} { // Lines, one for each text.
		if text := name.String(); strings.ContainsAny(text, "\x1b\r") || strings.Count(text, "\n") != want {
			t.Errorf("want %d whole lines: %q", want, text)
		}
	}
}

// The webhook knows who wrote a link, and this program doesn't. Whoever looks at a request that they can't
// approve reads that at once, and not "run it again with --confirm".
func TestApproveALinkSaysBeforeConfirmThatItWillBeRefused(t *testing.T) {
	member := testApproverMembership("ben", "org-admin")
	req := &choristerv1alpha1.ChoOpeningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: member.Namespace},
		Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: member.Spec.Application,
			Opens: []choristerv1alpha1.Opening{{Domain: member.Spec.Domain, Text: "a link"}}}}
	app := testApp(member.Spec.Application, []choristerv1alpha1.DomainSpec{{Name: member.Spec.Domain}}, "", "essential")
	app.Namespace, app.Spec.Policy.Promotion.AllowedRoles = member.Namespace, []string{"org-admin"}
	saved := false
	refuse := func(_ context.Context, _ client.Client, _ string, _ client.Object,
		opts ...client.SubResourceUpdateOption) error {
		o := (&client.SubResourceUpdateOptions{}).ApplyOptions(opts)
		saved = saved || len(o.DryRun) == 0
		requests := schema.GroupResource{Resource: "choopeningrequests"}
		return apierrors.NewForbidden(requests, "r", errors.New("ben changed shop"))
	}
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(req).WithObjects(app, member, req).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: refuse}).Build()
	_, err := executeCmdAs(c, "ben", "approve", "r", "--namespace", member.Namespace)
	if err == nil || saved || !strings.Contains(err.Error(), "ben changed shop") ||
		strings.Contains(err.Error(), "--confirm") {
		t.Errorf("says %v, and saved something: %v", err, saved)
	}
}

// Kubernetes lets somebody whose membership has ended read neither kind of request. What they hear isn't about a
// promotion, because it can as well be a link that they were asked to approve.
func TestDecideWithoutRightsToTheRequests(t *testing.T) {
	forbidden := func(kind, name string) error {
		return apierrors.NewForbidden(schema.GroupResource{Group: "chorister.dev", Resource: kind}, name,
			errors.New(`User "ben" cannot get resource`))
	}
	c := fake.NewClientBuilder().WithScheme(testScheme()).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, key client.ObjectKey, obj client.Object,
			_ ...client.GetOption) error {
			return forbidden(strings.ToLower(fmt.Sprintf("%Ts", obj)[len("*v1alpha1."):]), key.Name)
		},
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return forbidden("chopromotionrequests", "")
		},
	}).Build()
	for _, command := range []string{"approve", "reject"} {
		_, err := executeCmdAs(c, "ben", command, "shop-opens-1")
		if err == nil {
			t.Fatal(command, "goes through")
		}
		if text := err.Error(); strings.Contains(strings.ToLower(text), "promotionrequest") {
			t.Errorf("%s speaks of a kind that this may not be: %s", command, text)
		}
		for _, want := range []string{`"shop-opens-1"`, "ben has no active membership", "namespace cho-system",
			"--namespace"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s doesn't say %q: %v", command, want, err)
			}
		}
	}
}

func TestCLI_Approve_RejectsWithoutMembership(t *testing.T) {
	s := testScheme()
	pr := testPendingPR("pr-1", "someone-else@chorister.dev")
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(pr).WithObjects(pr).Build()

	_, err := executeCmdWithClient(fc, "approve", "pr-1", "--confirm")
	if err == nil {
		t.Fatal("expected error when approver has no membership")
	}
	if !strings.Contains(err.Error(), "no active ChoDomainMembership") {
		t.Fatalf("error should mention missing membership, got: %v", err)
	}
}

func TestCLI_Approve_RejectsSelfApproval(t *testing.T) {
	s := testScheme()
	pr := testPendingPR("pr-1", testUsername)
	m := testApproverMembership(testUsername, "org-admin")
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(pr).WithObjects(pr, m).Build()

	_, err := executeCmdWithClient(fc, "approve", "pr-1", "--confirm")
	if err == nil {
		t.Fatal("expected error for self-approval")
	}
	if !strings.Contains(err.Error(), "cannot approve their own") {
		t.Fatalf("error should mention self-approval, got: %v", err)
	}
}

func TestCLI_Approve_RejectsDuplicateApproval(t *testing.T) {
	s := testScheme()
	pr := testPendingPR("pr-1", "someone-else@chorister.dev")
	pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{
		{Approver: testUsername, Role: "domain-admin", ApprovedAt: metav1.Now()},
	}
	m := testApproverMembership(testUsername, "domain-admin")
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(pr).WithObjects(pr, m).Build()

	_, err := executeCmdWithClient(fc, "approve", "pr-1", "--confirm")
	if err == nil {
		t.Fatal("expected error for duplicate approval")
	}
	if !strings.Contains(err.Error(), "already approved") {
		t.Fatalf("error should mention duplicate approval, got: %v", err)
	}
}

// An approval that the policy doesn't count would leave the promotion Pending
// with no hint why.
func TestCLI_Approve_OnlyRolesThatCount(t *testing.T) {
	second := testApproverMembership(testUsername, "org-admin")
	second.Name = "m-2"
	for name, tc := range map[string]struct {
		allowed  []string
		wantRole string
	}{
		"none of them counts":              {[]string{"release-manager", "viewer"}, ""},
		"the less privileged of two roles": {[]string{"domain-admin"}, "domain-admin"},
	} {
		t.Run(name, func(t *testing.T) {
			pr := testPendingPR("pr-1", "someone-else@chorister.dev")
			fc := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(pr).
				WithObjects(pr, testApprovalApp(tc.allowed...), second.DeepCopy(),
					testApproverMembership(testUsername, "domain-admin")).Build()
			_, err := executeCmdWithClient(fc, "approve", "pr-1", "--confirm")
			if tc.wantRole == "" {
				page := httptest.NewRecorder()
				post := httptest.NewRequest(http.MethodPost, "/promotions/pr-1/approve", nil)
				web.NewServer(fc, testUsername).ServeHTTP(page, post)
				if page.Code != http.StatusForbidden || !strings.Contains(page.Body.String(), "release-manager, viewer") {
					t.Errorf("the web UI must refuse it too, got %d %s", page.Code, page.Body)
				}
			}
			if getErr := fc.Get(context.Background(), client.ObjectKeyFromObject(pr), pr); getErr != nil {
				t.Fatal(getErr)
			}
			if tc.wantRole == "" {
				if err == nil || !strings.Contains(err.Error(), "release-manager, viewer") || len(pr.Status.Approvals) != 0 {
					t.Fatalf("want a refusal that names the roles that count, got %v, approvals %+v", err, pr.Status.Approvals)
				}
				return
			}
			if err != nil || len(pr.Status.Approvals) != 1 || pr.Status.Approvals[0].Role != tc.wantRole {
				t.Fatalf("want an approval as %s, got %v, approvals %+v", tc.wantRole, err, pr.Status.Approvals)
			}
		})
	}
}

// Approvers may be unable to read the application. Then the webhook, which can,
// has to judge the role, and they have to see what it says.
func TestApprove_WithoutReadAccessToApplication(t *testing.T) {
	approveCLI := func(c client.Client) error {
		_, err := executeCmdWithClient(c, "approve", "pr-1", "--confirm")
		return err
	}
	approveWeb := func(c client.Client) error {
		page := httptest.NewRecorder()
		web.NewServer(c, testUsername).ServeHTTP(page, httptest.NewRequest(http.MethodPost, "/promotions/pr-1/approve", nil))
		switch page.Code {
		case http.StatusSeeOther:
			return nil
		case http.StatusForbidden:
			return errors.New(page.Body.String())
		}
		return fmt.Errorf("status %d", page.Code)
	}
	for name, approve := range map[string]func(client.Client) error{"CLI": approveCLI, "web UI": approveWeb} {
		t.Run(name, func(t *testing.T) {
			try := func(countedRole string) (*choristerv1alpha1.ChoPromotionRequest, error) {
				vouch.Use([]byte("the key of the tests"))
				t.Cleanup(func() { vouch.Use(nil) })
				pr := testPendingPR("pr-1", "someone-else@chorister.dev")
				approval.SealContent(pr)
				metav1.SetMetaDataAnnotation(&pr.ObjectMeta, approval.AskedAnnotation, approval.AskedNote(pr, pr.Spec.RequestedBy))
				member := testApproverMembership(testUsername, "domain-admin")
				metav1.SetMetaDataAnnotation(&member.ObjectMeta, approval.WrittenAnnotation,
					approval.WrittenNote(nil, member, "admin@chorister.dev"))
				server := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(pr).
					WithObjects(pr, testApprovalApp(countedRole), member).Build()
				err := approve(approverClient(server))
				if getErr := server.Get(context.Background(), client.ObjectKeyFromObject(pr), pr); getErr != nil {
					t.Fatal(getErr)
				}
				return pr, err
			}
			if pr, err := try("domain-admin"); err != nil || len(pr.Status.Approvals) != 1 {
				t.Errorf("want an approval, got %v, approvals %+v", err, pr.Status.Approvals)
			}
			pr, err := try("release-manager")
			if err == nil || !strings.Contains(err.Error(), "only counts approvals and rejections by release-manager") ||
				len(pr.Status.Approvals) != 0 {
				t.Errorf("want the reason the webhook gives, got %v, approvals %+v", err, pr.Status.Approvals)
			}
		})
	}
}

// Somebody is a member of an application in cho-system, and of shop, which is in another namespace. Without a domain
// nothing says where that is, so the list is empty.
func TestCLI_AnEmptyListSaysWhereItDidntLook(t *testing.T) {
	c := interceptor.NewClient(fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(
		&choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay-1", Namespace: "team"},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "shop", Domain: "pay"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-pay",
			Annotations: map[string]string{ownership.Annotation: "ChoApplication/team/shop"}}},
	).Build(), interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		opts ...client.ListOption) error {
		if (&client.ListOptions{}).ApplyOptions(opts).Namespace == "" {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "all"}, "", errors.New("no access"))
		}
		return c.List(ctx, list, opts...)
	}})
	out, err := executeCmdWithClient(c, "requests", "--app", "shop")
	if err != nil || !strings.Contains(out, "This looked only in the namespace cho-system") ||
		strings.Contains(out, "shop-pay-1") {
		t.Errorf("got %v, %s", err, out)
	}
	out, err = executeCmdWithClient(c, "requests", "--app", "shop", "--domain", "pay")
	if err != nil || strings.Contains(out, "This looked only") || !strings.Contains(out, "shop-pay-1") {
		t.Errorf("got %v, %s", err, out)
	}
}

// approverClient is server as testUsername sees it: applications can't be read,
// and the real webhook checks each write to a status.
func approverClient(server client.WithWatch) client.Client {
	hook := &webhookv1alpha1.ChoPromotionRequestCustomValidator{Client: server}
	return interceptor.NewClient(server, interceptor.Funcs{
		Get: func(
			ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
		) error {
			if _, isApp := obj.(*choristerv1alpha1.ChoApplication); isApp {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "choapplications"}, key.Name, errors.New("no access"))
			}
			return c.Get(ctx, key, obj, opts...)
		},
		SubResourceUpdate: func(
			ctx context.Context, c client.Client, _ string, obj client.Object, opts ...client.SubResourceUpdateOption,
		) error {
			request := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
				SubResource: "status", UserInfo: authenticationv1.UserInfo{Username: testUsername},
			}}
			pr := obj.(*choristerv1alpha1.ChoPromotionRequest)
			old := &choristerv1alpha1.ChoPromotionRequest{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(pr), old); err != nil {
				return err
			}
			for i := range pr.Status.Approvals { // as the webhook before it does
				if err := approval.Seal(ctx, c, pr, &pr.Status.Approvals[i]); err != nil {
					return err
				}
			}
			if _, err := hook.ValidateUpdate(admission.NewContextWithRequest(ctx, request), old, pr); err != nil {
				return err
			}
			return c.Status().Update(ctx, obj, opts...)
		},
	})
}

// ---------------------------------------------------------------------------
// CLI-4.3 — diff with --output
// ---------------------------------------------------------------------------

func TestCLI_Diff_OutputFlag(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	// Should accept --output flag and return JSON diff (no resources = no differences)
	out, err := executeCmdWithClient(fc, "diff", "--domain", "payments", "--sandbox", "alice", "--app", "myproduct", "--output", "json")
	if err != nil {
		t.Fatalf("diff should not error: %v", err)
	}
	if !strings.Contains(out, "Diffs") {
		t.Fatalf("JSON output should contain Diffs field, got: %s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-5.1 — admin vulnerabilities list
// ---------------------------------------------------------------------------

func TestCLI_AdminVulnList(t *testing.T) {
	s := testScheme()
	now := metav1.Now()
	vr1 := &choristerv1alpha1.ChoVulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{Name: "vr-payments", Namespace: "cho-system"},
		Spec:       choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "myproduct", Domain: "payments"},
		Status: choristerv1alpha1.ChoVulnerabilityReportStatus{
			Phase: "Completed", Scanner: "trivy", CriticalCount: 2, ScannedAt: &now,
		},
	}
	vr2 := &choristerv1alpha1.ChoVulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{Name: "vr-auth", Namespace: "cho-system"},
		Spec:       choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "myproduct", Domain: "auth"},
		Status: choristerv1alpha1.ChoVulnerabilityReportStatus{
			Phase: "Completed", Scanner: "trivy", CriticalCount: 0, ScannedAt: &now,
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(vr1, vr2).Build()

	out, err := executeCmdWithClient(fc, "admin", "vulnerabilities", "list")
	if err != nil {
		t.Fatalf("admin vulnerabilities list error: %v", err)
	}
	if !strings.Contains(out, "payments") || !strings.Contains(out, "auth") {
		t.Errorf("output should contain both domains:\n%s", out)
	}
	if !strings.Contains(out, "CRITICAL") {
		t.Errorf("output should contain header CRITICAL:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-5.2 — admin vulnerabilities get
// ---------------------------------------------------------------------------

func TestCLI_AdminVulnGet(t *testing.T) {
	s := testScheme()
	now := metav1.Now()
	vr := &choristerv1alpha1.ChoVulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{Name: "vr-payments", Namespace: "cho-system"},
		Spec:       choristerv1alpha1.ChoVulnerabilityReportSpec{Application: "myproduct", Domain: "payments"},
		Status: choristerv1alpha1.ChoVulnerabilityReportStatus{
			Phase: "Completed", Scanner: "trivy", CriticalCount: 1, ScannedAt: &now,
			Findings: []choristerv1alpha1.VulnerabilityFinding{
				{ID: "CVE-2024-001", Severity: "Critical", Image: "api:v1", Package: "openssl", FixedVersion: "3.1.1", Title: "Buffer overflow"},
				{ID: "CVE-2024-002", Severity: "High", Image: "api:v1", Package: "curl", FixedVersion: "8.0.1", Title: "SSRF"},
			},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(vr).Build()

	out, err := executeCmdWithClient(fc, "admin", "vulnerabilities", "get", "payments", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin vulnerabilities get error: %v", err)
	}
	for _, want := range []string{"CVE-2024-001", "Critical", "openssl", "Findings:", "what runs in production"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

func TestCLI_AdminVulnGet_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "vulnerabilities", "get", "payments")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
	if !strings.Contains(err.Error(), "--app") {
		t.Fatalf("Error should mention --app, got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-5.3 — admin scan
// ---------------------------------------------------------------------------

func TestCLI_AdminScan(t *testing.T) {
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}, {Name: "orders"}}, "Active", "standard")
	small := testApp("small", []choristerv1alpha1.DomainSpec{{Name: "web"}}, "Active", "essential")
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app, small).Build()
	requests := func() map[string]string {
		if err := fc.Get(context.Background(), client.ObjectKeyFromObject(app), app); err != nil {
			t.Fatal(err)
		}
		return app.Annotations
	}

	out, err := executeCmdWithClient(fc, "admin", "scan", "--app", "myproduct", "--domain", "payments")
	if err != nil || !strings.Contains(out, "Asked for a vulnerability scan of payments.") {
		t.Fatalf("got %q, %v", out, err)
	}
	first := requests()[scanning.RequestAnnotation+"payments"]
	if first == "" || len(requests()) != 1 {
		t.Errorf("want a request for payments only, got %v", requests())
	}
	if _, err := executeCmdWithClient(fc, "admin", "scan", "--app", "myproduct"); err != nil {
		t.Fatal(err)
	}
	if got := requests(); got[scanning.RequestAnnotation+"payments"] == first || len(got) != 2 {
		t.Errorf("want new requests for both domains, got %v", got)
	}

	for want, args := range map[string][]string{
		`no domain "nope"`: {"--app", "myproduct", "--domain", "nope"},
		"only standard and regulated applications are scanned": {"--app", "small"},
	} {
		_, err := executeCmdWithClient(fc, append([]string{"admin", "scan"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %s", args, err, want)
		}
	}
}

func TestCLI_AdminScan_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "scan")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
	if !strings.Contains(err.Error(), "--app") {
		t.Fatalf("Error should mention --app, got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-6.1 — admin audit
// ---------------------------------------------------------------------------

func TestCLI_AdminAudit(t *testing.T) {
	loki := lokitest.New(t)
	t.Setenv("CHORISTER_LOKI_URL", loki.URL)
	loki.Add(time.Now().Add(-6*24*time.Hour), `{"action":"promote","resource":"old","domain":"payments"}`)
	loki.Add(time.Now().Add(-time.Minute),
		`{"action":"promote","resource":"new","domain":"payments","details":{"image":"api:2"}}`)
	fc := fake.NewClientBuilder().WithScheme(testScheme()).Build()

	out, err := executeCmdWithClient(fc, "admin", "audit", "--domain", "payments", "--since", "7d")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "old") || !strings.Contains(out, `image="api:2"`) {
		t.Errorf("want both events and the details, got:\n%s", out)
	}

	out, err = executeCmdWithClient(fc, "admin", "audit", "--since", "7d", "--limit", "1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, " old ") || !strings.Contains(out, "Only the newest 1 events") {
		t.Errorf("want one event and a notice, got:\n%s", out)
	}
}

func TestCLI_AdminAuditVerify(t *testing.T) {
	loki := lokitest.New(t)
	t.Setenv("CHORISTER_LOKI_URL", loki.URL)
	s := testScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "prod"}}).Build()
	logger := audit.NewChainLogger(fc, audit.NewLokiLogger(loki.URL))
	for range 3 {
		if err := logger.Log(context.Background(), audit.Event{Action: "promote"}); err != nil {
			t.Fatal(err)
		}
	}
	out, err := executeCmdWithClient(fc, "admin", "audit", "verify")
	if err != nil || !strings.Contains(out, "3 event(s) match") {
		t.Errorf("an untouched log must pass, got %v:\n%s", err, out)
	}

	loki.Edit(func(l []lokitest.Line) []lokitest.Line { return append(l[:1], l[2]) })
	out, err = executeCmdWithClient(fc, "admin", "audit", "verify")
	if err == nil || !strings.Contains(out, "event 2 is not in the log") {
		t.Errorf("a removed event must fail the command, got %v:\n%s", err, out)
	}

	// The chain began two days ago, and its first two events are gone.
	cm := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: "cho-system", Name: "chorister-audit-head"}
	if err := fc.Get(context.Background(), key, cm); err != nil {
		t.Fatal(err)
	}
	cm.Data["head"] = regexp.MustCompile(`"began":"[^"]*"`).ReplaceAllString(cm.Data["head"],
		`"began":"`+time.Now().Add(-48*time.Hour).Format(time.RFC3339)+`"`)
	if err := fc.Update(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	loki.Edit(func(l []lokitest.Line) []lokitest.Line { return l[1:] })
	for _, tc := range []struct {
		flags []string
		ok    bool
	}{
		{nil, false}, {[]string{"--accept-expired"}, true},
		// They were of the last hour, and nothing is left from before it.
		{[]string{"--since", "1h"}, false}, {[]string{"--since", "1h", "--accept-expired"}, true},
		{[]string{"--since", "0h"}, false},
	} {
		out, err := executeCmdWithClient(fc, append([]string{"admin", "audit", "verify"}, tc.flags...)...)
		if (err == nil) != tc.ok {
			t.Errorf("events 1 and 2 are missing, flags %v: got %v\n%s", tc.flags, err, out)
		}
	}
}

func TestAuditLokiURL(t *testing.T) {
	t.Setenv("CHORISTER_LOKI_URL", "")
	cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "c"}}
	cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: "mon"}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cluster).Build()
	got, err := auditLokiURL(newAdminAuditCmd(), query.NewQuerier(fc))
	if err != nil || got != "http://loki.mon.svc:3100" {
		t.Errorf("want the Loki of the ChoCluster, got %q, %v", got, err)
	}
}

func TestCLI_AdminAudit_InvalidFlags(t *testing.T) {
	t.Setenv("CHORISTER_LOKI_URL", lokitest.New(t).URL)
	fc := fake.NewClientBuilder().WithScheme(testScheme()).Build()
	for _, args := range [][]string{
		{"--since", "not-a-duration"}, {"--since", "0h"}, {"--since", "-7d"}, {"--limit", "0"},
	} {
		_, err := executeCmdWithClient(fc, append([]string{"admin", "audit"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "--") {
			t.Errorf("%v: want an error that names the flag, got %v", args, err)
		}
	}
}

// ---------------------------------------------------------------------------
// CLI-6.2 — admin compliance report
// ---------------------------------------------------------------------------

func TestCLI_AdminComplianceReport(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	cluster := &choristerv1alpha1.ChoCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "chorister-cluster", Namespace: "cho-system"},
		Status: choristerv1alpha1.ChoClusterStatus{
			Phase:        "Ready",
			CISBenchmark: "Pass",
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, cluster).Build()

	out, err := executeCmdWithClientAndKube(fc, kubernetesfake.NewClientset(),
		"admin", "compliance", "report", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin compliance report error: %v", err)
	}
	for _, want := range []string{report.ControlsNote, "pod-security-restricted", "CIS K8s 5.2.1", "Pass"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

func TestCLI_AdminComplianceReport_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "compliance", "report")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
	if !strings.Contains(err.Error(), "--app") {
		t.Fatalf("Error should mention --app, got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-6.3 — admin compliance status
// ---------------------------------------------------------------------------

func TestCLI_AdminComplianceStatus(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClientAndKube(fc, kubernetesfake.NewClientset(),
		"admin", "compliance", "status", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin compliance status error: %v", err)
	}
	if !strings.Contains(out, "myproduct") {
		t.Errorf("output should contain app name:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-7.1 — admin finops report
// ---------------------------------------------------------------------------

func TestCLI_AdminFinOpsReport(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	sb := &choristerv1alpha1.ChoSandbox{
		ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments-alice", Namespace: "cho-system"},
		Spec:       choristerv1alpha1.ChoSandboxSpec{Application: "myproduct", Domain: "payments", Name: "alice", Owner: "alice@co.com"},
		Status:     choristerv1alpha1.ChoSandboxStatus{EstimatedMonthlyCost: "12.50"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, sb).Build()

	out, err := executeCmdWithClient(fc, "admin", "finops", "report", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin finops report error: %v", err)
	}
	if !strings.Contains(out, "payments") {
		t.Errorf("output should contain domain name:\n%s", out)
	}
}

func TestCLI_AdminFinOpsReport_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "finops", "report")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
}

// ---------------------------------------------------------------------------
// CLI-7.2 — admin finops budget
// ---------------------------------------------------------------------------

func TestCLI_AdminFinOpsBudget(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "finops", "budget", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin finops budget error: %v", err)
	}
	if !strings.Contains(out, "payments") {
		t.Errorf("output should contain domain name:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-7.3 — admin quotas
// ---------------------------------------------------------------------------

func TestCLI_AdminQuotas(t *testing.T) {
	s := testScheme()
	_ = corev1.AddToScheme(s)
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "quotas", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin quotas error: %v", err)
	}
	if !strings.Contains(out, "payments") {
		t.Errorf("output should contain domain name:\n%s", out)
	}
}

func TestCLI_AdminQuotas_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "quotas")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
}

// ---------------------------------------------------------------------------
// CLI-8.1 — admin resource list
// ---------------------------------------------------------------------------

func TestCLI_AdminResourceList(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	db := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: "myproduct-payments"},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Application: "myproduct", Domain: "payments", Size: "small"},
		Status:     choristerv1alpha1.ChoDatabaseStatus{Ready: true, Lifecycle: "Active"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, db).Build()

	out, err := executeCmdWithClient(fc, "admin", "resource", "list", "--app", "myproduct", "--domain", "payments")
	if err != nil {
		t.Fatalf("admin resource list error: %v", err)
	}
	if !strings.Contains(out, "ledger") {
		t.Errorf("output should contain database name:\n%s", out)
	}
}

func TestCLI_AdminResourceList_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "resource", "list", "--domain", "payments")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
}

// ---------------------------------------------------------------------------
// CLI-8.2 — get <type> <name>
// ---------------------------------------------------------------------------

func TestCLI_Get_Database(t *testing.T) {
	s := testScheme()
	db := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: "myproduct-payments"},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Application: "myproduct", Domain: "payments", Size: "small"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(db).Build()

	out, err := executeCmdWithClient(fc, "get", "database", "ledger", "--namespace", "myproduct-payments")
	if err != nil {
		t.Fatalf("get database error: %v", err)
	}
	if !strings.Contains(out, "ledger") {
		t.Errorf("output should contain database name:\n%s", out)
	}
}

// The help says that the output is a table. It is for people, so it leaves out what only programs need.
func TestCLI_Get_Table(t *testing.T) {
	api := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "myproduct-payments", UID: "uid-1"},
		Spec: choristerv1alpha1.ChoComputeSpec{Application: "myproduct", Domain: "payments",
			Image: "registry/api:v1", Replicas: ptr.To[int32](2),
			Env: []corev1.EnvVar{{Name: "MODE", Value: "fast\x1b[2J"}, {Name: "DB_PASSWORD", Value: "made-up-secret"}}},
		Status: choristerv1alpha1.ChoComputeStatus{Conditions: []metav1.Condition{
			{Type: "Ready", Status: metav1.ConditionFalse, Reason: "Starting", Message: "1 of 2 pods run"}}},
	}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(api).Build()
	get := func(args ...string) string {
		args = append([]string{"get", "compute", "api", "--namespace", "myproduct-payments"}, args...)
		out, err := executeCmdWithClient(fc, args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := get()
	for _, want := range []string{`(?m)^ChoCompute api in myproduct-payments$`,
		`(?m)^image +registry/api:v1 *$`, `(?m)^replicas +2 *$`,
		`(?m)^env\[MODE\] +fast\\u?.*1b\[2J *$`, `(?m)^Ready +False +Starting +1 of 2 pods run *$`} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("no line %s in:\n%s", want, out)
		}
	}
	for _, no := range []string{"{", "uid-1", "\x1b", "made-up-secret"} {
		if strings.Contains(out, no) {
			t.Errorf("%q in the table:\n%s", no, out)
		}
	}
	if out := get("--output", "json"); !json.Valid([]byte(out)) || !strings.Contains(out, "uid-1") {
		t.Errorf("not JSON, or not all of it: %s", out)
	}
	out = get("--output", "yaml")
	if !strings.Contains(out, "\n  image: registry/api:v1\n") || !strings.Contains(out, "uid-1") {
		t.Errorf("not YAML, or not all of it: %s", out)
	}
}

// Nobody can work in a sandbox without a real owner, and it counts for the budget.
func TestCLI_SandboxCreate_NeedsAnOwner(t *testing.T) {
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Active", "essential")
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app).Build()
	_, err := executeCmdWithClient(fc,
		"sandbox", "create", "--app", "myproduct", "--domain", "payments", "--name", "alice")
	if err == nil || !strings.Contains(err.Error(), "--owner is required") {
		t.Errorf("want a refusal, got %v", err)
	}
	var made choristerv1alpha1.ChoSandboxList
	if err := fc.List(t.Context(), &made); err != nil || len(made.Items) != 0 {
		t.Errorf("made %d sandboxes, %v", len(made.Items), err)
	}
}

func TestCLI_Get_UnknownType(t *testing.T) {
	s := testScheme()
	fc := fake.NewClientBuilder().WithScheme(s).Build()
	_, err := executeCmdWithClient(fc, "get", "unknowntype", "myresource")
	if err == nil {
		t.Fatal("Expected error for unknown resource type")
	}
}

// ---------------------------------------------------------------------------
// CLI-8.3 — admin domain set-sensitivity
// ---------------------------------------------------------------------------

func TestCLI_AdminDomainSetSensitivity(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "internal"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "domain", "set-sensitivity", "payments", "--app", "myproduct", "--level", "confidential")
	if err != nil {
		t.Fatalf("admin domain set-sensitivity error: %v", err)
	}
	if !strings.Contains(out, "confidential") {
		t.Errorf("output should confirm sensitivity level:\n%s", out)
	}
}

func TestCLI_AdminDomainSetSensitivity_RegulatedMinLevel(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "confidential"}}, "Ready", "regulated")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "domain", "set-sensitivity", "payments", "--app", "myproduct", "--level", "public")
	if err == nil {
		t.Fatal("Expected error: public is below regulated minimum")
	}
	if !strings.Contains(err.Error(), "minimum") {
		t.Fatalf("Error should mention minimum, got: %s", err.Error())
	}
}

// ---------------------------------------------------------------------------
// CLI-9.1 — admin member add
// ---------------------------------------------------------------------------

func TestCLI_AdminMemberAdd(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "internal"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "admin", "member", "add",
		"--app", "myproduct",
		"--domain", "payments",
		"--identity", "alice@co.com",
		"--role", "developer",
	)
	if err != nil {
		t.Fatalf("admin member add error: %v", err)
	}
	if !strings.Contains(out, "alice@co.com") {
		t.Errorf("output should contain identity:\n%s", out)
	}
}

// Whoever names an application needn't say in which namespace it is.
func TestCLI_ApplicationInAnotherNamespace(t *testing.T) {
	app := testApprovalApp("domain-admin")
	app.Spec.Domains = []choristerv1alpha1.DomainSpec{{Name: "payments"}}
	pr, m := testPendingPR("pr-1", "someone-else@chorister.dev"), testApproverMembership(testUsername, "domain-admin")
	const team = "team"
	app.Namespace, pr.Namespace, m.Namespace = team, team, team
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithStatusSubresource(pr).WithObjects(app, pr, m).Build()
	for _, args := range [][]string{
		{"status", "--app", "myproduct"},
		{"requests", "--app", "myproduct"},
		{"approve", "pr-1", "--confirm"},
		{"admin", "member", "add", "--app", "myproduct", "--domain", "payments", "--identity", "a@co.com",
			"--role", "developer"},
		{"admin", "domain", "create", "orders", "--app", "myproduct"},
		{"promote", "--app", "myproduct", "--domain", "payments", "--sandbox", "alice"},
		{"sandbox", "create", "--app", "myproduct", "--domain", "payments", "--name", "alice", "--owner", "alice"},
	} {
		out, err := executeCmdWithClient(fc, args...)
		if err != nil {
			t.Errorf("%v: %v", args, err)
		}
		if args[0] == "requests" && !strings.Contains(out, "pr-1") {
			t.Errorf("the request isn't in the list: %s", out)
		}
	}
	for _, list := range []client.ObjectList{&choristerv1alpha1.ChoDomainMembershipList{},
		&choristerv1alpha1.ChoPromotionRequestList{}, &choristerv1alpha1.ChoSandboxList{}} {
		if err := fc.List(t.Context(), list); err != nil {
			t.Fatal(err)
		}
		if n := meta.LenList(list); n == 0 {
			t.Errorf("%T: nothing was made", list)
		}
		_ = meta.EachListItem(list, func(o runtime.Object) error {
			if namespace := o.(client.Object).GetNamespace(); namespace != team {
				t.Errorf("%T is in %s, want it where the application is", o, namespace)
			}
			return nil
		})
	}
}

// A webhook of another program can turn what was asked for into something else.
func TestCLI_AdminMemberAdd_SaysWhatWasGiven(t *testing.T) {
	domains := []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "internal"}}
	server := fake.NewClientBuilder().WithScheme(testScheme()).
		WithObjects(testApp("myproduct", domains, "Ready", "essential")).Build()
	fc := interceptor.NewClient(server, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if m, ok := obj.(*choristerv1alpha1.ChoDomainMembership); ok {
				m.Spec.Role = "org-admin"
			}
			return c.Create(ctx, obj, opts...)
		}})
	out, err := executeCmdWithClient(fc, "admin", "member", "add", "--app", "myproduct", "--domain", "payments",
		"--identity", "erin@co.com", "--role", "viewer")
	if err != nil || !strings.Contains(out, "erin@co.com as org-admin in") ||
		!strings.Contains(out, "You asked for viewer") {
		t.Errorf("got %v:\n%s", err, out)
	}
}

// The role chorister-chodomainmembership-editor-role lets somebody write memberships, and see no application.
func TestCLI_AdminMemberAdd_WithoutTheRightToSeeApplications(t *testing.T) {
	const team = "team"
	domain := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "myproduct-payments",
		Annotations: map[string]string{ownership.Annotation: "ChoApplication/" + team + "/myproduct"}}}
	for name, test := range map[string]struct {
		readsNamespaces bool
		want            string
	}{"nothing else": {false, "cho-system"}, "namespaces too": {true, team}} {
		t.Run(name, func(t *testing.T) {
			no := func(resource string) error {
				return apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", errors.New("no access"))
			}
			all := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(domain.DeepCopy()).Build()
			editor := interceptor.NewClient(all, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
					opts ...client.GetOption) error {
					if _, namespace := obj.(*corev1.Namespace); namespace && test.readsNamespaces {
						return c.Get(ctx, key, obj, opts...)
					}
					return no("choapplications")
				},
				List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
					return no("choapplications")
				}})
			out, err := executeCmdWithClient(editor, "admin", "member", "add", "--app", "myproduct", "--domain", "payments",
				"--identity", "a@co.com", "--role", "viewer")
			if err != nil || !strings.Contains(out, "Membership added: a@co.com as viewer") ||
				!strings.Contains(out, "nothing here checked that there is an application myproduct with the domain payments") {
				t.Fatalf("got %v:\n%s", err, out)
			}
			made := &choristerv1alpha1.ChoDomainMembershipList{}
			if err := all.List(t.Context(), made); err != nil || len(made.Items) != 1 || made.Items[0].Namespace != test.want {
				t.Errorf("want one in %s, got %v, %+v", test.want, err, made.Items)
			}
		})
	}
}

func TestCLI_AdminMemberAdd_RestrictedRequiresExpiry(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "restricted"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "member", "add",
		"--app", "myproduct",
		"--domain", "payments",
		"--identity", "alice@co.com",
		"--role", "developer",
	)
	if err == nil {
		t.Fatal("Expected error: restricted domain requires --expires-at")
	}
	if !strings.Contains(err.Error(), "expires-at") {
		t.Fatalf("Error should mention expires-at, got: %s", err.Error())
	}
}

// The webhook goes by the sensitivity in force too, so the command says the same before it asks.
func TestCLI_AdminMemberAdd_LowerSensitivityWaits(t *testing.T) {
	domains := []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "restricted"}}
	app := testApp("myproduct", domains, "Ready", "essential")
	app.Generation = 2
	app.Status.InForce = &choristerv1alpha1.InForce{Spec: opening.Wanted(app).Text(), Generation: 1}
	app.Spec.Domains[0].Sensitivity = "internal"
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "admin", "member", "add", "--app", "myproduct", "--domain", "payments",
		"--identity", "alice@co.com", "--role", "developer")
	if err == nil || !strings.Contains(err.Error(), "expires-at") {
		t.Fatalf("nobody approved the lower sensitivity, and the command said: %v", err)
	}
}

// ---------------------------------------------------------------------------
// CLI-9.2 — admin member list
// ---------------------------------------------------------------------------

func TestCLI_AdminMemberList(t *testing.T) {
	s := testScheme()
	m1 := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m1", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "alice@co.com", Role: "developer",
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: "Active"},
	}
	m2 := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m2", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "bob@co.com", Role: "viewer",
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: "Active"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(m1, m2).Build()

	out, err := executeCmdWithClient(fc, "admin", "member", "list", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin member list error: %v", err)
	}
	for _, want := range []string{"alice@co.com", "bob@co.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("output should contain %q:\n%s", want, out)
		}
	}
}

func TestCLI_AdminMemberList_FilterByRole(t *testing.T) {
	s := testScheme()
	m1 := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m1", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "alice@co.com", Role: "developer",
		},
	}
	m2 := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m2", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "bob@co.com", Role: "viewer",
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(m1, m2).Build()

	out, err := executeCmdWithClient(fc, "admin", "member", "list", "--app", "myproduct", "--role", "developer")
	if err != nil {
		t.Fatalf("admin member list error: %v", err)
	}
	if !strings.Contains(out, "alice@co.com") {
		t.Errorf("output should contain alice:\n%s", out)
	}
	if strings.Contains(out, "bob@co.com") {
		t.Errorf("output should NOT contain bob (viewer role):\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// CLI-9.3 — admin member audit
// ---------------------------------------------------------------------------

func TestCLI_AdminMemberAudit(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments", Sensitivity: "restricted"}}, "Ready", "regulated")
	// Member without expiry on restricted domain → should be flagged
	m := &choristerv1alpha1.ChoDomainMembership{
		ObjectMeta: metav1.ObjectMeta{Name: "m1", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoDomainMembershipSpec{
			Application: "myproduct", Domain: "payments", Identity: "alice@co.com", Role: "developer",
		},
		Status: choristerv1alpha1.ChoDomainMembershipStatus{Phase: "Active"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app, m).Build()

	out, err := executeCmdWithClient(fc, "admin", "member", "audit", "--app", "myproduct")
	if err != nil {
		t.Fatalf("admin member audit error: %v", err)
	}
	if !strings.Contains(out, "alice@co.com") {
		t.Errorf("output should flag alice:\n%s", out)
	}
	if !strings.Contains(out, "no-expiry") {
		t.Errorf("output should indicate the issue:\n%s", out)
	}
}

func TestCLI_AdminMemberAudit_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "member", "audit")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
}

// ---------------------------------------------------------------------------
// CLI-10.1 — wait
// ---------------------------------------------------------------------------

func TestCLI_Wait_RequiresFor(t *testing.T) {
	_, err := executeCmd("wait", "--type", "sandbox", "--name", "alice")
	if err == nil {
		t.Fatal("Expected error without --for")
	}
	if !strings.Contains(err.Error(), "--for") {
		t.Fatalf("Error should mention --for, got: %s", err.Error())
	}
}

func TestCLI_Wait_RequiresType(t *testing.T) {
	_, err := executeCmd("wait", "--for", "Ready", "--name", "alice")
	if err == nil {
		t.Fatal("Expected error without --type")
	}
}

func TestCLI_Wait_RequiresName(t *testing.T) {
	_, err := executeCmd("wait", "--for", "Ready", "--type", "sandbox")
	if err == nil {
		t.Fatal("Expected error without --name")
	}
}

func TestCLI_Wait_InvalidTimeout(t *testing.T) {
	_, err := executeCmd("wait", "--for", "Ready", "--type", "sandbox", "--name", "alice", "--timeout", "notavalidduration")
	if err == nil {
		t.Fatal("Expected error for invalid timeout")
	}
}

// ---------------------------------------------------------------------------
// CLI-10.2 — admin export-config
// ---------------------------------------------------------------------------

func TestCLI_AdminExportConfig(t *testing.T) {
	s := testScheme()
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc := fake.NewClientBuilder().WithScheme(s).WithObjects(app).Build()

	tmpDir := t.TempDir()
	out, err := executeCmdWithClient(fc, "admin", "export-config", "--app", "myproduct", "--output-dir", tmpDir)
	if err != nil {
		t.Fatalf("admin export-config error: %v", err)
	}
	if !strings.Contains(out, "Exported") {
		t.Errorf("output should confirm export:\n%s", out)
	}
	// Check that the exported file exists
	expectedFile := filepath.Join(tmpDir, "myproduct-application.yaml")
	if _, err := os.Stat(expectedFile); os.IsNotExist(err) {
		t.Errorf("expected exported file %s to exist", expectedFile)
	}
}

func TestCLI_AdminExportConfig_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "export-config")
	if err == nil {
		t.Fatal("Expected error without --app")
	}
}

// ---------------------------------------------------------------------------
// Unimplemented commands must fail with non-zero exit code
// ---------------------------------------------------------------------------

func TestCLI_Login_RequiresFlags(t *testing.T) {
	_, err := executeCmd("login")
	if err == nil {
		t.Fatal("login should return an error when --issuer is missing")
	}
	if !strings.Contains(err.Error(), "--issuer is required") {
		t.Fatalf("login error should mention '--issuer is required', got: %s", err.Error())
	}
}

func TestCLI_AdminAppCreate_RequiresOwners2(t *testing.T) {
	_, err := executeCmd("admin", "app", "create", "testapp")
	if err == nil {
		t.Fatal("admin app create should require --owners")
	}
	if !strings.Contains(err.Error(), "--owners") {
		t.Fatalf("admin app create error should mention '--owners', got: %s", err.Error())
	}
}

func TestCLI_AdminDomainCreate_RequiresApp(t *testing.T) {
	_, err := executeCmd("admin", "domain", "create", "testdomain")
	if err == nil {
		t.Fatal("admin domain create should require --app")
	}
	if !strings.Contains(err.Error(), "--app") {
		t.Fatalf("admin domain create error should mention '--app', got: %s", err.Error())
	}
}

func TestCLI_AdminMemberRemove_RequiresFlags(t *testing.T) {
	_, err := executeCmd("admin", "member", "remove")
	if err == nil {
		t.Fatal("admin member remove should require --app")
	}
	if !strings.Contains(err.Error(), "--app") {
		t.Fatalf("admin member remove error should mention '--app', got: %s", err.Error())
	}
}

func TestCLI_Apply_RequiresFile(t *testing.T) {
	_, err := executeCmd("apply", "--domain", "payments", "--sandbox", "alice")
	if err == nil {
		t.Fatal("apply should return an error when --file is missing")
	}
	if !strings.Contains(err.Error(), "--file") {
		t.Fatalf("apply error should mention '--file', got: %s", err.Error())
	}
}

func TestCLI_Apply_HappyPath(t *testing.T) {
	// Write a temp YAML file with compute + database.
	tmpFile := filepath.Join(t.TempDir(), "infra.yaml")
	yamlContent := `---
apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
spec:
  application: placeholder
  domain: placeholder
  image: myregistry/api:v1
---
apiVersion: chorister.dev/v1alpha1
kind: ChoDatabase
metadata:
  name: main
spec:
  application: placeholder
  domain: placeholder
  engine: postgres
`
	if err := os.WriteFile(tmpFile, []byte(yamlContent), 0600); err != nil {
		t.Fatal(err)
	}

	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "myapp", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"team@example.com"},
			Policy:  choristerv1alpha1.ApplicationPolicy{Compliance: "essential"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app).Build()

	out, err := executeCmdWithClient(fc, "apply",
		"--app", "myapp",
		"--domain", "payments",
		"--sandbox", "alice",
		"--file", tmpFile,
	)
	if err != nil {
		t.Fatalf("apply returned unexpected error: %s (output: %s)", err, out)
	}
	if !strings.Contains(out, "Applied 2 resources") {
		t.Fatalf("expected 'Applied 2 resources', got: %s", out)
	}
	if !strings.Contains(out, "created: 2") {
		t.Fatalf("expected 'created: 2', got: %s", out)
	}

	// Verify the resources were created in the sandbox namespace.
	var compute choristerv1alpha1.ChoCompute
	if err := fc.Get(t.Context(), types.NamespacedName{
		Name: "api", Namespace: "myapp-payments-sandbox-alice",
	}, &compute); err != nil {
		t.Fatalf("expected compute to exist: %v", err)
	}
	if compute.Spec.Application != "myapp" {
		t.Fatalf("expected application=myapp, got %s", compute.Spec.Application)
	}
	if compute.Spec.Domain != "payments" {
		t.Fatalf("expected domain=payments, got %s", compute.Spec.Domain)
	}
}

func TestCLI_Apply_UpdateExisting(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "infra.yaml")
	yamlContent := `apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata:
  name: api
  labels: {team: new}
spec:
  application: myapp
  domain: payments
  image: myregistry/api:v2
`
	if err := os.WriteFile(tmpFile, []byte(yamlContent), 0600); err != nil {
		t.Fatal(err)
	}

	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "myapp", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"team@example.com"},
			Policy:  choristerv1alpha1.ApplicationPolicy{Compliance: "essential"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "payments"}},
		},
	}
	existing := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api",
			Namespace: "myapp-payments-sandbox-alice",
			UID:       "u-1",
			// The webhook refuses an update that takes away a finalizer of chorister.
			Finalizers:  []string{"chorister.dev/test"},
			Labels:      map[string]string{"team": "old", "other": "stays"},
			Annotations: map[string]string{"chorister.dev/edits": "[]"},
		},
		Spec: choristerv1alpha1.ChoComputeSpec{
			Application: "myapp",
			Domain:      "payments",
			Image:       "myregistry/api:v1",
		},
	}
	// The API server refuses what names another object, or another version of it, than there is.
	sent := interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, obj client.Object,
		opts ...client.UpdateOption) error {
		if obj.GetUID() != "u-1" || obj.GetResourceVersion() == "" {
			t.Errorf("apply sends UID %q and resourceVersion %q", obj.GetUID(), obj.GetResourceVersion())
		}
		return c.Update(ctx, obj, opts...)
	}}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app, existing).WithInterceptorFuncs(sent).Build()

	out, err := executeCmdWithClient(fc, "apply",
		"--app", "myapp",
		"--domain", "payments",
		"--sandbox", "alice",
		"--file", tmpFile,
	)
	if err != nil {
		t.Fatalf("apply returned unexpected error: %s (output: %s)", err, out)
	}
	if !strings.Contains(out, "updated: 1") {
		t.Fatalf("expected 'updated: 1', got: %s", out)
	}

	// Verify the image was updated.
	var compute choristerv1alpha1.ChoCompute
	if err := fc.Get(t.Context(), types.NamespacedName{
		Name: "api", Namespace: "myapp-payments-sandbox-alice",
	}, &compute); err != nil {
		t.Fatalf("expected compute to exist: %v", err)
	}
	if compute.Spec.Image != "myregistry/api:v2" {
		t.Fatalf("expected image v2, got %s", compute.Spec.Image)
	}
	if len(compute.Finalizers) != 1 || compute.Annotations["chorister.dev/edits"] == "" ||
		compute.Labels["team"] != "new" || compute.Labels["other"] != "stays" {
		t.Errorf("apply took something away that isn't in the file: %+v", compute.ObjectMeta)
	}
}

// ---------------------------------------------------------------------------
// C.3.1 — Login command tests
// ---------------------------------------------------------------------------

func TestLogin_RequiresIssuer(t *testing.T) {
	out, err := executeCmd("login")
	if err == nil {
		t.Fatal("expected error when --issuer missing")
	}
	if !strings.Contains(err.Error(), "--issuer is required") {
		t.Fatalf("expected --issuer error, got: %s (output: %s)", err, out)
	}
}

func TestLogin_RequiresClientID(t *testing.T) {
	out, err := executeCmd("login", "--issuer", "https://idp.example.com")
	if err == nil {
		t.Fatal("expected error when --client-id missing")
	}
	if !strings.Contains(err.Error(), "--client-id is required") {
		t.Fatalf("expected --client-id error, got: %s (output: %s)", err, out)
	}
}

func TestLogin_DiscoveryFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	out, err := executeCmd("login", "--issuer", ts.URL, "--client-id", "test-client")
	if err == nil {
		t.Fatal("expected error on discovery failure")
	}
	if !strings.Contains(err.Error(), "OIDC discovery returned 404") {
		t.Fatalf("unexpected error: %s (output: %s)", err, out)
	}
}

func TestLogin_NoDeviceEndpoint(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"token_endpoint":"http://localhost/token"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	_, err := executeCmd("login", "--issuer", ts.URL, "--client-id", "test-client")
	if err == nil {
		t.Fatal("expected error when no device authorization endpoint")
	}
	if !strings.Contains(err.Error(), "does not support device authorization") {
		t.Fatalf("unexpected error: %s", err)
	}
}

// ---------------------------------------------------------------------------
// Gap 25 — chorister export GitOps coverage
// ---------------------------------------------------------------------------

func TestCLI_Export_MultiResourceType(t *testing.T) {
	s := testScheme()
	ns := "multiapp-data"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "multiapp", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "data"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"data": ns},
		},
	}
	compute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: ns},
		Spec:       choristerv1alpha1.ChoComputeSpec{Image: "api:latest"},
	}
	database := &choristerv1alpha1.ChoDatabase{
		ObjectMeta: metav1.ObjectMeta{Name: "main-db", Namespace: ns},
		Spec:       choristerv1alpha1.ChoDatabaseSpec{Engine: "postgres"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app, compute, database).Build()

	tmpDir := t.TempDir()
	_, err := executeCmdWithClient(fc, "export", "--domain", "data", "--app", "multiapp", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export should not error: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "data.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "ChoCompute") {
		t.Errorf("exported YAML should contain ChoCompute kind, got:\n%s", content)
	}
	if !strings.Contains(content, "ChoDatabase") {
		t.Errorf("exported YAML should contain ChoDatabase kind, got:\n%s", content)
	}
	if !strings.Contains(content, "---") {
		t.Errorf("multi-document export should have --- separators, got:\n%s", content)
	}
}

func TestCLI_Export_RuntimeMetadataStripped(t *testing.T) {
	s := testScheme()
	ns := "stripapp-api"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "stripapp", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"api": ns},
		},
	}
	compute := &choristerv1alpha1.ChoCompute{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-service",
			Namespace:       ns,
			ResourceVersion: "12345",
			UID:             types.UID("some-uid-value"),
			Generation:      3,
		},
		Spec: choristerv1alpha1.ChoComputeSpec{Image: "api:latest"},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app, compute).Build()

	tmpDir := t.TempDir()
	_, err := executeCmdWithClient(fc, "export", "--domain", "api", "--app", "stripapp", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export should not error: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "api.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "resourceVersion") {
		t.Errorf("exported YAML should not contain resourceVersion, got:\n%s", content)
	}
	if strings.Contains(content, "some-uid-value") {
		t.Errorf("exported YAML should not contain uid, got:\n%s", content)
	}
	if strings.Contains(content, "managedFields") {
		t.Errorf("exported YAML should not contain managedFields, got:\n%s", content)
	}
}

func TestCLI_Export_EmptyDomain(t *testing.T) {
	s := testScheme()
	ns := "emptyapp-frontend"
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "emptyapp", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "frontend"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		Status: choristerv1alpha1.ChoApplicationStatus{
			DomainNamespaces: map[string]string{"frontend": ns},
		},
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app).Build()

	tmpDir := t.TempDir()
	_, err := executeCmdWithClient(fc, "export", "--domain", "frontend", "--app", "emptyapp", "--output", tmpDir)
	if err != nil {
		t.Fatalf("export with empty domain should not error: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "frontend.yaml"))
	if err != nil {
		t.Fatalf("export output file should exist even for empty domain: %v", err)
	}
	if !strings.Contains(string(data), "No Cho CRDs found") {
		t.Errorf("empty domain export should contain placeholder comment, got:\n%s", string(data))
	}
}

func TestCLI_Export_MissingDomainFlag(t *testing.T) {
	_, err := executeCmd("export", "--app", "myapp", "--output", t.TempDir())
	if err == nil {
		t.Fatal("export without --domain should return an error")
	}
}

func TestCLI_Export_UnresolvedNamespace(t *testing.T) {
	s := testScheme()
	// App exists but status.domainNamespaces does NOT contain the requested domain
	app := &choristerv1alpha1.ChoApplication{
		ObjectMeta: metav1.ObjectMeta{Name: "nonamespace-app", Namespace: controlPlaneNamespace},
		Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners:  []string{"admin@example.com"},
			Domains: []choristerv1alpha1.DomainSpec{{Name: "backend"}},
			Policy: choristerv1alpha1.ApplicationPolicy{
				Compliance: "essential",
				Promotion:  choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"domain-admin"}},
			},
		},
		// Status intentionally left empty — no domainNamespaces populated
	}
	fc := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(app).WithObjects(app).Build()

	_, err := executeCmdWithClient(fc, "export", "--domain", "backend", "--app", "nonamespace-app", "--output", t.TempDir())
	if err == nil {
		t.Fatal("export for unresolved namespace should return an error")
	}
}

// isolate says that a domain is closed only once the policy that closes it is there.
func TestCLI_AdminIsolate(t *testing.T) {
	policy := &unstructured.Unstructured{}
	policy.SetAPIVersion("cilium.io/v2")
	policy.SetKind("CiliumNetworkPolicy")
	policy.SetNamespace("shop-pay")
	policy.SetName("isolated")
	for name, tc := range map[string]struct {
		domain   string
		objects  []client.Object
		isolated bool
		out, err string
	}{
		"closed":          {domain: "pay", objects: []client.Object{policy}, isolated: true, out: "is isolated"},
		"not closed yet":  {domain: "pay", isolated: true, err: "NETWORK MAY STILL BE OPEN"},
		"a misspelt name": {domain: "pya", err: "no domain"},
	} {
		t.Run(name, func(t *testing.T) {
			app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "Active", "essential")
			fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(append(tc.objects, app)...).Build()
			out, err := executeCmdWithClient(fc, "admin", "isolate", "--app", "shop", "--domain", tc.domain, "--timeout", "1ms")
			if tc.err == "" != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Errorf("want error %q, got %v", tc.err, err)
			}
			if tc.out == "" && strings.Contains(out, "is isolated.") || !strings.Contains(out, tc.out) {
				t.Errorf("want output %q, got %q", tc.out, out)
			}
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(app), app); err != nil {
				t.Fatal(err)
			}
			if app.IsIsolated(tc.domain) != tc.isolated {
				t.Errorf("want isolated %v, annotations %v", tc.isolated, app.Annotations)
			}
		})
	}
}

// When one of two machines is lost, every other question to the webhooks gets no answer for a while.
func TestCLI_AdminIsolateAsksAgain(t *testing.T) {
	poll, limit := setupPoll, waitForWebhooks
	defer func() { setupPoll, waitForWebhooks = poll, limit }()
	setupPoll, waitForWebhooks = 10*time.Millisecond, 100*time.Millisecond
	for name, lost := range map[string]int{"answers the second time": 1, "never answers": 1000} {
		t.Run(name, func(t *testing.T) {
			policy := &unstructured.Unstructured{}
			policy.SetAPIVersion("cilium.io/v2")
			policy.SetKind("CiliumNetworkPolicy")
			policy.SetNamespace("shop-pay")
			policy.SetName("isolated")
			app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "Active", "essential")
			asked := 0
			patch := func(ctx context.Context, c client.WithWatch, o client.Object,
				p client.Patch, opts ...client.PatchOption) error {
				if asked++; asked <= lost {
					return apierrors.NewInternalError(errors.New("failed calling webhook"))
				}
				return c.Patch(ctx, o, p, opts...)
			}
			fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app, policy).
				WithInterceptorFuncs(interceptor.Funcs{Patch: patch}).Build()
			out, err := executeCmdWithClient(fc, "admin", "isolate", "--app", "shop", "--domain", "pay")
			if lost == 1 && (err != nil || !strings.Contains(out, "is isolated.")) {
				t.Errorf("gave up after the first try: %v, %q", err, out)
			}
			if lost > 1 && (err == nil || !strings.Contains(err.Error(), "NOT isolated") ||
				!strings.Contains(err.Error(), "failed calling webhook")) {
				t.Errorf("says %v", err)
			}
		})
	}
}

// Whoever isolates a domain a second time, while chorister is away, must not hear that it is open.
func TestCLI_AdminIsolateAgain(t *testing.T) {
	poll, limit, patience := setupPoll, waitForWebhooks, isolationPatience
	defer func() { setupPoll, waitForWebhooks, isolationPatience = poll, limit, patience }()
	setupPoll, waitForWebhooks, isolationPatience = 5*time.Millisecond, 100*time.Millisecond, 20*time.Millisecond
	policy := &unstructured.Unstructured{}
	policy.SetAPIVersion("cilium.io/v2")
	policy.SetKind("CiliumNetworkPolicy")
	policy.SetNamespace("shop-pay")
	policy.SetName("isolated")
	for name, there := range map[string][]client.Object{"closed": {policy}, "blocked, but not closed": nil} {
		app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "Active", "essential")
		app.Annotations = map[string]string{choristerv1alpha1.IsolateAnnotationPrefix + "pay": "true"}
		builder := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(append(there, app)...)
		fc := builder.WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				return apierrors.NewInternalError(errors.New("failed calling webhook"))
			}}).Build()
		out, err := executeCmdWithClient(fc, "admin", "isolate", "--app", "shop", "--domain", "pay", "--timeout", "100ms")
		says := fmt.Sprint(out, err)
		if strings.Contains(says, "NOT isolated") {
			t.Errorf("%s: says that it isn't isolated: %s", name, says)
		}
		closed := there != nil
		if closed != (err == nil) || closed != strings.Contains(out, "is isolated.\nIt was isolated already") ||
			closed == strings.Contains(says, "MAY STILL BE OPEN") {
			t.Errorf("%s: %s", name, says)
		}
	}
}

// Who isolates a domain has to know that its databases stop, and soon if nothing is closed yet.
func TestCLI_AdminIsolateSaysWhatStops(t *testing.T) {
	poll, limit, patience := setupPoll, waitForWebhooks, isolationPatience
	defer func() { setupPoll, waitForWebhooks, isolationPatience = poll, limit, patience }()
	setupPoll, waitForWebhooks, isolationPatience = 5*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond
	policy := &unstructured.Unstructured{}
	policy.SetAPIVersion("cilium.io/v2")
	policy.SetKind("CiliumNetworkPolicy")
	policy.SetNamespace("shop-pay")
	policy.SetName("isolated")
	database := func(name, namespace string) client.Object {
		return &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	}
	for _, tt := range []struct {
		name          string
		databases     []client.Object
		unread, slow  bool
		says, saysNot string
	}{
		{name: "none", databases: []client.Object{database("trial", "shop-pay-sandbox-dana")}, saysNot: "atabase"},
		{name: "two", databases: []client.Object{database("ledger", "shop-pay"), database("cards", "shop-pay")},
			says: "These databases stop within about 30 seconds, " +
				"and come back with their data after the isolation: cards, ledger"},
		{name: "not known", unread: true, says: "If the domain has databases, they stop within about 30 seconds"},
		{name: "an answer that takes long", slow: true, says: "is NOT isolated yet", saysNot: "MAY STILL BE OPEN"},
	} {
		app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "Active", "essential")
		fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(append(tt.databases, app, policy)...).
			WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
					opts ...client.ListOption) error {
					if _, ok := list.(*choristerv1alpha1.ChoDatabaseList); ok && tt.unread {
						return errors.New("no rights")
					}
					return c.List(ctx, list, opts...)
				},
				Patch: func(ctx context.Context, c client.WithWatch, o client.Object, p client.Patch,
					opts ...client.PatchOption) error {
					if tt.slow { // The API server waits for a webhook that doesn't answer.
						time.Sleep(100 * time.Millisecond)
					}
					return c.Patch(ctx, o, p, opts...)
				},
			}).Build()
		out, err := executeCmdWithClient(fc, "admin", "isolate", "--app", "shop", "--domain", "pay")
		if err != nil || !strings.Contains(out, tt.says) || !strings.Contains(out, "is isolated.") ||
			tt.saysNot != "" && strings.Contains(out, tt.saysNot) {
			t.Errorf("%s: %v, %s", tt.name, err, out)
		}
	}

	// The change went through, and nobody closes the network.
	app := testApp("shop", []choristerv1alpha1.DomainSpec{{Name: "pay"}}, "Active", "essential")
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app).Build()
	out, err := executeCmdWithClient(fc, "admin", "isolate", "--app", "shop", "--domain", "pay", "--timeout", "100ms")
	if err == nil || !strings.Contains(out, "After 20ms, domain pay is blocked for promotions, "+
		"but ITS NETWORK MAY STILL BE OPEN") || !strings.Contains(out, "Break-glass") {
		t.Errorf("%v, %s", err, out)
	}
}

func TestApply_RefusesPathsWithoutLogin(t *testing.T) {
	file := filepath.Join(t.TempDir(), "infra.yaml")
	if err := os.WriteFile(file, []byte(`apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: api}
spec: {image: "nginx:1"}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata: {name: api}
spec:
  ingress:
    from: internet
    port: 8080
    auth: {jwt: {issuer: "https://idp.example", jwksUri: "https://idp.example/keys"}}
    routes: [{path: /healthz, auth: none}, {path: /api}]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ allowed, developer bool }{{}, {true, false}, {false, true}, {true, true}} {
		allowed := tt.allowed
		app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Active", "essential")
		app.Spec.Policy.Network = &choristerv1alpha1.AppNetworkPolicy{
			Ingress: &choristerv1alpha1.IngressPolicy{
				AllowAnonymousRoutes: allowed,
				AllowedIdPs:          []choristerv1alpha1.IdPReference{{Issuer: "https://idp.example"}},
			},
		}
		box := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:        "myproduct-payments-sandbox-alice",
			Annotations: map[string]string{ownership.Annotation: "ChoSandbox/" + controlPlaneNamespace + "/x"},
			Labels: map[string]string{ownership.LabelApplication: "myproduct", ownership.LabelDomain: "payments",
				ownership.LabelSandbox: "alice"}}}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: controlPlaneNamespace}}
		server := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app, box, sandbox).Build()
		hook := &webhookv1alpha1.ChoNetworkCustomValidator{Reader: server}
		fc := interceptor.NewClient(server, interceptor.Funcs{
			Get: func(
				ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
			) error {
				if _, isApp := obj.(*choristerv1alpha1.ChoApplication); isApp && tt.developer {
					return apierrors.NewForbidden(schema.GroupResource{Resource: "choapplications"}, key.Name, errors.New("no access"))
				}
				return c.Get(ctx, key, obj, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if network, ok := obj.(*choristerv1alpha1.ChoNetwork); ok {
					if _, err := hook.ValidateCreate(ctx, network); err != nil {
						return err
					}
				}
				return c.Create(ctx, obj, opts...)
			}})
		out, err := executeCmdWithClient(fc, "apply", "--app", "myproduct", "-d", "payments", "-s", "alice", "-f", file)
		computes := &choristerv1alpha1.ChoComputeList{}
		if listErr := fc.List(context.Background(), computes); listErr != nil {
			t.Fatal(listErr)
		}
		switch {
		case allowed && (err != nil || len(computes.Items) != 1):
			t.Errorf("allowed, developer %v: got %v, %s", tt.developer, err, out)
		case !allowed && (err == nil || !strings.Contains(err.Error(), "nothing was applied") ||
			!strings.Contains(err.Error(), "/healthz") || len(computes.Items) != 0):
			t.Errorf("not allowed, developer %v: want /healthz refused and nothing written, got %v and %d objects",
				tt.developer, err, len(computes.Items))
		}
	}
}

// The server refuses the last object of a file. A trial run finds that before the first one is written.
func TestApply_RefusesWholeFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "infra.yaml")
	if err := os.WriteFile(file, []byte(`apiVersion: chorister.dev/v1alpha1
kind: ChoCompute
metadata: {name: api}
spec: {image: "nginx:1"}
---
apiVersion: chorister.dev/v1alpha1
kind: ChoNetwork
metadata: {name: api}
spec: {egress: {allowlist: ["*"]}}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	hook := &webhookv1alpha1.ChoNetworkCustomValidator{Reader: fake.NewClientBuilder().WithScheme(testScheme()).Build()}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			// A cluster with an older chorister would drop a field that it doesn't know.
			if how := (&client.CreateOptions{}).ApplyOptions(opts); how.FieldValidation != metav1.FieldValidationStrict {
				t.Errorf("the server isn't asked to refuse unknown fields: %+v", how)
			}
			if network, ok := obj.(*choristerv1alpha1.ChoNetwork); ok {
				if _, err := hook.ValidateCreate(ctx, network); err != nil {
					return err
				}
			}
			return c.Create(ctx, obj, opts...)
		}}).Build()
	out, err := executeCmdWithClient(fc, "apply", "--app", "myproduct", "-d", "payments", "-s", "alice", "-f", file)
	if err == nil || !strings.Contains(err.Error(), "nothing was applied") || !strings.Contains(err.Error(), "wildcard") {
		t.Errorf("want the wildcard refused, got %v, %s", err, out)
	}
	computes := &choristerv1alpha1.ChoComputeList{}
	if err := fc.List(t.Context(), computes); err != nil || len(computes.Items) != 0 {
		t.Errorf("want nothing written, got %d objects, %v", len(computes.Items), err)
	}
}

// What the server says about an object that it takes, such as a host that isn't allowed yet.
func TestApply_ShowsWarnings(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost:
			w.Header().Set("Warning", `299 - "this host isn't allowed"`)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.Copy(w, r.Body)
		case r.URL.Path == "/api":
			_, _ = io.WriteString(w, `{"kind": "APIVersions"}`)
		case r.URL.Path == "/apis":
			_, _ = io.WriteString(w, `{"kind": "APIGroupList", "apiVersion": "v1", "groups": [{"name": "chorister.dev",
				"versions": [{"groupVersion": "chorister.dev/v1alpha1", "version": "v1alpha1"}]}]}`)
		case r.URL.Path == "/apis/chorister.dev/v1alpha1":
			_, _ = io.WriteString(w, `{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "chorister.dev/v1alpha1",
				"resources": [{"name": "chonetworks", "kind": "ChoNetwork", "namespaced": true}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"kind": "Status", "apiVersion": "v1", "status": "Failure",
				"reason": "NotFound", "code": 404}`)
		}
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "infra.yaml")
	const network = "apiVersion: chorister.dev/v1alpha1\nkind: ChoNetwork\nmetadata: {name: out}\n"
	if err := os.WriteFile(file, []byte(network), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := executeCmd("apply", "--server", server.URL, "--app", "shop", "-d", "pay", "-s", "alice", "-f", file)
	if err != nil || strings.Count(out, "Warning: this host isn't allowed\n") != 1 {
		t.Errorf("want the warning once, although the server is asked twice, got %v:\n%s", err, out)
	}
}

// Why a promotion failed is somewhere in the middle of the object, which a program may read from the output.
func TestGetPromotion_SaysWhyItFailed(t *testing.T) {
	pr := testPendingPR("p", "alice")
	pr.Status.Phase = choristerv1alpha1.PromotionFailed
	const why = "it is Failed: The sandbox changed, ask again"
	pr.Status.Conditions = []metav1.Condition{
		{Type: "Failed", Status: metav1.ConditionTrue, Message: "The sandbox changed, ask again"}}
	fc := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(pr).Build()
	root, stdout, stderr := newRootCmd(), &bytes.Buffer{}, &bytes.Buffer{}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetArgs([]string{"get", "promotion", "p", "--output", "json"})
	root.SetContext(context.WithValue(t.Context(), clientContextKey, fc))
	if err := root.Execute(); err != nil || stderr.String() != "Promotion p: "+why+"\n" {
		t.Errorf("want the reason, got %v, %q", err, stderr)
	}
	if !json.Valid(stdout.Bytes()) {
		t.Errorf("not JSON: %s", stdout)
	}
	app := testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential")
	fc = fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(app).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			obj.(*choristerv1alpha1.ChoPromotionRequest).Status = pr.Status
			obj.(*choristerv1alpha1.ChoPromotionRequest).Status.Content = nil
			return c.Create(ctx, obj, opts...)
		}}).Build()
	out, err := executeCmdWithClient(fc, "promote", "--app", "myproduct", "--domain", "payments", "--sandbox", "alice")
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Errorf("promote should say why, got %v, %s", err, out)
	}
}
