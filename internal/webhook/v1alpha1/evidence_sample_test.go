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
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/evidence"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/scanning"
)

// lokiInMemory takes lines and gives them back, as much of it as the audit log needs.
func lokiInMemory() *httptest.Server {
	var mu sync.Mutex
	values := [][]string{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer GinkgoRecover()
		mu.Lock()
		defer mu.Unlock()
		type stream struct {
			Stream map[string]string `json:"stream"`
			Values [][]string        `json:"values"`
		}
		within := [][]string{}
		start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
		for i := len(values) - 1; i >= 0; i-- { // the newest first
			if at, _ := strconv.ParseInt(values[i][0], 10, 64); at >= start && at < end {
				within = append(within, values[i])
			}
		}
		switch r.URL.Path {
		case "/loki/api/v1/push":
			var pushed struct {
				Streams []stream `json:"streams"`
			}
			Expect(json.NewDecoder(r.Body).Decode(&pushed)).To(Succeed())
			for _, s := range pushed.Streams {
				if s.Stream["job"] == audit.LokiJob {
					values = append(values, s.Values...)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case "/loki/api/v1/series":
			series := []map[string]string{}
			if len(within) > 0 {
				series = append(series, map[string]string{"job": audit.LokiJob})
			}
			Expect(json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": series})).To(Succeed())
		default:
			Expect(json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams",
				"result": []stream{{Stream: map[string]string{"job": audit.LokiJob}, Values: within}}}})).To(Succeed())
		}
	}))
}

// What happens here goes through the real webhooks, controllers and audit log into an evidence bundle.
// There are no nodes, no StackGres and none of chorister's admission policies, and the bundle says so. That the
// programs run is written by hand. With SAMPLE_DIR=dir the test leaves the bundle there:
// internal/evidence/testdata/changes was made like this.
var _ = Describe("The evidence of changes to production", func() {
	It("should say what changed, what it begins with, what people were warned about and who may log in", func() {
		const system, backup = "cho-system", "s3://backups/sgbackups.stackgres.io/bank-payments/payments-ledger/1759302000/16"
		as := func(user string, groups ...string) client.Client {
			config := rest.CopyConfig(cfg)
			config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: groups}
			c, err := client.New(config, client.Options{Scheme: scheme.Scheme})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
			return c
		}
		stackGres := make([]*apiextensionsv1.CustomResourceDefinition, 0, 6) // It takes everything and does nothing.
		for kind, version := range map[string]string{"SGCluster": "v1", "SGInstanceProfile": "v1", "SGScript": "v1", "SGBackup": "v1", "SGObjectStorage": "v1beta1", "SGPostgresConfig": "v1"} {
			plural := strings.ToLower(kind) + "s"
			stackGres = append(stackGres, &apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: plural + ".stackgres.io"},
				Spec: apiextensionsv1.CustomResourceDefinitionSpec{Group: "stackgres.io", Scope: apiextensionsv1.NamespaceScoped,
					Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: kind, Plural: plural},
					Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: version, Served: true, Storage: true,
						Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object", XPreserveUnknownFields: ptr.To(true)}}}}}})
		}
		_, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{Paths: []string{filepath.Join("..", "..", "controller", "testdata", "crds")}, CRDs: stackGres, ErrorIfPathMissing: true})
		Expect(err).NotTo(HaveOccurred())
		settle := func(r reconcile.Reconciler, obj client.Object) {
			for range 4 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				ExpectWithOffset(1, err).NotTo(HaveOccurred())
			}
			ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		}
		create := func(who client.Client, r reconcile.Reconciler, obj client.Object) {
			ExpectWithOffset(1, who.Create(ctx, obj)).To(Succeed())
			if r != nil {
				settle(r, obj)
			}
		}
		ada := as("ada@example.com", "system:masters")
		loki := lokiInMemory()
		DeferCleanup(loki.Close)
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: system}}))).To(Succeed())
		create(ada, nil, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "backups", Namespace: system},
			Data: map[string][]byte{"accessKeyId": []byte("AKIAEXAMPLE"), "secretAccessKey": []byte("of-the-bucket")}})
		log := audit.NewChainLogger(k8sClient, audit.NewLokiLogger(loki.URL))
		// Another test's ChoCluster would be one without a record beside a log that has events.
		DeferCleanup(func() {
			head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: audit.HeadName, Namespace: system}}
			Expect(k8sClient.Delete(ctx, head)).To(Succeed())
		})
		apps := &controller.ChoApplicationReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		sandboxes := &controller.ChoSandboxReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		members := &controller.ChoDomainMembershipReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		promotions := &controller.ChoPromotionRequestReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log, Scanner: scanning.SignatureScanner{}}
		const dana, erin, olga, developers = "dana@example.com", "erin@example.com", "olga@example.com", "system:masters"

		cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "backups", Endpoint: "https://s3.example.com", CredentialsSecret: "backups"}}}
		create(ada, nil, cluster)
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, cluster)).To(Succeed()) })

		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: system},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"ada@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "standard",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}},
				Domains: []choristerv1alpha1.DomainSpec{
					{Name: "payments", Supplies: &choristerv1alpha1.SupplySpec{Services: []string{"ledger"}, Port: 5432,
						Databases: []choristerv1alpha1.SuppliedDatabase{{Name: "ledger", Access: choristerv1alpha1.AccessRead}}}},
					{Name: "reports", Consumes: []choristerv1alpha1.ConsumeRef{{Domain: "payments", Services: []string{"ledger"}, Port: 5432}}},
				}}}
		create(ada, apps, app)
		sandbox := map[string]string{}
		for _, who := range []struct{ user, domain, role string }{{dana, "payments", "developer"}, {erin, "reports", "developer"}, {olga, "payments", "org-admin"}, {olga, "reports", "org-admin"}} {
			name, _, _ := strings.Cut(who.user, "@")
			writes := ada
			if who.user == olga { // Ada wrote the application, so somebody else makes its approver.
				writes = as("ivan@example.com", "system:masters")
			}
			create(writes, members, &choristerv1alpha1.ChoDomainMembership{ObjectMeta: metav1.ObjectMeta{Name: name + "-" + who.domain, Namespace: system},
				Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: "bank", Domain: who.domain, Identity: who.user, Role: who.role}})
			if who.role == "developer" {
				create(ada, sandboxes, &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "bank-" + who.domain + "-" + name, Namespace: system},
					Spec: choristerv1alpha1.ChoSandboxSpec{Application: "bank", Domain: who.domain, Name: name, Owner: who.user}})
				sandbox[who.domain] = ownership.SandboxNamespace("bank", who.domain, name)
			}
		}
		// approve lets olga approve what app opens now, as chorister approve does it.
		approve := func() {
			settle(apps, app)
			boss, list, waiting := as(olga), &choristerv1alpha1.ChoOpeningRequestList{}, 0
			ExpectWithOffset(1, boss.List(ctx, list, client.InNamespace(system))).To(Succeed())
			for i := range list.Items {
				req := &list.Items[i]
				if req.Status.Phase != choristerv1alpha1.OpeningPending {
					continue
				}
				waiting++
				_, err := approval.ApproveOpening(ctx, boss, req, olga, time.Now())
				ExpectWithOffset(1, err).NotTo(HaveOccurred())
				ExpectWithOffset(1, boss.Status().Update(ctx, req)).To(Succeed())
			}
			ExpectWithOffset(1, waiting).To(Equal(1), "requests that wait")
			settle(apps, app)
			ExpectWithOffset(1, opening.Missing(app)).To(BeEmpty())
		}
		approve()

		image := func(name, digit string) string {
			return "registry.example.com/" + name + ":" + digit + "@sha256:" + strings.Repeat(digit, 64)
		}
		runs := func(domain string) {
			for _, list := range []client.ObjectList{&choristerv1alpha1.ChoComputeList{}, &choristerv1alpha1.ChoDatabaseList{}} {
				ExpectWithOffset(1, k8sClient.List(ctx, list, client.InNamespace("bank-"+domain))).To(Succeed())
				ExpectWithOffset(1, meta.EachListItem(list, func(o runtime.Object) error {
					ready := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Runs", ObservedGeneration: o.(client.Object).GetGeneration()}
					switch o := o.(type) {
					case *choristerv1alpha1.ChoCompute:
						meta.SetStatusCondition(&o.Status.Conditions, ready)
					case *choristerv1alpha1.ChoDatabase:
						meta.SetStatusCondition(&o.Status.Conditions, ready)
					}
					return k8sClient.Status().Update(ctx, o.(client.Object))
				})).To(Succeed())
			}
		}
		promote := func(name, domain, user string) {
			sandboxName, _, _ := strings.Cut(user, "@")
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: system},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "bank", Domain: domain, Sandbox: sandboxName, RequestedBy: user}}
			create(as(user), promotions, pr)
			ExpectWithOffset(1, pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionPending), "%+v", pr.Status.Conditions)
			boss := as(olga)
			ExpectWithOffset(1, boss.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
			pr.Status.Approvals = append(pr.Status.Approvals, choristerv1alpha1.PromotionApproval{Approver: olga, Role: "org-admin", ApprovedAt: metav1.Now()})
			ExpectWithOffset(1, boss.Status().Update(ctx, pr)).To(Succeed())
			settle(promotions, pr)
			runs(domain)
			settle(promotions, pr)
			ExpectWithOffset(1, pr.Status.Phase).To(Equal(choristerv1alpha1.PromotionCompleted), "%+v", pr.Status.Conditions)
			settle(apps, app)
		}

		By("letting production begin with an old backup")
		api := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: sandbox["payments"]},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "bank", Domain: "payments", Image: image("api", "1"), Port: ptr.To(int32(8080))}}
		create(as(dana, developers), nil, api)
		ledger := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: sandbox["payments"]},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "bank", Domain: "payments", Engine: "postgres", Size: "small", RestoreFrom: backup}}
		create(as(dana, developers), nil, ledger)
		settle(sandboxes, &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: "bank-payments-dana", Namespace: system}})
		promote("bank-payments-first", "payments", dana)

		By("using the database from another domain")
		create(as(erin, developers), nil, &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: sandbox["reports"]},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: "bank", Domain: "reports", Image: image("web", "2"), Port: ptr.To(int32(8080))}})
		promote("bank-reports-first", "reports", erin)

		By("changing what runs")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(api), api)).To(Succeed())
		api.Spec.Image, api.Spec.Replicas = image("api", "3"), ptr.To(int32(3))
		Expect(as(dana, developers).Update(ctx, api)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ledger), ledger)).To(Succeed())
		ledger.Spec.Size = "medium"
		Expect(as(erin, developers).Update(ctx, ledger)).To(Succeed())
		promote("bank-payments-second", "payments", dana)

		By("declaring a link and taking it back")
		alone := app.DeepCopy().Spec.Domains[1]
		app.Spec.Domains[0].Supplies.Services, app.Spec.Domains[0].Supplies.Port = []string{"ledger", "api"}, 8080
		app.Spec.Domains[1].Consumes = append(app.Spec.Domains[1].Consumes, choristerv1alpha1.ConsumeRef{Domain: "payments", Services: []string{"api"}, Port: 8080, Computes: []string{"web"}})
		Expect(ada.Update(ctx, app)).To(Succeed())
		approve()
		app.Spec.Domains[1] = alone
		Expect(as(olga, developers).Update(ctx, app)).To(Succeed())
		settle(apps, app)

		By("declaring it again from Git, which waits")
		argo := "system:serviceaccount:argocd:argocd-application-controller"
		app.Spec.Domains[1].Consumes = append(app.Spec.Domains[1].Consumes, choristerv1alpha1.ConsumeRef{Domain: "payments", Services: []string{"api"}, Port: 8080, Computes: []string{"web"}})
		Expect(as(argo, developers).Update(ctx, app)).To(Succeed())
		settle(apps, app)
		waiting := meta.FindStatusCondition(app.Status.Conditions, opening.Condition)
		Expect(waiting).To(HaveField("Status", metav1.ConditionFalse))

		databases := &controller.ChoDatabaseReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		production := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: "bank-payments"}}
		settle(databases, production)
		Expect(production.Status.Consumers).NotTo(BeEmpty(), "%+v", production.Status.Conditions)

		since := 90 * 24 * time.Hour
		b, err := evidence.Collect(ctx, k8sClient, evidence.Request{App: app, Collector: "ada@example.com", Tool: "dev", Now: time.Now(), Since: since,
			AuditLog: func(ctx context.Context) (*audit.Excerpt, error) {
				return query.NewQuerier(k8sClient).ReadAuditLog(ctx, loki.URL, since, evidence.Beginnings()...)
			}})
		Expect(err).NotTo(HaveOccurred())
		summary := string(b.Files[evidence.SummaryFile])
		if dir := os.Getenv("SAMPLE_DIR"); dir != "" {
			for name, data := range b.Files {
				Expect(os.WriteFile(filepath.Join(dir, name), data, 0o644)).To(Succeed())
			}
		}
		Expect(slices.Collect(maps.Values(b.Files))).NotTo(ContainElement(ContainSubstring("of-the-bucket")))
		for _, want := range []string{
			"| bank-reports/web | bank-payments: api, port 8080 | by ada@example.com at ",
			"| by olga@example.com with request bank-opens-",
			"\n**1 request waits for approval now**, and what is asked for is closed until then.",
			"Waits for approval now, so it is closed:\n\n- In application bank: web in bank/reports may reach api in bank/payments on port 8080. Request bank-opens-",
			", asked for by system:serviceaccount:argocd:argocd-application-controller at ",
			"Written by the service account system:serviceaccount:argocd:argocd-application-controller: chorister can't tell whether the approver wrote it. Nobody approved it yet",
			"| bank-reports (all programs) | bank-payments: database ledger (may read), port 5432 | by ada@example.com at ",
			"Approvals of promotions, given in the period: 3. chorister checked for each of them that whoever approved is a person, didn't ask for it and isn't on record as having changed the sandbox",
			" | dana@example.com | approved by olga@example.com (org-admin) at ",
			" | dana@example.com, erin@example.com | approved by olga@example.com (org-admin) at ",
			"### Request bank-payments-first\n\n- Authors: dana@example.com made ChoCompute/api",
			"- ChoDatabase/ledger begins with the backup " + backup + "\n",
			"- Changes ChoDatabase/ledger: size: \"small\" -&gt; \"medium\"\n",
			"- The approvers were warned: ChoDatabase ledger gets the size medium instead of small.",
			"### Request bank-payments-second\n\n- Authors: dana@example.com changed ChoCompute/api (image, replicas) (event ",
			"; erin@example.com changed ChoDatabase/ledger (size) (event ",
			"ChoDatabase ledger, port 5432 of its Service, login bank.reports to ledger (read) |",
			"No event of the period is missing or was changed",
		} {
			Expect(summary).To(ContainSubstring(want))
		}
		Expect(summary).NotTo(ContainSubstring("Whoever approved a change to production also wrote it"))
	})
})
