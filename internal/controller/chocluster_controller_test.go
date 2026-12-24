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

package controller

import (
	"context"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
)

func deployedLokiConfig() string {
	cm := &corev1.ConfigMap{}
	ExpectWithOffset(1, k8sClient.Get(ctx, types.NamespacedName{Name: lokiConfigMap, Namespace: "cho-monitoring"}, cm)).To(Succeed())
	return cm.Data[lokiConfigFile]
}

var _ = Describe("ChoCluster Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name: resourceName,
		}
		chocluster := &choristerv1alpha1.ChoCluster{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoCluster")
			err := k8sClient.Get(ctx, typeNamespacedName, chocluster)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoCluster{
					ObjectMeta: metav1.ObjectMeta{
						Name: resourceName,
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			deleteCluster(&choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: resourceName}})
		})

		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, typeNamespacedName, chocluster)).To(Succeed())
			Expect(chocluster.Status.Phase).To(Equal("Ready"))
		})
	})

	// -----------------------------------------------------------------------
	// Phase 11 — Observability stack
	// -----------------------------------------------------------------------

	Context("Phase 11 — Observability stack", func() {
		It("should create monitoring namespace and LGTM deployments (11.1)", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "obs-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert monitoring namespace exists
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "cho-monitoring"}, ns)).To(Succeed())

			// Assert LGTM Deployments exist
			for _, name := range []string{"loki", "mimir", "tempo", "alloy", "grafana"} {
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name: name, Namespace: "cho-monitoring",
				}, deploy)).To(Succeed(), "expected Deployment %q", name)
			}

			// Loki has no login: nobody but Grafana and the controller may reach the audit log,
			// also after somebody has changed that.
			loki := &networkingv1.NetworkPolicy{}
			key := types.NamespacedName{Name: "loki", Namespace: "cho-monitoring"}
			Expect(k8sClient.Get(ctx, key, loki)).To(Succeed())
			Expect(loki.Spec.PodSelector.String()).To(ContainSubstring("loki"))
			Expect(loki.Spec.Ingress).To(HaveLen(1))
			Expect(loki.Spec.Ingress[0].From).To(HaveLen(2))
			wanted := loki.Spec.DeepCopy()
			loki.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
			Expect(k8sClient.Update(ctx, loki)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: cluster.Name}})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, loki)).To(Succeed())
			Expect(loki.Spec).To(Equal(*wanted))

			// Assert Services exist
			for _, name := range []string{"loki", "mimir", "tempo", "alloy", "grafana"} {
				svc := &corev1.Service{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name: name, Namespace: "cho-monitoring",
				}, svc)).To(Succeed(), "expected Service %q", name)
			}

			// Assert status. ObservabilityReady reflects observed Deployment
			// availability; envtest runs no kubelet, so components are
			// deployed but never become Available — the honest value is false.
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Status.ObservabilityReady).To(BeFalse())
		})

		It("should block reconciliation on audit write failure (11.2)", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "audit-fail-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewFailingLogger(fmt.Errorf("loki unavailable")),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("audit write failed"))

			// Check condition was set
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			var auditCondition *metav1.Condition
			for i := range cluster.Status.Conditions {
				if cluster.Status.Conditions[i].Type == "AuditReady" {
					auditCondition = &cluster.Status.Conditions[i]
					break
				}
			}
			Expect(auditCondition).NotTo(BeNil())
			Expect(auditCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(auditCondition.Reason).To(Equal("AuditWriteFailed"))
		})

		It("should repair Loki while the audit log is broken, but do nothing else", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "audit-repair-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					Operators: &choristerv1alpha1.OperatorVersions{Kro: "v0.2.0"},
					Observability: &choristerv1alpha1.ObservabilitySpec{
						MonitoringNamespace: "audit-repair-mon",
						Versions:            &choristerv1alpha1.ObservabilityVersions{Loki: "3.0.0"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			cluster.Status.ObservabilityReady = true // from before Loki broke
			Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewFailingLogger(fmt.Errorf("loki unavailable")),
			}
			request := reconcile.Request{NamespacedName: types.NamespacedName{Name: cluster.Name}}
			_, err := reconciler.Reconcile(ctx, request)
			Expect(err).To(MatchError(ContainSubstring("audit write failed")))

			By("deploying a new version of it, too")
			Expect(k8sClient.Get(ctx, request.NamespacedName, cluster)).To(Succeed())
			Expect(cluster.Status.OperatorStatus).To(BeEmpty())
			Expect(cluster.Status.ObservabilityReady).To(BeFalse(), "it must say that Loki isn't running")
			Expect(meta.FindStatusCondition(cluster.Status.Conditions, "AuditReady").Reason).To(Equal("AuditWriteFailed"))
			reconciler.AuditLogger = audit.NewNoopLogger()
			_, err = reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			reconciler.AuditLogger = audit.NewFailingLogger(fmt.Errorf("loki unavailable"))
			image := func(name string) string {
				d := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "audit-repair-mon"}, d)).To(Succeed())
				return d.Spec.Template.Spec.Containers[0].Image
			}
			grafana := image("grafana")
			Expect(k8sClient.Get(ctx, request.NamespacedName, cluster)).To(Succeed())
			cluster.Spec.Observability.Versions.Loki = "3.0.1"
			cluster.Spec.Observability.Versions.Grafana = "0.0.1"
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, request)
			Expect(err).To(MatchError(ContainSubstring("audit write failed")))
			Expect(image("loki")).To(Equal("grafana/loki:3.0.1"))
			Expect(image("grafana")).To(Equal(grafana), "the others are not needed for the log, so they wait for it")
		})

		It("should run Loki on a volume, also where Pod Security is restricted", func() {
			const namespace = "loki-restricted-mon"
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name: namespace, Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"},
			}})).To(Succeed())
			// What an older version of chorister left there
			old := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "loki", Namespace: namespace}}
			old.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "loki"}}
			old.Spec.Template.Labels = map[string]string{"app": "loki"}
			old.Spec.Template.Spec.Containers = []corev1.Container{{Name: "loki", Image: "grafana/loki:latest"}}
			Expect(k8sClient.Create(ctx, old)).To(Succeed())

			cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "loki-restricted-cluster"}}
			cluster.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
			reconciler := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			Expect(reconciler.reconcileObservability(ctx, cluster, false)).To(Succeed())

			loki := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "loki", Namespace: namespace}, loki)).To(Succeed())
			Expect(loki.Spec.Strategy.Type).To(Equal(appsv1.RecreateDeploymentStrategyType))
			claims := []string{}
			for _, v := range loki.Spec.Template.Spec.Volumes {
				if v.PersistentVolumeClaim != nil {
					claims = append(claims, v.PersistentVolumeClaim.ClaimName)
				}
			}
			Expect(claims).To(HaveLen(1))
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: claims[0], Namespace: namespace}, &corev1.PersistentVolumeClaim{})).To(Succeed())

			By("asking the API server, which checks the level when a pod is created")
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "loki", Namespace: namespace}, Spec: loki.Spec.Template.Spec}
			Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		})

		It("should deploy Loki first and say where the audit events go", func() {
			fakeLoki := lokitest.New(GinkgoTB())
			fakeLoki.Refuse(503)
			cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "audit-state-cluster"}}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)
			head := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "chorister-audit-head"}}
			defer func() { _ = k8sClient.Delete(ctx, head) }()

			auditReady := func() string {
				reconciler := &ChoClusterReconciler{
					Client:      k8sClient,
					Scheme:      k8sClient.Scheme(),
					AuditLogger: audit.NewAutoLogger(k8sClient, fakeLoki.URL, GinkgoWriter),
				}
				key := types.NamespacedName{Name: cluster.Name}
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, key, cluster)).To(Succeed())
				c := meta.FindStatusCondition(cluster.Status.Conditions, "AuditReady")
				Expect(c).NotTo(BeNil())
				return string(c.Status) + " " + c.Reason
			}
			Expect(auditReady()).To(Equal("False StdoutOnly"))
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "loki", Namespace: "cho-monitoring"}, &appsv1.Deployment{})).To(Succeed())
			fakeLoki.Refuse(0)
			Expect(auditReady()).To(Equal("True Loki"))
			Expect(fakeLoki.Texts()).To(HaveLen(3), "created, without admission rules in this test, then changed by its own default sizing templates")
		})

		It("should create Grafana dashboard ConfigMaps for applications (11.3)", func() {
			app := &choristerv1alpha1.ChoApplication{
				ObjectMeta: metav1.ObjectMeta{Name: "dashboard-app", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{
					Owners: []string{"test@example.com"},
					Policy: choristerv1alpha1.ApplicationPolicy{
						Compliance: "essential",
						Promotion: choristerv1alpha1.PromotionPolicy{
							RequiredApprovers: 1,
							AllowedRoles:      []string{"developer"},
						},
					},
					Domains: []choristerv1alpha1.DomainSpec{
						{Name: "payments"},
						{Name: "auth"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, app) }()

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "dashboard-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert dashboard ConfigMaps exist in monitoring namespace
			for _, domain := range []string{"payments", "auth"} {
				cm := &corev1.ConfigMap{}
				cmName := fmt.Sprintf("dashboard-%s-%s", app.Name, domain)
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name: cmName, Namespace: "cho-monitoring",
				}, cm)).To(Succeed(), "expected dashboard ConfigMap %q", cmName)
				Expect(cm.Labels).To(HaveKeyWithValue("grafana_dashboard", "1"))
			}
		})
		It("should apply default retention values in deployment args (11.4)", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "retention-defaults-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Loki should have default logs retention (14d)
			Expect(deployedLokiConfig()).To(ContainSubstring("retention_period: 14d"))

			// Mimir should have default metrics retention (30d)
			mimirDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "mimir", Namespace: "cho-monitoring"}, mimirDeploy)).To(Succeed())
			mimirArgs := mimirDeploy.Spec.Template.Spec.Containers[0].Args
			Expect(mimirArgs).To(ContainElement("-compactor.blocks-retention-period=30d"))

			// Tempo should have default traces retention (7d)
			tempoDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "tempo", Namespace: "cho-monitoring"}, tempoDeploy)).To(Succeed())
			tempoArgs := tempoDeploy.Spec.Template.Spec.Containers[0].Args
			Expect(tempoArgs).To(ContainElement("-backend-scheduler.provider.work.compaction.block-retention=168h0m0s"))

			// Alloy has to listen where its Service can reach it; Grafana needs no args
			alloyDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "alloy", Namespace: "cho-monitoring"}, alloyDeploy)).To(Succeed())
			Expect(alloyDeploy.Spec.Template.Spec.Containers[0].Args).To(ContainElement("--server.http.listen-addr=0.0.0.0:12345"))

			grafanaDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "grafana", Namespace: "cho-monitoring"}, grafanaDeploy)).To(Succeed())
			Expect(grafanaDeploy.Spec.Template.Spec.Containers[0].Args).To(BeEmpty())
		})

		It("should honor custom retention overrides (11.5)", func() {
			// Clean up LGTM deployments from earlier tests so fresh ones are created
			for _, name := range []string{"loki", "mimir", "tempo", "alloy", "grafana"} {
				deploy := &appsv1.Deployment{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, deploy); err == nil {
					_ = k8sClient.Delete(ctx, deploy)
				}
			}
			_ = k8sClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: lokiConfigMap, Namespace: "cho-monitoring"}})

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "retention-custom-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					Observability: &choristerv1alpha1.ObservabilitySpec{
						Retention: &choristerv1alpha1.RetentionSpec{
							Metrics: "90d",
							Logs:    "60d",
							Traces:  "30d",
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(deployedLokiConfig()).To(ContainSubstring("retention_period: 60d"))

			mimirDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "mimir", Namespace: "cho-monitoring"}, mimirDeploy)).To(Succeed())
			Expect(mimirDeploy.Spec.Template.Spec.Containers[0].Args).To(ContainElement("-compactor.blocks-retention-period=90d"))

			tempoDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "tempo", Namespace: "cho-monitoring"}, tempoDeploy)).To(Succeed())
			Expect(tempoDeploy.Spec.Template.Spec.Containers[0].Args).To(ContainElement("-backend-scheduler.provider.work.compaction.block-retention=720h0m0s"))
		})

		It("should wire S3 storage backend when cloud provider is set (11.6)", func() {
			// Clean up LGTM deployments from earlier tests so fresh ones are created
			for _, name := range []string{"loki", "mimir", "tempo", "alloy", "grafana"} {
				deploy := &appsv1.Deployment{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, deploy); err == nil {
					_ = k8sClient.Delete(ctx, deploy)
				}
			}
			_ = k8sClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: lokiConfigMap, Namespace: "cho-monitoring"}})

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "s3-obs-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					CloudProvider: &choristerv1alpha1.CloudProviderSpec{
						Provider: "aws",
						Region:   "eu-west-1",
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			expectedBucket := "cho-observability-s3-obs-cluster"

			// Loki: S3 storage in its configuration file
			Expect(deployedLokiConfig()).To(And(
				ContainSubstring("object_store: s3"),
				ContainSubstring("bucketnames: "+expectedBucket+"-logs"),
				ContainSubstring("region: eu-west-1")))

			// Mimir: S3 storage backend args
			mimirDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "mimir", Namespace: "cho-monitoring"}, mimirDeploy)).To(Succeed())
			mimirContainer := mimirDeploy.Spec.Template.Spec.Containers[0]
			Expect(mimirContainer.Args).To(ContainElement("-blocks-storage.backend=s3"))
			Expect(mimirContainer.Args).To(ContainElement("-blocks-storage.s3.bucket-name=" + expectedBucket + "-metrics"))
			Expect(mimirContainer.Args).To(ContainElement("-blocks-storage.s3.endpoint=s3.eu-west-1.amazonaws.com"))

			// Tempo: S3 storage backend args
			tempoDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "tempo", Namespace: "cho-monitoring"}, tempoDeploy)).To(Succeed())
			tempoContainer := tempoDeploy.Spec.Template.Spec.Containers[0]
			Expect(tempoContainer.Args).To(ContainElement("-storage.trace.backend=s3"))
			Expect(tempoContainer.Args).To(ContainElement("-storage.trace.s3.bucket=" + expectedBucket + "-traces"))
			Expect(tempoContainer.Args).To(ContainElement("-storage.trace.s3.endpoint=s3.eu-west-1.amazonaws.com"))

			// Alloy and Grafana should NOT have S3 env
			alloyDeploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "alloy", Namespace: "cho-monitoring"}, alloyDeploy)).To(Succeed())
			Expect(alloyDeploy.Spec.Template.Spec.Containers[0].Env).To(BeEmpty())
		})

		It("should not wire S3 storage backend when cloud provider is absent (11.7)", func() {
			// Clean up LGTM deployments from earlier tests so fresh ones are created
			for _, name := range []string{"loki", "mimir", "tempo", "alloy", "grafana"} {
				deploy := &appsv1.Deployment{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, deploy); err == nil {
					_ = k8sClient.Delete(ctx, deploy)
				}
			}
			_ = k8sClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: lokiConfigMap, Namespace: "cho-monitoring"}})

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "no-cp-obs-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Loki should have the retention but no S3 storage
			Expect(deployedLokiConfig()).To(And(
				ContainSubstring("retention_period: 14d"),
				ContainSubstring("object_store: filesystem"),
				Not(ContainSubstring("s3"))))
		})
	})

	// -----------------------------------------------------------------------
	// 1A.12 — ChoCluster bootstrap (envtest)
	// -----------------------------------------------------------------------

	Context("1A.12 — ChoCluster bootstrap", func() {
		It("should trigger operator installations", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "bootstrap-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					Operators: &choristerv1alpha1.OperatorVersions{
						Kro:         "latest",
						StackGres:   "latest",
						NATS:        "latest",
						Dragonfly:   "latest",
						CertManager: "latest",
						Gatekeeper:  "latest",
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert operator status tracked
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Status.OperatorStatus).NotTo(BeEmpty())
			// "Deployed" = manifest applied, availability not yet observed
			// (envtest has no kubelet, so Deployments never become Available).
			// "Ready" is only reported when availability is actually seen.
			for _, name := range []string{"kro", "stackgres", "nats", "dragonfly", "cert-manager", "gatekeeper"} {
				Expect(cluster.Status.OperatorStatus).To(HaveKeyWithValue(name, "Deployed"))
			}

			// Assert operator Deployments exist
			for _, def := range []struct{ name, ns string }{
				{"kro", "cho-kro-system"},
				{"stackgres", "cho-stackgres-system"},
				{"nats", "cho-nats-system"},
				{"dragonfly", "cho-dragonfly-system"},
				{"cert-manager", "cho-cert-manager-system"},
				{"gatekeeper", "cho-gatekeeper-system"},
			} {
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name: def.name + "-operator", Namespace: def.ns,
				}, deploy)).To(Succeed(), "expected operator Deployment %q in %q", def.name, def.ns)
			}
		})

		It("should reinstall deleted operator", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "reinstall-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					Operators: &choristerv1alpha1.OperatorVersions{
						Kro: "latest",
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}

			// First reconcile → operator installed
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "kro-operator", Namespace: "cho-kro-system",
			}, deploy)).To(Succeed())

			// Delete the operator Deployment
			Expect(k8sClient.Delete(ctx, deploy)).To(Succeed())

			// Verify it's gone
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name: "kro-operator", Namespace: "cho-kro-system",
			}, &appsv1.Deployment{})
			Expect(errors.IsNotFound(err)).To(BeTrue())

			// Re-fetch cluster to avoid resource version conflicts
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())

			// Second reconcile → operator reinstalled
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify reinstalled
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "kro-operator", Namespace: "cho-kro-system",
			}, &appsv1.Deployment{})).To(Succeed())
		})

		It("should make sizing templates available for resource compilation", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "sizing-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					SizingTemplates: map[string]choristerv1alpha1.SizingTemplateSet{
						"database": {
							Templates: map[string]choristerv1alpha1.SizingTemplate{
								"small":  {CPU: resource.MustParse("250m"), Memory: resource.MustParse("512Mi")},
								"medium": {CPU: resource.MustParse("1"), Memory: resource.MustParse("2Gi")},
								"large":  {CPU: resource.MustParse("4"), Memory: resource.MustParse("8Gi")},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Spec.SizingTemplates).To(HaveKey("database"))
			Expect(cluster.Spec.SizingTemplates["database"].Templates).To(HaveKey("medium"))

			sizing := meta.FindStatusCondition(cluster.Status.Conditions, conditionSpecEnforced)
			Expect(sizing).NotTo(BeNil())
			Expect(sizing.Message).To(ContainSubstring("spec.sizingTemplates"))
		})

		It("should expose FinOps cost rates", func() {
			cpuRate := resource.MustParse("0.05")
			memRate := resource.MustParse("0.01")
			storageRate := resource.MustParse("0.10")

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "finops-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					FinOps: &choristerv1alpha1.FinOpsSpec{
						Rates: &choristerv1alpha1.CostRates{
							CPUPerHour:        &cpuRate,
							MemoryPerGBHour:   &memRate,
							StoragePerGBMonth: &storageRate,
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify the cluster reconciled successfully with FinOps rates
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Status.Phase).To(Equal("Ready"))

			// Verify cost rates are accessible
			Expect(cluster.Spec.FinOps).NotTo(BeNil())
			Expect(cluster.Spec.FinOps.Rates).NotTo(BeNil())
			Expect(cluster.Spec.FinOps.Rates.CPUPerHour.AsApproximateFloat64()).To(BeNumerically("~", 0.05, 0.001))
			Expect(cluster.Spec.FinOps.Rates.MemoryPerGBHour.AsApproximateFloat64()).To(BeNumerically("~", 0.01, 0.001))
			Expect(cluster.Spec.FinOps.Rates.StoragePerGBMonth.AsApproximateFloat64()).To(BeNumerically("~", 0.10, 0.001))
		})

		It("should install default sizing templates on bootstrap", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "default-sizing-cluster"},
				Spec:       choristerv1alpha1.ChoClusterSpec{},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// Re-fetch the cluster to see updated spec
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Spec.SizingTemplates).NotTo(BeEmpty())
			for _, resType := range []string{"compute", "database", "cache", "queue"} {
				Expect(cluster.Spec.SizingTemplates).To(HaveKey(resType), "expected default templates for %s", resType)
				set := cluster.Spec.SizingTemplates[resType]
				for _, size := range []string{"small", "medium", "large"} {
					Expect(set.Templates).To(HaveKey(size), "expected %s size for %s", size, resType)
				}
			}

			sizing := meta.FindStatusCondition(cluster.Status.Conditions, conditionSpecEnforced)
			Expect(sizing).NotTo(BeNil())
			Expect(sizing.Message).To(ContainSubstring("spec.sizingTemplates"))
		})

		It("should block reconciliation on audit write failure", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "audit-block-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewFailingLogger(fmt.Errorf("loki connection refused")),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("audit write failed"))
		})

		It("should warn about missing encrypted StorageClass (12.3)", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "sc-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// In envtest, there are no StorageClasses — condition should be False
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			var encCondition *metav1.Condition
			for i := range cluster.Status.Conditions {
				if cluster.Status.Conditions[i].Type == "EncryptedStorageAvailable" {
					encCondition = &cluster.Status.Conditions[i]
					break
				}
			}
			Expect(encCondition).NotTo(BeNil())
			Expect(encCondition.Status).To(Equal(metav1.ConditionFalse))
			Expect(encCondition.Reason).To(Equal("NotFound"))
		})

		It("should detect encrypted StorageClass and set condition to True (Gap 11 C)", func() {
			// Create an encrypted StorageClass with the annotation marker
			sc := &storagev1.StorageClass{
				ObjectMeta: metav1.ObjectMeta{
					Name: "enc-gp3-cluster-test",
					Annotations: map[string]string{
						"storageclass.kubernetes.io/is-encrypted": "true",
					},
				},
				Provisioner: "ebs.csi.aws.com",
			}
			Expect(k8sClient.Create(ctx, sc)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, sc) }()

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "sc-positive-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			var encCondition *metav1.Condition
			for i := range cluster.Status.Conditions {
				if cluster.Status.Conditions[i].Type == "EncryptedStorageAvailable" {
					encCondition = &cluster.Status.Conditions[i]
					break
				}
			}
			Expect(encCondition).NotTo(BeNil())
			Expect(encCondition.Status).To(Equal(metav1.ConditionTrue))
			Expect(encCondition.Reason).To(Equal("Found"))
			Expect(encCondition.Message).To(ContainSubstring("enc-gp3-cluster-test"))
		})

		It("should detect encrypted StorageClass via parameters (Gap 11 C)", func() {
			// The secret alone proves nothing: CSI drivers also use it to mount
			// unencrypted volumes. The "encrypted" parameter does.
			sc := &storagev1.StorageClass{
				ObjectMeta:  metav1.ObjectMeta{Name: "enc-csi-cluster-test"},
				Provisioner: "csi.example.com",
				Parameters: map[string]string{
					"encrypted": "true",
					"csi.storage.k8s.io/node-stage-secret-name": "enc-secret",
				},
			}
			Expect(k8sClient.Create(ctx, sc)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, sc) }()

			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "sc-csi-positive-cluster"},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: cluster.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			var encCondition *metav1.Condition
			for i := range cluster.Status.Conditions {
				if cluster.Status.Conditions[i].Type == "EncryptedStorageAvailable" {
					encCondition = &cluster.Status.Conditions[i]
					break
				}
			}
			Expect(encCondition).NotTo(BeNil())
			Expect(encCondition.Status).To(Equal(metav1.ConditionTrue))
			Expect(encCondition.Reason).To(Equal("Found"))
		})

		It("should create kube-bench CronJob and update CIS benchmark status", func() {
			cluster := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "kube-bench-cluster"}}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: cluster.Name}})
			Expect(err).NotTo(HaveOccurred())

			cronJob := &batchv1.CronJob{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "kube-bench", Namespace: "cho-system"}, cronJob)).To(Succeed())
			Expect(cronJob.Spec.Schedule).To(Equal("0 4 * * 0"))

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Status.CISBenchmark).To(ContainSubstring("kube-bench"))
		})
	})

	Context("Phase 15.2 — Tetragon operator", func() {
		It("should include Tetragon in operator defs when version is set", func() {
			ops := &choristerv1alpha1.OperatorVersions{Tetragon: "v1.3.0"}
			defs := operatorDefs(ops)
			Expect(defs).To(HaveLen(1))
			Expect(defs[0].name).To(Equal("tetragon"))
			Expect(defs[0].namespace).To(Equal("cho-tetragon-system"))
		})
	})

	// -----------------------------------------------------------------------
	// Idempotency tests
	// -----------------------------------------------------------------------
	Context("Idempotency", func() {
		It("should produce same result when reconciled twice with operators and observability", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "idemp-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					Operators: &choristerv1alpha1.OperatorVersions{
						Kro:       "latest",
						Dragonfly: "latest",
					},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{
				Client:      k8sClient,
				Scheme:      k8sClient.Scheme(),
				AuditLogger: audit.NewNoopLogger(),
			}
			req := reconcile.Request{NamespacedName: types.NamespacedName{Name: cluster.Name}}

			// First reconcile
			_, err := reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			// Capture ResourceVersions of key child resources
			rvs := map[string]string{}

			// Operator Deployments
			for _, def := range []struct{ name, ns string }{
				{"kro-operator", "cho-kro-system"},
				{"dragonfly-operator", "cho-dragonfly-system"},
			} {
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: def.name, Namespace: def.ns}, deploy)).To(Succeed())
				rvs[def.ns+"/"+def.name] = deploy.ResourceVersion
			}

			// Monitoring Deployments
			for _, name := range []string{"loki", "grafana"} {
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, deploy)).To(Succeed())
				rvs["cho-monitoring/"+name] = deploy.ResourceVersion
			}

			// Monitoring Services
			for _, name := range []string{"loki", "grafana"} {
				svc := &corev1.Service{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, svc)).To(Succeed())
				rvs["cho-monitoring/svc-"+name] = svc.ResourceVersion
			}

			// Verify first reconcile result
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Status.Phase).To(Equal("Ready"))

			// Second reconcile
			_, err = reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			// Verify status still Ready
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: cluster.Name}, cluster)).To(Succeed())
			Expect(cluster.Status.Phase).To(Equal("Ready"))

			// Verify ResourceVersions unchanged — no resource churn
			for _, def := range []struct{ name, ns string }{
				{"kro-operator", "cho-kro-system"},
				{"dragonfly-operator", "cho-dragonfly-system"},
			} {
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: def.name, Namespace: def.ns}, deploy)).To(Succeed())
				Expect(deploy.ResourceVersion).To(Equal(rvs[def.ns+"/"+def.name]),
					"operator Deployment %s/%s should not be updated on second reconcile", def.ns, def.name)
			}

			for _, name := range []string{"loki", "grafana"} {
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, deploy)).To(Succeed())
				Expect(deploy.ResourceVersion).To(Equal(rvs["cho-monitoring/"+name]),
					"monitoring Deployment %s should not be updated on second reconcile", name)
			}

			for _, name := range []string{"loki", "grafana"} {
				svc := &corev1.Service{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: "cho-monitoring"}, svc)).To(Succeed())
				Expect(svc.ResourceVersion).To(Equal(rvs["cho-monitoring/svc-"+name]),
					"monitoring Service %s should not be updated on second reconcile", name)
			}
		})
	})

	Context("Phase 16.1 — cert-manager ClusterIssuer", func() {
		It("should create ClusterIssuer when cert-manager is configured", func() {
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "cert-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					Operators: &choristerv1alpha1.OperatorVersions{CertManager: "v1.16.0"},
				},
			}
			Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
			defer deleteCluster(cluster)

			reconciler := &ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewNoopLogger()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: cluster.Name}})
			Expect(err).NotTo(HaveOccurred())

			// Verify ClusterIssuer was created
			issuer := &unstructured.Unstructured{}
			issuer.SetGroupVersionKind(schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "ClusterIssuer"})
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "chorister-cluster-issuer"}, issuer)
			Expect(err).NotTo(HaveOccurred())
		})
	})
})
