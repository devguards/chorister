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
	"reflect"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

var _ = Describe("ChoDatabase Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default", // TODO(user):Modify as needed
		}
		chodatabase := &choristerv1alpha1.ChoDatabase{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoDatabase")
			err := k8sClient.Get(ctx, typeNamespacedName, chodatabase)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoDatabase{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					Spec: choristerv1alpha1.ChoDatabaseSpec{
						Application: "test-app",
						Domain:      "payments",
						Engine:      "postgres",
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &choristerv1alpha1.ChoDatabase{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ChoDatabase")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("takes no domain that would change the address in the Secret", func() {
			Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "ledger", Namespace: "default"},
				Spec:       choristerv1alpha1.ChoDatabaseSpec{Application: "myapp", Domain: "pay:x@evil.example.com/", Engine: "postgres"},
			})).To(MatchError(ContainSubstring("spec.domain")))
		})

		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoDatabaseReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())
			// TODO(user): Add more specific assertions depending on your controller's reconciliation logic.
			// Example: If you expect a certain status condition after reconciliation, verify it here.
		})
	})

	// -----------------------------------------------------------------------
	// 1A.6 — ChoDatabase lifecycle (envtest, skip SGCluster assertions)
	// -----------------------------------------------------------------------

	Context("1A.6 — ChoDatabase lifecycle", func() {
		It("should create credential Secret with expected keys", func() {
			home := homeOf("myapp", "payments")
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "main-db", Namespace: home},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, db) }()

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert credential Secret with host/port/username/password/uri keys
			secretName := "payments--database--main-db-credentials"
			secret := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: secretName, Namespace: home}, secret)).To(Succeed())
			for _, key := range []string{"host", "port", "database", "username", "password", "uri"} {
				Expect(secret.Data).To(HaveKey(key))
			}
		})

		It("should use 2+ instances for ha=true", func() {
			home := homeOf("myapp", "payments")
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "ha-db", Namespace: home},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "medium",
					HA:          true,
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, db) }()

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert compiled output has >= 2 instances
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(db.Status.Instances).To(BeNumerically(">=", int32(2)))
		})

		It("should use 1 instance for ha=false", func() {
			home := homeOf("myapp", "payments")
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "single-db", Namespace: home},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
					HA:          false,
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, db) }()

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(db.Status.Instances).To(Equal(int32(1)))
		})

		It("should NOT transition to Deletable before retention period expires", func() {
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "retention-test-db", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)
				db.Finalizers = nil
				_ = k8sClient.Update(ctx, db)
				_ = k8sClient.Delete(ctx, db)
			}()

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}

			// First reconcile: adds finalizer
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Re-fetch to get latest resourceVersion after reconcile
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())

			// Set lifecycle=Archived with deletableAfter 29 days in the future
			now := metav1.Now()
			deletableAfter := metav1.NewTime(now.Add(29 * 24 * time.Hour))
			db.Status.Lifecycle = "Archived"
			db.Status.ArchivedAt = &now
			db.Status.DeletableAfter = &deletableAfter
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())

			// Reconcile: should NOT transition to Deletable (retention not expired)
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify lifecycle is still Archived
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(db.Status.Lifecycle).To(Equal("Archived"))
			Expect(db.Status.Ready).To(BeFalse())
		})

		It("should archive on deletion instead of removing (production)", func() {
			// Create a ChoDatabase in the default namespace (non-sandbox)
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "archive-test-db", Namespace: "default"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			defer func() {
				// Clean up: remove finalizer if present, then delete
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)
				db.Finalizers = nil
				_ = k8sClient.Update(ctx, db)
				_ = k8sClient.Delete(ctx, db)
			}()

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}

			// First reconcile: adds finalizer
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify finalizer was added
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(db.Finalizers).To(ContainElement("chorister.dev/database-archive"))

			// Simulate promotion-driven archival: set lifecycle=Archived
			now := metav1.Now()
			deletableAfter := metav1.NewTime(now.Add(-1 * time.Hour)) // already past retention
			db.Status.Lifecycle = "Archived"
			db.Status.ArchivedAt = &now
			db.Status.DeletableAfter = &deletableAfter
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())

			// Reconcile: should transition from Archived to Deletable (past retention)
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify lifecycle transitioned to Deletable
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(db.Status.Lifecycle).To(Equal("Deletable"))
			Expect(db.Status.Ready).To(BeFalse())
		})
	})

	// -----------------------------------------------------------------------
	// Gap 2 — Revision filtering on ChoDatabase controller
	// -----------------------------------------------------------------------
	Context("Gap 2 — Controller revision filtering", func() {
		It("should reconcile ChoDatabase in matching-revision namespace", func() {
			home := homeOf("db-rev-match", "payments")
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: home}, ns)).To(Succeed())
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			ns.Labels[LabelRevision] = "1-0"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-match-db", Namespace: home},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "db-rev-match",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, db))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, db) }()

			reconciler := &ChoDatabaseReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Should have reconciled (credential Secret created)
			secret := &corev1.Secret{}
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name:      "payments--database--rev-match-db-credentials",
				Namespace: home,
			}, secret)
			Expect(err).NotTo(HaveOccurred())
		})

		It("should skip ChoDatabase in non-matching-revision namespace", func() {
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "db-rev-mismatch",
					Labels: map[string]string{LabelRevision: "2-0"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "db-rev-mismatch"}, ns)).To(Succeed())
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			ns.Labels[LabelRevision] = "2-0"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-skip-db", Namespace: "db-rev-mismatch"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, db))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, db) }()

			reconciler := &ChoDatabaseReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Should have skipped — no credential Secret created
			secret := &corev1.Secret{}
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name:      "payments--database--rev-skip-db-credentials",
				Namespace: "db-rev-mismatch",
			}, secret)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "expected no Secret when revision mismatches")
		})
	})

	// -----------------------------------------------------------------------
	// D.1 — StackGres SGCluster construction
	// -----------------------------------------------------------------------
	Context("D.1 — SGCluster construction", func() {
		It("should build SGCluster with correct HA settings", func() {
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "myapp-payments"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "medium",
					HA:          true,
				},
			}
			sgCluster := buildSGCluster(db, "payments-main", "payments-main", 2, "")

			Expect(sgCluster.GetKind()).To(Equal("SGCluster"))
			Expect(sgCluster.GetName()).To(Equal("payments-main"))
			Expect(sgCluster.GetNamespace()).To(Equal("myapp-payments"))

			spec, ok := sgCluster.Object["spec"].(map[string]any)
			Expect(ok).To(BeTrue())
			Expect(spec["instances"]).To(Equal(int64(2)))

			postgres := spec["postgres"].(map[string]any)
			Expect(postgres["version"]).To(Equal("16"))

			pods := spec["pods"].(map[string]any)
			pv := pods["persistentVolume"].(map[string]any)
			Expect(pv["size"]).To(Equal("50Gi"))

			nonProd := spec["nonProductionOptions"].(map[string]any)
			Expect(nonProd["disableClusterPodAntiAffinity"]).To(BeFalse())
		})

		It("should build SGCluster with single instance for non-HA", func() {
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "myapp-dev"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "dev",
					Engine:      "postgres",
					Size:        "small",
					HA:          false,
				},
			}
			sgCluster := buildSGCluster(db, "dev-test", "dev-test", 1, "")

			spec := sgCluster.Object["spec"].(map[string]any)
			Expect(spec["instances"]).To(Equal(int64(1)))

			pods := spec["pods"].(map[string]any)
			pv := pods["persistentVolume"].(map[string]any)
			Expect(pv["size"]).To(Equal("10Gi"))

			nonProd := spec["nonProductionOptions"].(map[string]any)
			Expect(nonProd["disableClusterPodAntiAffinity"]).To(BeTrue())
		})

		It("names nothing that nobody makes, because StackGres would start nothing", func() {
			db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "ns"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "app", Domain: "data", Engine: "postgres"}}
			Expect(buildSGCluster(db, "data-main", "data-main", 1, "").Object["spec"]).NotTo(HaveKey("configurations"))
		})

		It("should map sizing tiers to resources", func() {
			Expect(validation.DatabaseVolume("small")).To(Equal("10Gi"))
			Expect(validation.DatabaseVolume("medium")).To(Equal("50Gi"))
			Expect(validation.DatabaseVolume("large")).To(Equal("200Gi"))
			Expect(validation.DatabaseVolume("unknown")).To(Equal("10Gi"))

			cpu, mem := dbProfileResources("small")
			Expect(cpu).To(Equal("1"))
			Expect(mem).To(Equal("2Gi"))

			cpu, mem = dbProfileResources("large")
			Expect(cpu).To(Equal("4"))
			Expect(mem).To(Equal("8Gi"))
		})

		It("should set storageClass on SGCluster when encrypted StorageClass is provided", func() {
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "enc-db", Namespace: "ns"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "data",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			sgCluster := buildSGCluster(db, "data-enc-db", "data-enc-db", 1, "encrypted-gp3")

			spec := sgCluster.Object["spec"].(map[string]any)
			pods := spec["pods"].(map[string]any)
			pv := pods["persistentVolume"].(map[string]any)
			Expect(pv["storageClass"]).To(Equal("encrypted-gp3"))
		})

		It("should omit storageClass on SGCluster when no encrypted StorageClass is found", func() {
			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "noenc-db", Namespace: "ns"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "data",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			sgCluster := buildSGCluster(db, "data-noenc-db", "data-noenc-db", 1, "")

			spec := sgCluster.Object["spec"].(map[string]any)
			pods := spec["pods"].(map[string]any)
			pv := pods["persistentVolume"].(map[string]any)
			_, hasStorageClass := pv["storageClass"]
			Expect(hasStorageClass).To(BeFalse(), "storageClass should not be set when no encrypted SC is found")
		})
	})

	// -----------------------------------------------------------------------
	// Idempotency tests
	// -----------------------------------------------------------------------
	// -----------------------------------------------------------------------
	// Gap 07 — Deletion of a database
	// -----------------------------------------------------------------------
	Context("Gap 07 — Deletion of a database", func() {
		// deleted has what a reconciler with watched deletes. StackGres isn't installed here.
		var deleted []string
		watched := func() client.Client {
			GinkgoHelper()
			deleted = nil
			c, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			return interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.DeleteOption) error {
				deleted = append(deleted, o.GetObjectKind().GroupVersionKind().Kind+" "+o.GetName())
				return c.Delete(ctx, o, options...)
			}})
		}
		It("keeps a deleted database of production, and says why, until somebody gives up its data", func() {
			app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "lastword", Namespace: "default"},
				Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"a@x"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
					Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
						Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}}}}
			Expect(k8sClient.Create(ctx, app)).To(Succeed())
			claim := ownership.ForDomain(app, "pay")
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: claim.Labels,
				Annotations: map[string]string{ownership.Annotation: claim.Owner}}})).To(Succeed())
			reconciler := &ChoDatabaseReconciler{Client: watched(), Scheme: k8sClient.Scheme()}
			deletedDatabase := func(name string) (*choristerv1alpha1.ChoDatabase, reconcile.Request) {
				GinkgoHelper()
				db := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: claim.Namespace},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "lastword", Domain: "pay", Engine: "postgres", Size: "small"}}
				Expect(k8sClient.Create(ctx, db)).To(Succeed())
				req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)}
				_, err := reconciler.Reconcile(ctx, req) // It gets its finalizer.
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Delete(ctx, db)).To(Succeed())
				return db, req
			}

			By("one without data")
			db, req := deletedDatabase("empty")
			_, err := reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())
			Expect(errors.IsNotFound(k8sClient.Get(ctx, req.NamespacedName, db))).To(BeTrue())
			Expect(deleted).To(Equal([]string{"SGCluster pay-empty", "SGInstanceProfile pay-empty", "SGScript pay-empty", "SGObjectStorage pay-empty", "SGPostgresConfig pay-empty"}))

			By("one with data")
			deleted = nil
			Expect(k8sClient.Create(ctx, &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: claim.Namespace,
				Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}},
				Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}})).To(Succeed())
			db, req = deletedDatabase("main")
			for range 2 {
				result, err := reconciler.Reconcile(ctx, req)
				Expect(err).NotTo(HaveOccurred())
				Expect(result.RequeueAfter).NotTo(BeZero())
			}
			Expect(deleted).To(BeEmpty())
			Expect(k8sClient.Get(ctx, req.NamespacedName, db)).To(Succeed())
			ready := meta.FindStatusCondition(db.Status.Conditions, "Ready")
			Expect(ready.Reason).To(Equal("NoLastBackup"))
			Expect(ready.Message).To(ContainSubstring("choapplication lastword -n default chorister.dev/delete-without-backup=pay/main"))

			metav1.SetMetaDataAnnotation(&app.ObjectMeta, choristerv1alpha1.WithoutBackupAnnotation, "pay/main")
			metav1.SetMetaDataAnnotation(&app.ObjectMeta, edits.Annotation, edits.Encode(app, []edits.Edit{{User: "dana", What: edits.WithoutBackup + "pay/main", UIDs: []string{string(db.UID)}}}))
			Expect(k8sClient.Update(ctx, app)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())
			Expect(errors.IsNotFound(k8sClient.Get(ctx, req.NamespacedName, db))).To(BeTrue())
		})

		It("deletes the database of a sandbox at once", func() {
			// Create a sandbox namespace with the sandbox label
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "sandbox-snap-test",
					Labels: map[string]string{"chorister.dev/sandbox": "test"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())

			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "sandbox-snap-db", Namespace: "sandbox-snap-test"},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "dev",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())

			reconciler := &ChoDatabaseReconciler{Client: watched(), Scheme: k8sClient.Scheme()}
			req := reconcile.Request{NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace}}

			// First reconcile: adds finalizer
			_, err := reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			// Verify finalizer was added
			Expect(k8sClient.Get(ctx, req.NamespacedName, db)).To(Succeed())
			Expect(db.Finalizers).To(ContainElement("chorister.dev/database-archive"))

			// chorister didn't make this namespace, so without a record nothing under these names would count as its own.
			db.Status.StackGres = map[string]string{"SGInstanceProfile/dev-sandbox-snap-db": "1234"}
			Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())

			// Delete
			Expect(k8sClient.Delete(ctx, db)).To(Succeed())

			// Reconcile during deletion: a sandbox has no data to keep, so it removes finalizer immediately
			_, err = reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			Expect(deleted).To(Equal([]string{"SGCluster dev-sandbox-snap-db", "SGInstanceProfile dev-sandbox-snap-db", "SGScript dev-sandbox-snap-db", "SGObjectStorage dev-sandbox-snap-db", "SGPostgresConfig dev-sandbox-snap-db"}))

			// Object should be gone, without a requeue
			err = k8sClient.Get(ctx, req.NamespacedName, db)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})
	})

	// -----------------------------------------------------------------------
	// Not-found handling
	// -----------------------------------------------------------------------
	Context("Not-found handling", func() {
		It("should return nil when ChoDatabase does not exist", func() {
			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: "nonexistent-db", Namespace: "default"},
			})
			Expect(err).NotTo(HaveOccurred())
		})
	})

	// -----------------------------------------------------------------------
	// Gap 11 A — Encrypted StorageClass selection for database PVCs
	// -----------------------------------------------------------------------
	Context("Gap 11 A — Encrypted StorageClass selection", func() {
		It("should select encrypted StorageClass for SGCluster volumes", func() {
			home := homeOf("myapp", "billing")
			// Create an encrypted StorageClass
			sc := &storagev1.StorageClass{
				ObjectMeta:  metav1.ObjectMeta{Name: "enc-gp3-db-test"},
				Provisioner: "ebs.csi.aws.com",
				Parameters:  map[string]string{"encrypted": "true"},
			}
			Expect(k8sClient.Create(ctx, sc)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, sc) }()

			db := &choristerv1alpha1.ChoDatabase{
				ObjectMeta: metav1.ObjectMeta{Name: "enc-sc-db", Namespace: home},
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "billing",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, db)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, db) }()

			reconciler := &ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: db.Name, Namespace: db.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// There is no StackGres here to look at the SGCluster.
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: db.Name, Namespace: db.Namespace}, db)).To(Succeed())
			Expect(meta.FindStatusCondition(db.Status.Conditions, conditionDiskEncrypted)).
				To(HaveField("Message", ContainSubstring("enc-gp3-db-test")))
		})
	})

	// -----------------------------------------------------------------------
	// Gap 11 B — Negative regression: no encryption-disable field in CRD
	// -----------------------------------------------------------------------
	Context("Gap 11 B — No encryption-disable field in CRD", func() {
		It("should not have any encryption toggle field in ChoDatabaseSpec", func() {
			dbSpec := choristerv1alpha1.ChoDatabaseSpec{}
			t := reflect.TypeOf(dbSpec)
			for i := 0; i < t.NumField(); i++ {
				fieldName := t.Field(i).Name
				lower := strings.ToLower(fieldName)
				Expect(lower).NotTo(ContainSubstring("encrypt"),
					"ChoDatabaseSpec must not contain an encryption toggle field, found: %s", fieldName)
				Expect(lower).NotTo(ContainSubstring("storageclass"),
					"ChoDatabaseSpec must not contain a storageClass override field, found: %s", fieldName)
			}
		})

		It("should not have any encryption toggle field in ChoClusterSpec", func() {
			clusterSpec := choristerv1alpha1.ChoClusterSpec{}
			t := reflect.TypeOf(clusterSpec)
			for i := 0; i < t.NumField(); i++ {
				fieldName := t.Field(i).Name
				lower := strings.ToLower(fieldName)
				Expect(lower).NotTo(ContainSubstring("encrypt"),
					"ChoClusterSpec must not contain an encryption toggle field, found: %s", fieldName)
			}
		})
	})
})
