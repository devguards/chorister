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
	"encoding/json"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("ChoQueue Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default", // TODO(user):Modify as needed
		}
		choqueue := &choristerv1alpha1.ChoQueue{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoQueue")
			err := k8sClient.Get(ctx, typeNamespacedName, choqueue)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoQueue{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					Spec: choristerv1alpha1.ChoQueueSpec{
						Application: "test-app",
						Domain:      "payments",
						Type:        "nats",
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &choristerv1alpha1.ChoQueue{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ChoQueue")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoQueueReconciler{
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
	// 1A.7 — ChoQueue lifecycle (envtest)
	// -----------------------------------------------------------------------

	Context("1A.7 — ChoQueue lifecycle", func() {
		It("should create credential Secret for NATS connection", func() {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "events", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert NATS connection Secret exists
			secret := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "payments--queue--events-credentials", Namespace: home,
			}, secret)).To(Succeed())
			Expect(secret.Data).To(HaveKey("host"))
			Expect(secret.Data).To(HaveKey("port"))
			Expect(secret.Data).To(HaveKey("uri"))

			By("putting its owner right: with another name there, nothing would wake chorister when the Secret changes")
			owners := slices.Clone(secret.OwnerReferences)
			Expect(owners).To(HaveLen(1))
			secret.OwnerReferences[0].Name = "renamed"
			Expect(k8sClient.Update(ctx, secret)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(queue)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)).To(Succeed())
			Expect(secret.OwnerReferences).To(Equal(owners))
			Expect(secret.Data).To(HaveKey("uri"))
		})

		It("should create StatefulSet for NATS", func() {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "events-sts", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					Size:        "medium",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert StatefulSet created
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "events-sts", Namespace: home,
			}, sts)).To(Succeed())
			Expect(sts.Spec.Template.Spec.Containers).To(HaveLen(1))
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal(natsImage))

			// Assert PVC-based storage (VolumeClaimTemplates, not EmptyDir)
			Expect(sts.Spec.VolumeClaimTemplates).To(HaveLen(1))
			Expect(sts.Spec.VolumeClaimTemplates[0].Name).To(Equal("data"))
			Expect(sts.Spec.VolumeClaimTemplates[0].Spec.AccessModes).To(ContainElement(corev1.ReadWriteOnce))
			storageReq := sts.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests[corev1.ResourceStorage]
			Expect(storageReq.String()).To(Equal("1Gi"))

			// Assert headless Service created
			svc := &corev1.Service{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "events-sts-headless", Namespace: home,
			}, svc)).To(Succeed())
			Expect(svc.Spec.ClusterIP).To(Equal("None"))

			// Assert client Service created
			clientSvc := &corev1.Service{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "events-sts", Namespace: home,
			}, clientSvc)).To(Succeed())
		})

		It("should use custom storageSize for PVC", func() {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "events-pvc-size", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					StorageSize: "10Gi",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: queue.Name, Namespace: queue.Namespace,
			}, sts)).To(Succeed())
			Expect(sts.Spec.VolumeClaimTemplates).To(HaveLen(1))
			storageReq := sts.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests[corev1.ResourceStorage]
			Expect(storageReq.String()).To(Equal("10Gi"))
		})

		queue := &choristerv1alpha1.ChoQueue{Spec: choristerv1alpha1.ChoQueueSpec{Application: "myapp", Domain: "payments", Type: "nats"}}
		limited := queue.DeepCopy()
		limited.Spec.StorageSize = "2Gi"
		cache := &choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Application: "myapp", Domain: "payments", Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}}
		DescribeTable("says which size it can't read, and leaves what runs alone", func(obj client.Object, setSize func(string), field string, reconciler func() reconcile.Reconciler) {
			r := reconciler()
			obj.SetName("bad-size")
			obj.SetNamespace(homeOf("myapp", "payments"))
			run := func() {
				GinkgoHelper()
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			}
			setSize("2Gi")
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { // The reconciler takes its finalizer away.
				Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Delete(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "bad-size", Namespace: obj.GetNamespace()}})).To(Succeed())
			})
			run()
			for bad, problem := range map[string]string{"ten": `"ten" can't be read, write it like "5Gi"`,
				"1Gi\n}\nauthorization {": `"1Gi\n}\nauthorization {" can't be read, write it like "5Gi"`,
				"-1Gi":                    `"-1Gi" isn't more than zero`} {
				setSize(bad)
				Expect(k8sClient.Update(ctx, obj)).To(Succeed())
				run()
				ready := meta.FindStatusCondition(*lifecycleOf(obj).conditions, "Ready")
				Expect(ready.Reason).To(Equal("InvalidSize"))
				Expect(ready.Message).To(Equal("Nothing was changed, because spec." + field + " " + problem))
				Expect(*lifecycleOf(obj).ready).To(BeFalse())
				sts := &appsv1.StatefulSet{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), sts)).To(Succeed())
				Expect(sts.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests.Storage().String()).To(Equal("2Gi"))
			}
		},
			Entry("of a queue", queue, func(size string) { queue.Spec.StorageSize = size }, "storageSize",
				func() reconcile.Reconciler { return &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} }),
			Entry("of the memory of a queue", limited, func(size string) { limited.Spec.JetStream = &choristerv1alpha1.JetStreamConfig{MaxBytes: size} }, "jetStream.maxBytes",
				func() reconcile.Reconciler { return &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} }),
			Entry("of a cache", cache, func(size string) { cache.Spec.Persistence.Size = size }, "persistence.size",
				func() reconcile.Reconciler { return &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()} }),
		)

		// By itself, NATS lets streams in memory grow to three quarters of what the machine has. It takes that of
		// GOMEMLIMIT instead, if there is one.
		DescribeTable("tells NATS how much memory its pod has", func(size, resources, maxBytes, goLimit, maxStore string) {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "limited-", Namespace: home},
				Spec:       choristerv1alpha1.ChoQueueSpec{Application: "myapp", Domain: "payments", Type: "nats", Size: size},
			}
			if resources != "" {
				queue.Spec.Resources = &corev1.ResourceRequirements{}
				Expect(json.Unmarshal([]byte(resources), queue.Spec.Resources)).To(Succeed())
			}
			if maxBytes != "" {
				queue.Spec.JetStream = &choristerv1alpha1.JetStreamConfig{MaxBytes: maxBytes}
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, queue) })
			_, err := (&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx,
				reconcile.Request{NamespacedName: client.ObjectKeyFromObject(queue)})
			Expect(err).NotTo(HaveOccurred())
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), sts)).To(Succeed())
			env := sts.Spec.Template.Spec.Containers[0].Env
			if goLimit == "" {
				Expect(env).To(BeEmpty())
			} else {
				Expect(env).To(HaveExactElements(corev1.EnvVar{Name: "GOMEMLIMIT", Value: goLimit}))
			}
			if maxBytes != "" {
				cm := &corev1.ConfigMap{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: home, Name: queue.Name + "-js-config"}, cm)).To(Succeed())
				Expect(cm.Data["jetstream.conf"]).To(ContainSubstring("max_mem_store: " + maxStore + "\n"))
			}
		},
			Entry("small", "small", "", "", "214748364", ""),
			Entry("large", "large", "", "", "1717986916", ""),
			Entry("resources", "small", `{"limits": {"memory": "10Gi"}}`, "", "8589934592", ""),
			Entry("streams that fit", "medium", "", "256Mi", "858993456", "268435456"),
			Entry("streams that don't", "small", "", "512Mi", "214748364", "161061273"),
			Entry("no limit", "", `{"requests": {"memory": "1Gi"}}`, "", "", ""),
			Entry("no limit, with a maximum for streams", "", `{"requests": {"memory": "1Gi"}}`, "512Mi", "", "536870912"),
		)

		It("should create ConfigMap when JetStream config is specified", func() {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "events-js-config", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					Size:        "medium",
					JetStream: &choristerv1alpha1.JetStreamConfig{
						MaxBytes:  "512Mi",
						Retention: "interest",
					},
				},
			}
			// Somebody put a ConfigMap with the right content there first.
			content, err := buildJetStreamConfig(queue)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "events-js-config-js-config", Namespace: home},
				Data: map[string]string{"jetstream.conf": content}})).To(Succeed())
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert ConfigMap created for JetStream config
			cm := &corev1.ConfigMap{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "events-js-config-js-config", Namespace: home,
			}, cm)).To(Succeed())
			Expect(cm.Data).To(HaveLen(1))
			Expect(cm.Data).To(HaveKey("jetstream.conf"))
			Expect(metav1.IsControlledBy(cm, queue)).To(BeTrue())
			Expect(cm.Data["jetstream.conf"]).To(ContainSubstring("max_mem_store: 536870912\n"))

			// Assert StatefulSet has config volume mount
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: queue.Name, Namespace: queue.Namespace,
			}, sts)).To(Succeed())
			container := sts.Spec.Template.Spec.Containers[0]
			Expect(container.Args).To(ContainElement("-c"))
			Expect(container.Args).To(ContainElement("/etc/nats/jetstream.conf"))
			Expect(container.VolumeMounts).To(HaveLen(2)) // data + js-config
			Expect(container.Args).NotTo(ContainElement("-sd"), "the file has the directory, and NATS refuses it twice")

			// NATS reads the file only when it starts, so another content must be another pod.
			before := sts.Spec.Template
			template := func() corev1.PodTemplateSpec {
				GinkgoHelper()
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(queue)})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sts), sts)).To(Succeed())
				return sts.Spec.Template
			}
			Expect(template()).To(Equal(before), "nothing changed, so nothing restarts")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), queue)).To(Succeed())
			queue.Spec.JetStream.MaxBytes = "1Gi"
			Expect(k8sClient.Update(ctx, queue)).To(Succeed())
			Expect(template()).NotTo(Equal(before))
		})

		It("should update status after reconciliation", func() {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "events-status", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Re-fetch and check status
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, queue)).To(Succeed())
			Expect(queue.Status.Ready).To(BeFalse(), "no pod runs yet")

			workload := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), workload)).To(Succeed())
			workload.Status = appsv1.StatefulSetStatus{ObservedGeneration: workload.Generation, Replicas: 1, ReadyReplicas: 1}
			Expect(k8sClient.Status().Update(ctx, workload)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(queue)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(queue), queue)).To(Succeed())
			Expect(queue.Status.Ready).To(BeTrue())
			Expect(queue.Status.Lifecycle).To(Equal("Active"))
			Expect(queue.Status.CredentialsSecretRef).To(Equal("payments--queue--events-status-credentials"))
		})
	})

	// -----------------------------------------------------------------------
	// Gap 3 — 30-day retention lower-bound negative test
	// -----------------------------------------------------------------------
	Context("Gap 3 — Archive retention lower bound", func() {
		It("should NOT transition to Deletable before retention period expires", func() {
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "retention-test-queue", Namespace: "default"},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() {
				_ = k8sClient.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, queue)
				queue.Finalizers = nil
				_ = k8sClient.Update(ctx, queue)
				_ = k8sClient.Delete(ctx, queue)
			}()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}

			// First reconcile: adds finalizer
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Re-fetch to get latest resourceVersion after reconcile
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, queue)).To(Succeed())

			// Set lifecycle=Archived with deletableAfter 29 days in the future
			now := metav1.Now()
			deletableAfter := metav1.NewTime(now.Add(29 * 24 * time.Hour))
			queue.Status.Lifecycle = "Archived"
			queue.Status.ArchivedAt = &now
			queue.Status.DeletableAfter = &deletableAfter
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())

			// Reconcile: should NOT transition to Deletable (retention not expired)
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify lifecycle is still Archived
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, queue)).To(Succeed())
			Expect(queue.Status.Lifecycle).To(Equal("Archived"))
			Expect(queue.Status.Ready).To(BeFalse())
		})
	})

	// -----------------------------------------------------------------------
	// Gap 2 — Revision filtering on ChoQueue controller
	// -----------------------------------------------------------------------
	Context("Gap 2 — Controller revision filtering", func() {
		It("should skip ChoQueue in non-matching-revision namespace", func() {
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "queue-rev-mismatch",
					Labels: map[string]string{LabelRevision: "2-0"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "queue-rev-mismatch"}, ns)).To(Succeed())
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			ns.Labels[LabelRevision] = "2-0"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-skip-queue", Namespace: "queue-rev-mismatch"},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, queue))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Should have skipped — no StatefulSet created
			sts := &appsv1.StatefulSet{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, sts)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "expected no StatefulSet when revision mismatches")
		})
	})

	// -----------------------------------------------------------------------
	// Gap 16 — Streaming queue variant routing
	// -----------------------------------------------------------------------
	Context("Gap 16 — Streaming queue variant", func() {
		It("should not create NATS StatefulSet for streaming variant", func() {
			home := homeOf("myapp", "analytics")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "stream-events", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "analytics",
					Type:        "streaming",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			// Expect an error because Strimzi/AutoMQ CRDs are not installed
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("streaming queue variant not supported"))

			// Assert no NATS StatefulSet was created
			sts := &appsv1.StatefulSet{}
			stsErr := k8sClient.Get(ctx, types.NamespacedName{
				Name: "stream-events", Namespace: home,
			}, sts)
			Expect(errors.IsNotFound(stsErr)).To(BeTrue(),
				"streaming variant should not create a NATS StatefulSet")

			// Assert no NATS headless Service was created
			svc := &corev1.Service{}
			svcErr := k8sClient.Get(ctx, types.NamespacedName{
				Name: "stream-events-headless", Namespace: home,
			}, svc)
			Expect(errors.IsNotFound(svcErr)).To(BeTrue(),
				"streaming variant should not create a NATS headless Service")

			// Verify condition is set explaining that chorister can't do it
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace}, queue)).To(Succeed())
			var found bool
			for _, c := range queue.Status.Conditions {
				if c.Reason == reasonNotEnforced {
					found = true
					break
				}
			}
			Expect(found).To(BeTrue(), "expected a NotEnforced condition")
		})

		It("should still create NATS StatefulSet for nats variant (regression guard)", func() {
			home := homeOf("myapp", "payments")
			queue := &choristerv1alpha1.ChoQueue{
				ObjectMeta: metav1.ObjectMeta{Name: "nats-regression-queue", Namespace: home},
				Spec: choristerv1alpha1.ChoQueueSpec{
					Application: "myapp",
					Domain:      "payments",
					Type:        "nats",
					Size:        "small",
				},
			}
			Expect(k8sClient.Create(ctx, queue)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, queue) }()

			reconciler := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: queue.Name, Namespace: queue.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: queue.Name, Namespace: queue.Namespace,
			}, sts)).To(Succeed())
			Expect(sts.Spec.Template.Spec.Containers[0].Image).To(Equal(natsImage))
		})
	})
})
