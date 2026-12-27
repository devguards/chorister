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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

var _ = Describe("ChoCompute Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default", // TODO(user):Modify as needed
		}
		chocompute := &choristerv1alpha1.ChoCompute{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ChoCompute")
			err := k8sClient.Get(ctx, typeNamespacedName, chocompute)
			if err != nil && errors.IsNotFound(err) {
				resource := &choristerv1alpha1.ChoCompute{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					Spec: choristerv1alpha1.ChoComputeSpec{
						Application: "test-app",
						Domain:      "test-domain",
						Image:       "nginx:latest",
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &choristerv1alpha1.ChoCompute{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ChoCompute")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ChoComputeReconciler{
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
	// 1A.5 — ChoCompute lifecycle (envtest)
	// -----------------------------------------------------------------------

	Context("1A.5 — ChoCompute lifecycle", func() {
		It("makes a Service that leads the collector to every pod, while there are metrics", func() {
			home := homeOf("myapp", "payments")
			compute := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "measured", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{Application: "myapp", Domain: "payments", Image: "nginx:latest", Metrics: &choristerv1alpha1.MetricsSpec{Port: 9090}}}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()
			key := types.NamespacedName{Name: "measured", Namespace: home}
			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			service, name := &corev1.Service{}, types.NamespacedName{Name: "measured--metrics", Namespace: home}
			Expect(k8sClient.Get(ctx, name, service)).To(Succeed())
			Expect(service.Spec.ClusterIP).To(Equal(corev1.ClusterIPNone))
			Expect(service.Spec.Selector).To(HaveKeyWithValue("app", "measured"))

			Expect(k8sClient.Get(ctx, key, compute)).To(Succeed())
			Expect(compute.Status.Altered).To(BeEmpty(), "nobody else changed the Service, Kubernetes only filled it in")
			compute.Spec.Metrics = nil
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(errors.IsNotFound(k8sClient.Get(ctx, name, service))).To(BeTrue())
		})

		It("should create Deployment and Service for long-running compute", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(2)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "api-server", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Variant:     "long-running",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert Deployment created
			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "api-server", Namespace: home}, deploy)).To(Succeed())
			Expect(*deploy.Spec.Replicas).To(Equal(int32(2)))
			Expect(deploy.Spec.Template.Spec.Containers[0].Image).To(Equal("nginx:latest"))
			Expect(deploy.Spec.Template.Spec.Containers[0].Ports[0].ContainerPort).To(Equal(int32(8080)))
			Expect(deploy.Labels).To(HaveKeyWithValue("chorister.dev/application", "myapp"))
			Expect(deploy.Labels).To(HaveKeyWithValue("chorister.dev/domain", "payments"))

			// Assert Service created
			svc := &corev1.Service{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "api-server", Namespace: home}, svc)).To(Succeed())
			Expect(svc.Spec.Ports[0].Port).To(Equal(int32(8080)))
			Expect(svc.Spec.Type).To(Equal(corev1.ServiceTypeClusterIP))
		})

		It("should reflect ready replicas in status", func() {
			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "status-test", Namespace: "default"},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// In envtest there is no kubelet, so readyReplicas will be 0
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, compute)).To(Succeed())
			Expect(compute.Status.Conditions).NotTo(BeEmpty())
		})

		It("should create Job for job variant", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(1)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "migrate-job", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "alpine:latest",
					Variant:     "job",
					Replicas:    &replicas,
					Command:     []string{"echo", "hello"},
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert Job created (not Deployment)
			job := &batchv1.Job{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "migrate-job", Namespace: home}, job)).To(Succeed())
			Expect(job.Spec.Template.Spec.Containers[0].Command).To(Equal([]string{"echo", "hello"}))

			// Assert no Deployment was created
			deploy := &appsv1.Deployment{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "migrate-job", Namespace: home}, deploy)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})

		It("should replace the Job when the ChoCompute was edited, after the old one has stopped", func() {
			home := homeOf("myapp", "payments")
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "edited-job", Namespace: home},
				Spec:       choristerv1alpha1.ChoComputeSpec{Application: "myapp", Domain: "payments", Image: "migrate:1", Variant: "job"},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			key := client.ObjectKeyFromObject(compute)
			defer func() { _ = k8sClient.Delete(ctx, compute) }()
			// settle returns the Job, and what Ready says if it isn't True.
			settle := func() (*batchv1.Job, string) {
				reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
				for range 3 {
					_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
					ExpectWithOffset(1, err).NotTo(HaveOccurred())
				}
				ExpectWithOffset(1, k8sClient.Get(ctx, key, compute)).To(Succeed())
				job := &batchv1.Job{}
				ExpectWithOffset(1, k8sClient.Get(ctx, key, job)).To(Succeed())
				ready := meta.FindStatusCondition(compute.Status.Conditions, "Ready")
				ExpectWithOffset(1, ready.ObservedGeneration).To(Equal(compute.Generation))
				if compute.Status.Ready {
					return job, ""
				}
				return job, ready.Message
			}
			first, _ := settle()
			first.Status.Succeeded = 1
			Expect(k8sClient.Status().Update(ctx, first)).To(Succeed())

			By("not running it again for something else")
			compute.Spec.Port = ptr.To(int32(8080))
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			job, problem := settle()
			Expect(job.UID).To(Equal(first.UID))
			Expect(problem).To(BeEmpty())

			compute.Spec.Env = []corev1.EnvVar{{Name: "A", Value: "b"}}
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			job, problem = settle()
			Expect(job.UID).To(Equal(first.UID), "its pods may still run")
			Expect(job.DeletionTimestamp).NotTo(BeNil())
			Expect(problem).To(Equal("Doesn't run: the Job of the version before is stopping"), "a promotion must not take it for the new one")

			By("letting Kubernetes finish, which nobody does in envtest")
			job.Finalizers = nil
			Expect(k8sClient.Update(ctx, job)).To(Succeed())
			job, problem = settle()
			Expect(job.UID).NotTo(Equal(first.UID))
			Expect(job.DeletionTimestamp).To(BeNil())
			Expect(job.Spec.Template.Spec.Containers[0].Env).To(HaveLen(1))
			Expect(problem).To(Equal("Doesn't run: 0 of 1 pods of this version are ready"))

			By("leaving a Job alone that somebody else made")
			job.Finalizers = nil
			Expect(k8sClient.Update(ctx, job)).To(Succeed())
			Expect(k8sClient.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
			others := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: job.Name, Namespace: job.Namespace}, Spec: batchv1.JobSpec{Template: job.Spec.Template}}
			others.Spec.Template.Labels = nil
			Expect(k8sClient.Create(ctx, others)).To(Succeed())
			mine, problem := settle()
			Expect(mine.UID).To(Equal(others.UID))
			Expect(mine.OwnerReferences).To(BeEmpty())
			Expect(mine.DeletionTimestamp).To(BeNil())
			Expect(problem).To(ContainSubstring("chorister didn't make"))
			Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
		})

		It("should create CronJob for cronjob variant", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(1)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "cleanup-cron", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "alpine:latest",
					Variant:     "cronjob",
					Schedule:    "0 2 * * *",
					Replicas:    &replicas,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			cronJob := &batchv1.CronJob{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "cleanup-cron", Namespace: home}, cronJob)).To(Succeed())
			Expect(cronJob.Spec.Schedule).To(Equal("0 2 * * *"))
		})

		It("should create HPA when autoscaling is specified", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(2)
			port := int32(8080)
			targetCPU := int32(80)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "api-hpa", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
					Autoscaling: &choristerv1alpha1.AutoscalingSpec{
						MinReplicas:      2,
						MaxReplicas:      10,
						TargetCPUPercent: &targetCPU,
					},
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			hpaList := &autoscalingv2.HorizontalPodAutoscalerList{}
			Expect(k8sClient.List(ctx, hpaList, client.InNamespace(home))).To(Succeed())
			found := false
			for _, hpa := range hpaList.Items {
				if hpa.Name == "api-hpa-hpa" {
					found = true
					Expect(hpa.Spec.MaxReplicas).To(Equal(int32(10)))
					Expect(*hpa.Spec.MinReplicas).To(Equal(int32(2)))
					Expect(hpa.Spec.ScaleTargetRef.Name).To(Equal("api-hpa"))
				}
			}
			Expect(found).To(BeTrue(), "HPA not found")
		})

		It("lets the autoscaler decide how many pods run", func() {
			home := homeOf("myapp", "payments")
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "scaled", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp", Domain: "payments", Image: "nginx:latest", Replicas: ptr.To(int32(3)),
				},
			}
			key := client.ObjectKeyFromObject(compute)
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()
			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			reconcileNow := func() *appsv1.Deployment {
				GinkgoHelper()
				_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(err).NotTo(HaveOccurred())
				deploy := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, key, deploy)).To(Succeed())
				return deploy
			}
			setAutoscaling := func(as *choristerv1alpha1.AutoscalingSpec) {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, key, compute)).To(Succeed())
				compute.Spec.Autoscaling = as
				Expect(k8sClient.Update(ctx, compute)).To(Succeed())
			}
			hpa, pdb := &autoscalingv2.HorizontalPodAutoscaler{}, &policyv1.PodDisruptionBudget{}
			hpaKey := types.NamespacedName{Name: "scaled-hpa", Namespace: home}
			pdbKey := types.NamespacedName{Name: "scaled-pdb", Namespace: home}

			reconcileNow()
			Expect(k8sClient.Get(ctx, pdbKey, pdb)).To(Succeed())

			By("keeping the number that the autoscaler set")
			setAutoscaling(&choristerv1alpha1.AutoscalingSpec{MinReplicas: 1, MaxReplicas: 9, TargetCPUPercent: ptr.To(int32(50))})
			deploy := reconcileNow()
			deploy.Spec.Replicas = ptr.To(int32(7)) // as the autoscaler does
			Expect(k8sClient.Update(ctx, deploy)).To(Succeed())
			Expect(*reconcileNow().Spec.Replicas).To(Equal(int32(7)))
			Expect(errors.IsNotFound(k8sClient.Get(ctx, pdbKey, pdb))).To(BeTrue(), "with one pod allowed, two may not be demanded")

			By("starting from replicas when nothing runs, which an autoscaler wouldn't change")
			deploy = reconcileNow()
			deploy.Spec.Replicas = ptr.To(int32(0))
			Expect(k8sClient.Update(ctx, deploy)).To(Succeed())
			Expect(*reconcileNow().Spec.Replicas).To(Equal(int32(3)))

			By("going back to replicas without an autoscaler")
			Expect(k8sClient.Get(ctx, hpaKey, hpa)).To(Succeed())
			deploy = reconcileNow()
			deploy.Spec.Replicas = ptr.To(int32(7))
			Expect(k8sClient.Update(ctx, deploy)).To(Succeed())
			setAutoscaling(nil)
			Expect(*reconcileNow().Spec.Replicas).To(Equal(int32(3)))
			Expect(errors.IsNotFound(k8sClient.Get(ctx, hpaKey, hpa))).To(BeTrue())
		})

		It("should create PDB when replicas > 1", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(3)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "api-pdb", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			pdbList := &policyv1.PodDisruptionBudgetList{}
			Expect(k8sClient.List(ctx, pdbList, client.InNamespace(home))).To(Succeed())
			found := false
			for _, pdb := range pdbList.Items {
				if pdb.Name == "api-pdb-pdb" {
					found = true
					Expect(pdb.Spec.MinAvailable.IntValue()).To(Equal(2))
				}
			}
			Expect(found).To(BeTrue(), "PDB not found")
		})

		It("should update Deployment when image changes", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "img-update", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:1.0",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Change image
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, compute)).To(Succeed())
			compute.Spec.Image = "nginx:2.0"
			Expect(k8sClient.Update(ctx, compute)).To(Succeed())

			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, deploy)).To(Succeed())
			Expect(deploy.Spec.Template.Spec.Containers[0].Image).To(Equal("nginx:2.0"))
		})

		It("should create Deployment with GPU limits for gpu variant", func() {
			home := homeOf("ml-pipeline", "training")
			replicas := int32(1)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "gpu-worker", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "ml-pipeline",
					Domain:      "training",
					Image:       "nvidia/cuda:12.0-base",
					Variant:     "gpu",
					Replicas:    &replicas,
					GPU:         &choristerv1alpha1.GPUSpec{Type: "nvidia.com/gpu", Count: 2},
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert Deployment created
			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "gpu-worker", Namespace: home}, deploy)).To(Succeed())
			Expect(deploy.Spec.Template.Spec.Containers[0].Image).To(Equal("nvidia/cuda:12.0-base"))

			// Assert GPU resource limit
			gpuLimit := deploy.Spec.Template.Spec.Containers[0].Resources.Limits[corev1.ResourceName("nvidia.com/gpu")]
			Expect(gpuLimit.Value()).To(Equal(int64(2)))

			// Assert no Job was created (GPU variant uses Deployment, not Job)
			job := &batchv1.Job{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "gpu-worker", Namespace: home}, job)
			Expect(errors.IsNotFound(err)).To(BeTrue())
		})

		It("should default GPU type to nvidia.com/gpu when type is omitted", func() {
			home := homeOf("ml-pipeline", "inference")
			replicas := int32(1)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "gpu-default-type", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "ml-pipeline",
					Domain:      "inference",
					Image:       "nvidia/cuda:12.0-base",
					Variant:     "gpu",
					Replicas:    &replicas,
					GPU:         &choristerv1alpha1.GPUSpec{Count: 1},
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "gpu-default-type", Namespace: home}, deploy)).To(Succeed())

			// Assert nvidia.com/gpu is used as the default resource name
			limits := deploy.Spec.Template.Spec.Containers[0].Resources.Limits
			gpuLimit, exists := limits[corev1.ResourceName("nvidia.com/gpu")]
			Expect(exists).To(BeTrue(), "nvidia.com/gpu limit should be present")
			Expect(gpuLimit.Value()).To(Equal(int64(1)))
		})

		It("should clean up Deployment and Service on deletion", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "cleanup-test", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify resources exist
			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, deploy)).To(Succeed())

			// Delete ChoCompute — owner refs handle cleanup
			Expect(k8sClient.Delete(ctx, compute)).To(Succeed())
		})
	})

	// -----------------------------------------------------------------------
	// Phase 19.1 — Controller revision labeling
	// -----------------------------------------------------------------------

	Context("Phase 19.1 — Controller revision labeling", func() {
		It("should reconcile resources in matching-revision namespace", func() {
			// Create a namespace with revision label "1-0"
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "rev-match-test-payments",
					Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/rev-match-test"},
					Labels:      map[string]string{LabelRevision: "1-0"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
			// Ensure label is set even if namespace pre-existed
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "rev-match-test-payments"}, ns)).To(Succeed())
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			ns.Labels[LabelRevision] = "1-0"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-match-compute", Namespace: "rev-match-test-payments"},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "rev-match-test",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, compute))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			// Reconcile with matching revision "1-0"
			reconciler := &ChoComputeReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert Deployment was created (reconciliation proceeded)
			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, deploy)).To(Succeed())
		})

		It("should skip resources in non-matching-revision namespace", func() {
			// Create a namespace with revision label "2-0"
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "rev-mismatch-test",
					Labels: map[string]string{LabelRevision: "2-0"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
			// Ensure label is set even if namespace pre-existed
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "rev-mismatch-test"}, ns)).To(Succeed())
			if ns.Labels == nil {
				ns.Labels = map[string]string{}
			}
			ns.Labels[LabelRevision] = "2-0"
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-mismatch-compute", Namespace: "rev-mismatch-test"},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, compute))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			// Reconcile with revision "1-0" (does not match namespace "2-0")
			reconciler := &ChoComputeReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert Deployment was NOT created (reconciliation was skipped)
			deploy := &appsv1.Deployment{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, deploy)
			Expect(errors.IsNotFound(err)).To(BeTrue(), "expected no Deployment when revision mismatches")
		})

		It("should reconcile unlabeled namespace when controller is stable revision", func() {
			// Create a ChoCluster with stable revision "1-0"
			cluster := &choristerv1alpha1.ChoCluster{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-stable-cluster"},
				Spec: choristerv1alpha1.ChoClusterSpec{
					ControllerRevision: "1-0",
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, cluster))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, cluster) }()

			// Create a namespace without revision label
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "rev-unlabeled-test-payments",
					Annotations: map[string]string{ownership.Annotation: "ChoApplication/default/rev-unlabeled-test"},
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, ns))).To(Succeed())
			// Ensure no revision label
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "rev-unlabeled-test-payments"}, ns)).To(Succeed())
			delete(ns.Labels, LabelRevision)
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())

			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-unlabeled-compute", Namespace: "rev-unlabeled-test-payments"},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "rev-unlabeled-test",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, compute))).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			// Reconcile with revision "1-0" matching ChoCluster stable
			reconciler := &ChoComputeReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "1-0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert Deployment was created (controller is stable)
			deploy := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, deploy)).To(Succeed())
		})
	})

	// -----------------------------------------------------------------------
	// Phase 19.3 — Compilation stability tracking
	// -----------------------------------------------------------------------

	Context("Phase 19.3 — Compilation stability tracking", func() {
		It("should set compiledWithRevision in status", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-tracking-compute", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "v1.2.3",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert compiledWithRevision is set
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, compute)).To(Succeed())
			Expect(compute.Status.CompiledWithRevision).To(Equal("v1.2.3"))
		})

		It("should show compilation drift when revision changes", func() {
			home := homeOf("myapp", "payments")
			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "rev-drift-compute", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "nginx:latest",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			// First reconcile with v1
			reconciler := &ChoComputeReconciler{
				Client:             k8sClient,
				Scheme:             k8sClient.Scheme(),
				ControllerRevision: "v1.0.0",
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, compute)).To(Succeed())
			Expect(compute.Status.CompiledWithRevision).To(Equal("v1.0.0"))

			// Second reconcile with v2
			reconciler.ControllerRevision = "v2.0.0"
			_, err = reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			// Assert revision updated
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, compute)).To(Succeed())
			Expect(compute.Status.CompiledWithRevision).To(Equal("v2.0.0"))
		})
	})

	// -----------------------------------------------------------------------
	// Idempotency tests
	// -----------------------------------------------------------------------
	Context("Idempotency", func() {
		It("should not update Deployment on second reconcile with same spec", func() {
			home := homeOf("myapp", "auth")
			replicas := int32(2)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "compute-idemp", Namespace: home},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "auth",
					Variant:     "long-running",
					Image:       "nginx:1.25",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			req := reconcile.Request{NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}}

			// First reconcile
			_, err := reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			deploy1 := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: home}, deploy1)).To(Succeed())
			rv1 := deploy1.ResourceVersion

			// Second reconcile — no spec change
			_, err = reconciler.Reconcile(ctx, req)
			Expect(err).NotTo(HaveOccurred())

			deploy2 := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: home}, deploy2)).To(Succeed())
			Expect(deploy2.ResourceVersion).To(Equal(rv1), "Deployment should not be updated on idempotent reconcile")
		})
	})

	// -----------------------------------------------------------------------
	// Not-found handling
	// -----------------------------------------------------------------------
	Context("Not-found handling", func() {
		It("should return nil when ChoCompute does not exist", func() {
			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: "does-not-exist", Namespace: "default"},
			})
			Expect(err).NotTo(HaveOccurred())
		})
	})

	// -----------------------------------------------------------------------
	// Status verification
	// -----------------------------------------------------------------------
	Context("Status verification", func() {
		It("should set Ready condition and status fields after reconcile", func() {
			replicas := int32(1)
			port := int32(8080)
			compute := &choristerv1alpha1.ChoCompute{
				ObjectMeta: metav1.ObjectMeta{Name: "compute-status-check", Namespace: "default"},
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "auth",
					Variant:     "long-running",
					Image:       "nginx:1.25",
					Replicas:    &replicas,
					Port:        &port,
				},
			}
			Expect(k8sClient.Create(ctx, compute)).To(Succeed())
			defer func() { _ = k8sClient.Delete(ctx, compute) }()

			reconciler := &ChoComputeReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace},
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: compute.Name, Namespace: compute.Namespace}, compute)).To(Succeed())
			// Should have conditions set
			Expect(compute.Status.Conditions).NotTo(BeEmpty())

			// Find Ready condition
			var readyFound bool
			for _, c := range compute.Status.Conditions {
				if c.Type == "Ready" {
					readyFound = true
					break
				}
			}
			Expect(readyFound).To(BeTrue(), "expected Ready condition to be set")
		})
	})
})
