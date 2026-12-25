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
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("ChoCompute Webhook", func() {
	var validator ChoComputeCustomValidator

	BeforeEach(func() {
		validator = ChoComputeCustomValidator{}
	})

	Context("When validating ChoCompute", func() {
		It("Should admit a valid long-running compute", func() {
			replicas := int32(2)
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "registry.example.com/api:v1",
					Variant:     "long-running",
					Replicas:    &replicas,
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should deny when application is missing", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Domain: "payments",
					Image:  "registry.example.com/api:v1",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("application"))
		})

		It("Should deny when domain is missing", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Image:       "registry.example.com/api:v1",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("domain"))
		})

		It("Should deny when image is missing", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("image"))
		})

		It("Should deny an address with a login in it, without repeating the login", func() {
			obj := &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{
				Application: "myapp", Domain: "payments", Image: "bob:hunter2@registry.example.com/api:v1"}}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(ContainSubstring("***@registry.example.com/api:v1 has a login in it")))
			Expect(err).To(MatchError(ContainSubstring("imagePullSecrets")))
			Expect(err.Error()).NotTo(ContainSubstring("hunter2"))
		})

		It("Should deny cronjob variant without schedule", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "registry.example.com/cron:v1",
					Variant:     "cronjob",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("schedule"))
		})

		It("Should deny metrics of a job, which nobody collects", func() {
			obj := &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{Application: "myapp", Domain: "payments",
				Image: "registry.example.com/cron:v1", Variant: "job", Metrics: &choristerv1alpha1.MetricsSpec{Port: 9090}}}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(ContainSubstring("spec.metrics")))
			obj.Spec.Variant = "long-running"
			obj.Name = strings.Repeat("a", 54)
			_, err = validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			obj.Name += "a"
			_, err = validator.ValidateCreate(ctx, obj)
			Expect(err).To(MatchError(ContainSubstring("it can have 54 characters")))
		})

		It("Should admit cronjob variant with schedule", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "registry.example.com/cron:v1",
					Variant:     "cronjob",
					Schedule:    "0 3 * * *",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should deny gpu variant without gpu spec", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "ml",
					Image:       "registry.example.com/model:v1",
					Variant:     "gpu",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("gpu"))
		})

		It("Should admit gpu variant with gpu spec", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "ml",
					Image:       "registry.example.com/model:v1",
					Variant:     "gpu",
					GPU:         &choristerv1alpha1.GPUSpec{Count: 1},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should collect multiple errors", func() {
			obj := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Variant: "cronjob",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("application"))
			Expect(err.Error()).To(ContainSubstring("domain"))
			Expect(err.Error()).To(ContainSubstring("image"))
			Expect(err.Error()).To(ContainSubstring("schedule"))
		})

		It("Should apply same rules on update", func() {
			old := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "payments",
					Image:       "registry.example.com/api:v1",
				},
			}
			updated := &choristerv1alpha1.ChoCompute{
				Spec: choristerv1alpha1.ChoComputeSpec{
					Application: "myapp",
					Domain:      "",
					Image:       "registry.example.com/api:v2",
				},
			}
			_, err := validator.ValidateUpdate(ctx, old, updated)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("domain"))
		})

		It("Should deny the key to the backups of all databases", func() {
			for name, denied := range map[string]bool{
				"payments--database--main-backups": true, "payments-main-backup": true, "payments--database--main-credentials": false, "nightly-backup": false,
			} {
				obj := &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{Application: "myapp", Domain: "payments", Image: "registry.example.com/api:v1",
					Env: []corev1.EnvVar{{Name: "A", Value: "b"}, {Name: "KEY", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: name}, Key: "secretAccessKey"}}}}}}
				_, err := validator.ValidateCreate(ctx, obj)
				Expect(err != nil).To(Equal(denied), name)
			}
		})

		It("Should deny the Secret of the superuser, and admit the login for computes", func() {
			obj := &choristerv1alpha1.ChoCompute{Spec: choristerv1alpha1.ChoComputeSpec{Application: "myapp", Domain: "payments", Image: "api:v1",
				Env: []corev1.EnvVar{{Name: "PASSWORD", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "payments--database--main-credentials"}, Key: "password"}}}}}}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			obj.Spec.Env[0].ValueFrom.SecretKeyRef.Name = "payments-main"
			_, err = validator.ValidateUpdate(ctx, obj, obj)
			Expect(err).To(MatchError(ContainSubstring("spec.env[0].valueFrom.secretKeyRef.name: Forbidden: secret payments-main")))
		})

		It("Should allow delete", func() {
			obj := &choristerv1alpha1.ChoCompute{}
			_, err := validator.ValidateDelete(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})
	})
})
