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
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("ChoCache Webhook", func() {
	var validator ChoCacheCustomValidator

	BeforeEach(func() {
		validator = ChoCacheCustomValidator{}
	})

	Context("When validating ChoCache", func() {
		It("Should admit a valid cache with size", func() {
			obj := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Application: "myapp",
					Domain:      "sessions",
					Size:        "small",
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should admit a valid cache with resources", func() {
			obj := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Application: "myapp",
					Domain:      "sessions",
					Resources:   &corev1.ResourceRequirements{},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should deny when application is missing", func() {
			obj := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Domain: "sessions",
					Size:   "small",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("application"))
		})

		It("Should deny when domain is missing", func() {
			obj := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Application: "myapp",
					Size:        "small",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("domain"))
		})

		It("Should deny when neither size nor resources is set", func() {
			obj := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Application: "myapp",
					Domain:      "sessions",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("size or resources"))
		})

		It("Should apply same rules on update", func() {
			old := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Application: "myapp",
					Domain:      "sessions",
					Size:        "small",
				},
			}
			updated := &choristerv1alpha1.ChoCache{
				Spec: choristerv1alpha1.ChoCacheSpec{
					Application: "",
					Domain:      "sessions",
					Size:        "small",
				},
			}
			_, err := validator.ValidateUpdate(ctx, old, updated)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("application"))
		})

		It("Should deny a volume without a size that makes sense", func() {
			check := func(size string) error {
				obj := &choristerv1alpha1.ChoCache{Spec: choristerv1alpha1.ChoCacheSpec{Application: "shop", Domain: "pay", Size: "small", Persistence: &choristerv1alpha1.CachePersistenceSpec{Size: size}}}
				_, err := validator.ValidateCreate(ctx, obj)
				_, onUpdate := validator.ValidateUpdate(ctx, obj, obj)
				Expect(onUpdate == nil).To(Equal(err == nil))
				return err
			}
			for _, size := range []string{"ten", "0", "-1Gi"} {
				Expect(check(size)).To(MatchError(ContainSubstring(fmt.Sprintf("%q", size))))
			}
			for _, size := range []string{"5Gi", ""} {
				Expect(check(size)).To(Succeed())
			}
		})

		It("Should allow delete", func() {
			obj := &choristerv1alpha1.ChoCache{}
			_, err := validator.ValidateDelete(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})
	})
})
