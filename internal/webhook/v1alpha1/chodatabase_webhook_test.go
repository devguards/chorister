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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("ChoDatabase Webhook", func() {
	var validator ChoDatabaseCustomValidator

	BeforeEach(func() {
		validator = ChoDatabaseCustomValidator{Reader: k8sClient}
	})

	Context("When validating ChoDatabase", func() {
		It("Should admit a valid database with size", func() {
			obj := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Size:        "small",
				},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should admit a valid database with resources", func() {
			obj := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
					Resources:   &corev1.ResourceRequirements{},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should deny when application is missing", func() {
			obj := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Domain: "payments",
					Size:   "small",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("application"))
		})

		It("Should deny when domain is missing", func() {
			obj := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Size:        "small",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("domain"))
		})

		It("takes only a backup of the same database to begin with", func() {
			of := func(folder string) error {
				_, err := validator.ValidateUpdate(ctx, nil, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay", Size: "small", RestoreFrom: "s3://safe/sgbackups.stackgres.io/" + folder}})
				return err
			}
			Expect(of("shop-pay/pay-main/2026-12-25-04-24-21/16")).To(Succeed())
			Expect(of("shop-pay/pay-main/2026-12-25-04-24-21/17")).To(MatchError(ContainSubstring("PostgreSQL 16")))
			for _, other := range []string{"bank-pay/pay-main/2026-12-25-04-24-21/16", "shop-pay/pay-other/2026-12-25-04-24-21/16", "shop-pay/pay-main//16"} {
				Expect(of(other)).To(MatchError(ContainSubstring("isn't a backup of this database")), other)
			}
		})

		It("takes no time in the future to go back to", func() {
			at := func(at time.Time) error {
				_, err := validator.ValidateUpdate(ctx, nil, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main"},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay", Size: "small", RestoreTime: &metav1.Time{Time: at},
						RestoreFrom: "s3://safe/sgbackups.stackgres.io/shop-pay/pay-main/2026-12-25-04-24-21/16"}})
				return err
			}
			Expect(at(time.Now().Add(-time.Minute))).To(Succeed())
			Expect(at(time.Now().Add(time.Hour))).To(MatchError(ContainSubstring("spec.restoreTime is in the future")))
		})

		It("Should deny a size that the volume can't have", func() {
			sized := func(size string) *choristerv1alpha1.ChoDatabase {
				return &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay-sandbox-dana", Name: "main"},
					Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "shop", Domain: "pay", Size: size}}
			}
			claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "shop-pay-sandbox-dana", Name: "d", Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}},
				Spec: corev1.PersistentVolumeClaimSpec{Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("50Gi")}}}}
			validator := ChoDatabaseCustomValidator{Reader: fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(claim).Build()}
			_, err := validator.ValidateUpdate(ctx, sized("medium"), sized("small"))
			Expect(err).To(MatchError(ContainSubstring("spec.size: Forbidden: its volume has 50Gi, the size small has 10Gi, and no volume gets smaller")))
			for before, after := range map[string]string{"medium": "large", "large": "medium", "small": "small"} {
				_, err = validator.ValidateUpdate(ctx, sized(before), sized(after))
				Expect(err).NotTo(HaveOccurred(), "from %s to %s", before, after)
			}

			claim.Spec.StorageClassName = ptr.To("fixed")
			claim.Status.Capacity = claim.Spec.Resources.Requests
			validator.Reader = fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(claim, &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "fixed"}}).Build()
			_, err = validator.ValidateUpdate(ctx, sized("medium"), sized("large"))
			Expect(err).To(MatchError(ContainSubstring("spec.size: Forbidden: its volume has 50Gi, the size large has 200Gi, and the StorageClass fixed doesn't let volumes grow")))
		})

		It("Should deny when neither size nor resources is set", func() {
			obj := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Engine:      "postgres",
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("size or resources"))
		})

		It("Should deny a name that StackGres wouldn't take", func() {
			obj := &choristerv1alpha1.ChoDatabase{Spec: choristerv1alpha1.ChoDatabaseSpec{Application: "myapp", Domain: "payments", Size: "small"}}
			for name, fits := range map[string]bool{"main": true, strings.Repeat("a", 35): true, strings.Repeat("a", 36): false, "a.b": false} {
				obj.Name = name
				_, err := validator.ValidateCreate(ctx, obj)
				if fits {
					Expect(err).NotTo(HaveOccurred(), name)
				} else {
					Expect(err).To(MatchError(ContainSubstring("StackGres takes at most 44 characters")), name)
				}
			}
		})

		It("Should collect multiple errors", func() {
			obj := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("application"))
			Expect(err.Error()).To(ContainSubstring("domain"))
		})

		It("Should apply same rules on update", func() {
			old := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "payments",
					Size:        "small",
				},
			}
			updated := &choristerv1alpha1.ChoDatabase{
				Spec: choristerv1alpha1.ChoDatabaseSpec{
					Application: "myapp",
					Domain:      "",
				},
			}
			_, err := validator.ValidateUpdate(ctx, old, updated)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("domain"))
		})

		It("Should allow delete", func() {
			obj := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: "default"}}
			_, err := validator.ValidateDelete(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})
	})
})
