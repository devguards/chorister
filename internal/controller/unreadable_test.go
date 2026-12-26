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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// What each field of each CRD takes is tested in config/values_test.go, with the validation of the
// API server but without one. This is what it's about, with a real one and without webhooks.
var _ = Describe("An object that chorister can't read", func() {
	DescribeTable("is refused by the API server, so nobody loses the list of its kind",
		func(expiresAt any) {
			membership := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": choristerv1alpha1.GroupVersion.String(), "kind": "ChoDomainMembership",
				"metadata": map[string]any{"generateName": "unreadable-", "namespace": "default"},
				"spec": map[string]any{"application": "shop", "domain": "web", "identity": "ben@example.com",
					"role": "viewer", "expiresAt": expiresAt},
			}}
			err := k8sClient.Create(ctx, membership)
			if err == nil {
				DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, membership))).To(Succeed()) })
			}
			Expect(k8sClient.List(ctx, &choristerv1alpha1.ChoDomainMembershipList{})).To(Succeed(), "all memberships")
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%v", err)
			Expect(err).To(MatchError(ContainSubstring("spec.expiresAt")))
		},
		Entry("small letters", "2027-01-01t00:00:00z"),
		Entry("an offset that doesn't exist", "2027-01-01T00:00:00+25:00"),
		Entry("no dot before the fraction", "2027-01-01T00:00:00x5Z"),
		Entry("a list", []any{}),
		Entry("a list with a time", []any{"2027-01-01T00:00:00Z"}),
	)

	DescribeTable("isn't one with a time as people write it", func(expiresAt string) {
		membership := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": choristerv1alpha1.GroupVersion.String(), "kind": "ChoDomainMembership",
			"metadata": map[string]any{"generateName": "readable-", "namespace": "default"},
			"spec": map[string]any{"application": "shop", "domain": "web", "identity": "ben@example.com",
				"role": "viewer", "expiresAt": expiresAt},
		}}
		Expect(k8sClient.Create(ctx, membership)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, membership))).To(Succeed()) })
		Expect(k8sClient.List(ctx, &choristerv1alpha1.ChoDomainMembershipList{})).To(Succeed())
	},
		Entry("UTC", "2027-01-01T00:00:00Z"),
		Entry("with a fraction", "2027-01-01T00:00:00.5Z"),
		Entry("with an offset", "2027-01-01T00:00:00+05:30"),
		Entry("the last second that there is", "9999-12-31T23:59:59Z"),
	)
})
