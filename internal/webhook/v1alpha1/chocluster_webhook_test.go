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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("ChoCluster Webhook", func() {
	var validator ChoClusterCustomValidator

	BeforeEach(func() {
		validator = ChoClusterCustomValidator{}
	})

	Context("When validating ChoCluster", func() {
		It("Should admit a minimal cluster with no optional fields", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{},
			}
			warnings, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeNil())
		})

		It("Should admit a cluster with valid cloud provider", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					CloudProvider: &choristerv1alpha1.CloudProviderSpec{
						Provider: "aws",
						Region:   "us-west-2",
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should deny cloud provider without provider name", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					CloudProvider: &choristerv1alpha1.CloudProviderSpec{
						Region: "us-west-2",
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("provider"))
		})

		It("Should deny a retention that the monitoring stack can't read", func() {
			check := func(r choristerv1alpha1.RetentionSpec) error {
				_, err := validator.ValidateCreate(ctx, &choristerv1alpha1.ChoCluster{Spec: choristerv1alpha1.ChoClusterSpec{
					Observability: &choristerv1alpha1.ObservabilitySpec{Retention: &r}}})
				return err
			}
			Expect(check(choristerv1alpha1.RetentionSpec{Metrics: "30d", Logs: "36h"})).To(Succeed())
			err := check(choristerv1alpha1.RetentionSpec{Metrics: "30 days", Logs: "-14d"})
			for _, field := range []string{"metrics", "logs"} {
				Expect(err).To(MatchError(ContainSubstring("spec.observability.retention." + field)))
			}
			Expect(check(choristerv1alpha1.RetentionSpec{Metrics: "1h"})).To(MatchError(ContainSubstring("spec.observability.retention.metrics")))
		})

		It("Should admit a cluster with valid external secret backend", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					ExternalSecretBackend: &choristerv1alpha1.ExternalSecretBackendSpec{
						Provider:       "aws",
						SecretStoreRef: "my-store",
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})

		It("Should deny external secret backend without provider", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					ExternalSecretBackend: &choristerv1alpha1.ExternalSecretBackendSpec{
						SecretStoreRef: "my-store",
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("provider"))
		})

		It("Should deny external secret backend without secretStoreRef", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					ExternalSecretBackend: &choristerv1alpha1.ExternalSecretBackendSpec{
						Provider: "aws",
					},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("secretStoreRef"))
		})

		It("Should collect multiple errors from both cloud provider and external secret backend", func() {
			obj := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					CloudProvider:         &choristerv1alpha1.CloudProviderSpec{},
					ExternalSecretBackend: &choristerv1alpha1.ExternalSecretBackendSpec{},
				},
			}
			_, err := validator.ValidateCreate(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("cloudProvider"))
			Expect(err.Error()).To(ContainSubstring("externalSecretBackend"))
		})

		It("Should apply same rules on update", func() {
			old := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					CloudProvider: &choristerv1alpha1.CloudProviderSpec{
						Provider: "aws",
					},
				},
			}
			updated := &choristerv1alpha1.ChoCluster{
				Spec: choristerv1alpha1.ChoClusterSpec{
					CloudProvider: &choristerv1alpha1.CloudProviderSpec{},
				},
			}
			_, err := validator.ValidateUpdate(ctx, old, updated)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("provider"))
		})

		It("Should keep Loki where the audit log is", func() {
			cluster := func(namespace, provider string) *choristerv1alpha1.ChoCluster {
				c := &choristerv1alpha1.ChoCluster{}
				c.Status.Audited = &choristerv1alpha1.AuditedState{}
				if namespace != "" {
					c.Spec.Observability = &choristerv1alpha1.ObservabilitySpec{MonitoringNamespace: namespace}
				}
				if provider != "" {
					c.Spec.CloudProvider = &choristerv1alpha1.CloudProviderSpec{Provider: provider}
				}
				return c
			}
			// lost is one that ran elsewhere, and whose kind doesn't have that field any more.
			lost := func() *choristerv1alpha1.ChoCluster {
				c := cluster("elsewhere", "")
				c.Status.Audited.Written = c.WrittenParts()
				c.Spec.Observability = nil
				return c
			}
			off := cluster("elsewhere", "")
			off.Spec.Observability.Enabled = new(bool)
			for name, tc := range map[string]struct {
				old, updated *choristerv1alpha1.ChoCluster
				refused      string
			}{
				"another namespace":            {cluster("", ""), cluster("elsewhere", ""), "from cho-monitoring to elsewhere"},
				"back to the default one":      {cluster("elsewhere", ""), cluster("", ""), "from elsewhere to cho-monitoring"},
				"another one, switched off":    {cluster("", ""), off, "from cho-monitoring to elsewhere"},
				"what nobody wrote stays":      {lost(), cluster("", ""), ""},
				"what somebody wrote is back":  {lost(), cluster("elsewhere", ""), ""},
				"another than that":            {lost(), cluster("third", ""), "from elsewhere to third"},
				"another bucket":               {cluster("", "aws"), cluster("", "gcp"), "can't change from aws"},
				"no bucket":                    {cluster("", "gcp"), cluster("", ""), "can't change from gcp"},
				"the default, said explicitly": {cluster("", "aws"), cluster("cho-monitoring", "aws"), ""},
				"switched off":                 {cluster("elsewhere", ""), off, ""},
				"a bucket later":               {cluster("", ""), cluster("", "aws"), ""},
				"away from a disk":             {cluster("", "azure"), cluster("", "aws"), ""},
			} {
				_, err := validator.ValidateUpdate(ctx, tc.old, tc.updated)
				if tc.refused == "" {
					Expect(err).NotTo(HaveOccurred(), name)
					continue
				}
				Expect(err).To(MatchError(ContainSubstring(tc.refused)), name)
				tc.old.Status.Audited = nil
				_, err = validator.ValidateUpdate(ctx, tc.old, tc.updated)
				Expect(err).NotTo(HaveOccurred(), name+", before anything is on record")
			}
		})

		It("Should deny a bucket that the backups would reach unencrypted", func() {
			for endpoint, denied := range map[string]bool{"http://s3.example.com": true, "https://s3.example.com": false, "http://minio.store.svc:9000": false} {
				_, err := validator.ValidateCreate(ctx, &choristerv1alpha1.ChoCluster{Spec: choristerv1alpha1.ChoClusterSpec{
					DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "b", Endpoint: endpoint, CredentialsSecret: "s"}}})
				Expect(err != nil).To(Equal(denied), endpoint)
			}
		})

		It("Should allow delete", func() {
			obj := &choristerv1alpha1.ChoCluster{}
			_, err := validator.ValidateDelete(ctx, obj)
			Expect(err).NotTo(HaveOccurred())
		})
	})
})
