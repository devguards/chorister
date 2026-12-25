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
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chorister-dev/chorister/config/admission"
)

var _ = Describe("The Job of a backup", func() {
	It("says what Pod Security asks for only if an operator made it for an SGBackup", func() {
		as := func(user string, extra map[string][]string) client.Client {
			GinkgoHelper()
			config := rest.CopyConfig(cfg)
			config.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters"}, Extra: extra}
			c, err := client.New(config, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			return c
		}
		pod := map[string][]string{podOfToken: {"op-1"}}
		const operator = "system:serviceaccount:stackgres:stackgres-operator"
		made := func(c client.Client, change func(*batchv1.Job)) *corev1.SecurityContext {
			GinkgoHelper()
			yes := true
			job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "default", GenerateName: "backup-", Labels: map[string]string{"stackgres.io/backup": "true"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "stackgres.io/v1", Kind: "SGBackup", Name: "b", UID: "u", Controller: &yes}}},
				Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever,
					Containers: []corev1.Container{{Name: "create-backup", Image: "x"}}}}}}
			change(job)
			Expect(c.Create(ctx, job, client.DryRunAll)).To(Succeed())
			return job.Spec.Template.Spec.Containers[0].SecurityContext
		}
		asIs := func(*batchv1.Job) {}

		complete := made(as(operator, pod), asIs)
		Expect(complete).NotTo(BeNil())
		Expect(*complete.AllowPrivilegeEscalation).To(BeFalse())
		Expect(complete.Capabilities.Drop).To(Equal([]corev1.Capability{"ALL"}))
		Expect(complete.SeccompProfile.Type).To(Equal(corev1.SeccompProfileTypeRuntimeDefault))

		Expect(made(as(operator, nil), asIs)).To(BeNil(), "somebody who only uses the name of the operator")
		Expect(made(as("system:serviceaccount:default:ci", pod), asIs)).To(BeNil(), "an account of the domain itself")
		Expect(made(as("dana@example.com", nil), asIs)).To(BeNil())
		Expect(made(as(operator, pod), func(j *batchv1.Job) { j.OwnerReferences[0].Kind = "SGDbOps" })).To(BeNil())
		Expect(made(as(operator, pod), func(j *batchv1.Job) { j.Labels = nil })).To(BeNil())
	})

	It("is the only Job that the API server asks about, and only in domains", func() {
		configurations, err := admission.Webhooks("cho-system")
		Expect(err).NotTo(HaveOccurred())
		var selectors []any
		for _, configuration := range configurations {
			for _, hook := range configuration.Object["webhooks"].([]any) {
				if hook := hook.(map[string]any); hook["name"] == "mbackupjob-v1.kb.io" {
					selectors = []any{hook["objectSelector"], hook["namespaceSelector"], hook["failurePolicy"]}
				}
			}
		}
		Expect(selectors).To(Equal([]any{
			map[string]any{"matchLabels": map[string]any{"stackgres.io/backup": "true"}},
			map[string]any{"matchExpressions": []any{map[string]any{"key": "chorister.dev/application", "operator": "Exists"}}}, "Ignore"}))
	})
})
