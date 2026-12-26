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
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("A quantity that would keep Go busy without an end", func() {
	// Whoever may edit an application, or only try it with a dry run, could take the webhooks away from all others with it.
	DescribeTable("is refused at once", func(kind, path string, spec func(value string) map[string]any) {
		for _, value := range []string{"1e2147483648", "1e-2147483648", "1e2147483647", "12345678901234567890123e9999999", strings.Repeat("7", 1_000_000)} {
			for _, options := range [][]client.CreateOption{nil, {client.DryRunAll}} {
				object := &unstructured.Unstructured{Object: map[string]any{"apiVersion": choristerv1alpha1.GroupVersion.String(), "kind": kind,
					"metadata": map[string]any{"name": "busy", "namespace": "default"}, "spec": spec(value)}}
				limited, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := k8sClient.Create(limited, object, options...)
				cancel()
				Expect(err).To(MatchError(And(ContainSubstring("denied the request"), ContainSubstring(path), ContainSubstring("a quantity can't have more than"))), "%.50s", value)
				Expect(len(err.Error())).To(BeNumerically("<", 500))
			}
		}
	},
		Entry("in an application", "ChoApplication", "spec.policy.quotas.defaultPerDomain.cpu", func(value string) map[string]any {
			return map[string]any{"policy": map[string]any{"quotas": map[string]any{"defaultPerDomain": map[string]any{"cpu": value}}}}
		}),
		Entry("in the rates of the cluster", "ChoCluster", "spec.finops.rates.cpuPerHour", func(value string) map[string]any {
			return map[string]any{"finops": map[string]any{"rates": map[string]any{"cpuPerHour": value}}}
		}),
		Entry("in the resources of a compute", "ChoCompute", "spec.resources.limits[cpu]", func(value string) map[string]any {
			return map[string]any{"resources": map[string]any{"limits": map[string]any{"cpu": value}}}
		}),
		Entry("in a variable of a compute", "ChoCompute", "spec.env[0].valueFrom.resourceFieldRef.divisor", func(value string) map[string]any {
			return map[string]any{"env": []any{map[string]any{"name": "A", "valueFrom": map[string]any{"resourceFieldRef": map[string]any{"resource": "limits.cpu", "divisor": value}}}}}
		}),
		Entry("in a database", "ChoDatabase", "spec.resources.requests[memory]", func(value string) map[string]any {
			return map[string]any{"resources": map[string]any{"requests": map[string]any{"memory": value}}}
		}),
		Entry("in a storage", "ChoStorage", "spec.size", func(value string) map[string]any { return map[string]any{"size": value} }),
	)

	// The size of these is a text for the schema, so that says nothing.
	DescribeTable("is refused in a text", func(kind string, spec map[string]any, set ...string) {
		namespace := homeOf("default", "busy", "main")
		for _, value := range []string{"1e2147483648", "1e2147483647"} {
			spec["application"], spec["domain"] = "busy", "main"
			Expect(unstructured.SetNestedField(spec, value, set...)).To(Succeed())
			object := &unstructured.Unstructured{Object: map[string]any{"apiVersion": choristerv1alpha1.GroupVersion.String(), "kind": kind,
				"metadata": map[string]any{"name": "busy", "namespace": namespace}, "spec": spec}}
			limited, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := k8sClient.Create(limited, object, client.DryRunAll)
			cancel()
			Expect(err).To(MatchError(ContainSubstring(value + `" can't be read`)))
		}
	},
		Entry("of a cache", "ChoCache", map[string]any{"size": "small", "persistence": map[string]any{"enabled": true}}, "persistence", "size"),
		Entry("of a queue", "ChoQueue", map[string]any{"size": "small", "type": "nats"}, "storageSize"),
	)

	It("is refused like a list with so many names that comparing them takes minutes", func() {
		roles := make([]any, 100_000)
		for i := range roles {
			roles[i] = fmt.Sprintf("role-%d", i)
		}
		object := &unstructured.Unstructured{Object: map[string]any{"apiVersion": choristerv1alpha1.GroupVersion.String(), "kind": "ChoApplication",
			"metadata": map[string]any{"name": "busy", "namespace": "default"},
			"spec":     map[string]any{"policy": map[string]any{"promotion": map[string]any{"allowedRoles": roles}}}}}
		limited, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		Expect(k8sClient.Create(limited, object, client.DryRunAll)).To(MatchError(ContainSubstring("chorister takes at most 5000")))
	})

	// It was saved before the schema refused it.
	It("doesn't stop the correction or the deletion of an object that has it", func() {
		app := func(cpu, label string) runtime.RawExtension {
			data, err := json.Marshal(map[string]any{"apiVersion": "chorister.dev/v1alpha1", "kind": "ChoApplication",
				"metadata": map[string]any{"name": "a", "namespace": "default", "labels": map[string]any{"l": label}},
				"spec":     map[string]any{"policy": map[string]any{"quotas": map[string]any{"defaultPerDomain": map[string]any{"cpu": cpu}}}}})
			Expect(err).NotTo(HaveOccurred())
			return runtime.RawExtension{Raw: data}
		}
		var got []string
		checker := &requestChecker{scheme: scheme.Scheme, next: admission.HandlerFunc(func(_ context.Context, req admission.Request) admission.Response {
			got = nil
			for _, raw := range [][]byte{req.OldObject.Raw, req.Object.Raw} {
				read := &choristerv1alpha1.ChoApplication{}
				if len(raw) > 0 {
					Expect(json.Unmarshal(raw, read)).To(Succeed())
					got = append(got, read.Spec.Policy.Quotas.DefaultPerDomain.CPU.String())
				}
			}
			return admission.Allowed("")
		})}
		request := func(operation admissionv1.Operation, before, after runtime.RawExtension) admission.Request {
			return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: operation, OldObject: before, Object: after,
				Kind: metav1.GroupVersionKind{Group: "chorister.dev", Version: "v1alpha1", Kind: "ChoApplication"}}}
		}
		const bad = "1e2147483648"
		for _, c := range []struct {
			operation     admissionv1.Operation
			before, after runtime.RawExtension
			got           []string // nil if it is refused
		}{
			{admissionv1.Delete, app(bad, ""), runtime.RawExtension{}, []string{"9P"}},
			{admissionv1.Update, app(bad, ""), app("2", ""), []string{"9P", "2"}},
			{admissionv1.Update, app(bad, ""), app(bad, "new"), []string{"9P", "9P"}},
			{admissionv1.Update, app("2", ""), app(bad, ""), nil},
			{admissionv1.Update, app(bad, ""), app(bad+"0", ""), nil},
		} {
			got = nil
			done := make(chan admission.Response, 1)
			go func() {
				defer GinkgoRecover()
				done <- checker.Handle(ctx, request(c.operation, c.before, c.after))
			}()
			var answer admission.Response
			Eventually(done, "5s").Should(Receive(&answer))
			Expect(answer.Allowed).To(Equal(c.got != nil), fmt.Sprint(answer.Result))
			Expect(got).To(Equal(c.got))
		}
	})
})
