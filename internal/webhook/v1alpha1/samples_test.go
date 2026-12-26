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
	"os"
	"path/filepath"
	"regexp"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

// Whoever sees chorister for the first time runs the commands of config/samples/README.md from top to bottom, so this
// does too. In between it does what the controller would: it makes the namespace of the sandbox.
var _ = Describe("The examples in config/samples", func() {
	const root = "../../../"

	// built is what kubectl applies with -k, and read is what it applies with -f.
	built := func(dir string) (objects []*unstructured.Unstructured) {
		result, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), dir)
		Expect(err).NotTo(HaveOccurred())
		for _, resource := range result.Resources() {
			content, err := resource.Map()
			Expect(err).NotTo(HaveOccurred())
			objects = append(objects, &unstructured.Unstructured{Object: content})
		}
		return objects
	}
	read := func(dir string) (objects []*unstructured.Unstructured) {
		files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		for _, file := range files {
			content, err := os.ReadFile(file)
			Expect(err).NotTo(HaveOccurred())
			obj := &unstructured.Unstructured{}
			Expect(yaml.UnmarshalStrict(content, &obj.Object)).To(Succeed(), file)
			objects = append(objects, obj)
		}
		return objects
	}
	into := func(obj *unstructured.Unstructured, typed any) {
		Expect(runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, typed)).To(Succeed())
	}

	It("are taken in the order that their README names, and fit together", func() {
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "cho-system"}}))).To(Succeed())
		readme, err := os.ReadFile(root + "config/samples/README.md")
		Expect(err).NotTo(HaveOccurred())

		app, network := &choristerv1alpha1.ChoApplication{}, &choristerv1alpha1.ChoNetwork{}
		var computes []*choristerv1alpha1.ChoCompute
		kinds, logins := map[string]bool{}, map[string]bool{}
		for _, command := range regexp.MustCompile(`(?m)^kubectl (?:apply|create) (?:--as (\S+) )?-([kf]) (config/samples\S*)`).FindAllStringSubmatch(string(readme), -1) {
			objects := read
			if command[2] == "k" {
				objects = built
			}
			warnings := &hears{}
			config := rest.CopyConfig(cfg)
			config.WarningHandler = warnings
			config.Impersonate = rest.ImpersonationConfig{UserName: "admin@example.com", Groups: []string{"system:masters"}}
			if command[1] != "" {
				config.Impersonate.UserName = command[1]
			}
			person, err := client.New(config, client.Options{Scheme: scheme.Scheme})
			Expect(err).NotTo(HaveOccurred())
			for _, obj := range objects(root + command[3]) {
				warnings.all = nil
				what := command[0] + ": " + obj.GetKind() + " " + obj.GetName()
				Expect(person.Create(ctx, obj, client.FieldValidation("Strict"))).To(Succeed(), what)
				DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
				kinds[obj.GetKind()] = true

				switch domain, _, _ := unstructured.NestedString(obj.Object, "spec", "domain"); obj.GetKind() {
				case "ChoApplication":
					Expect(warnings.all).To(HaveEach(Or(HavePrefix("waits for approval: "), HavePrefix("until somebody else approves"))), what)
					into(obj, app)
					continue
				case "ChoSandbox":
					sandbox := &choristerv1alpha1.ChoSandbox{}
					into(obj, sandbox)
					claim := ownership.ForSandbox(sandbox)
					ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: claim.Namespace, Labels: claim.Labels, Annotations: map[string]string{ownership.Annotation: claim.Owner}}}
					Expect(k8sClient.Create(ctx, ns)).To(Succeed())
				case "ChoDatabase", "ChoQueue", "ChoCache":
					logins[domain+"--"+strings.ToLower(strings.TrimPrefix(obj.GetKind(), "Cho"))+"--"+obj.GetName()+"-credentials"] = true
				case "ChoCompute":
					compute := &choristerv1alpha1.ChoCompute{}
					into(obj, compute)
					computes = append(computes, compute)
				case "ChoNetwork":
					into(obj, network)
				}
				Expect(warnings.all).To(BeEmpty(), what)
			}
		}

		By("one for each kind that people write")
		for kind := range scheme.Scheme.KnownTypes(choristerv1alpha1.GroupVersion) {
			if !strings.HasPrefix(kind, "Cho") || strings.HasSuffix(kind, "List") {
				continue
			}
			byChorister := kind == "ChoOpeningRequest" || kind == "ChoVulnerabilityReport"
			Expect(kinds[kind]).To(Equal(!byChorister), kind)
		}

		By("what one of them names is in another one")
		Expect(app.Spec.Domains).To(HaveLen(2))
		Expect(computes).NotTo(BeEmpty())
		for _, compute := range computes {
			for secret := range validation.SecretsOf(compute) {
				Expect(logins).To(HaveKey(secret))
			}
			supplied := func(d choristerv1alpha1.DomainSpec) bool {
				return d.Name == compute.Spec.Domain && d.Supplies != nil && len(d.Supplies.Services) == 1 &&
					d.Supplies.Services[0] == compute.Name && int32(d.Supplies.Port) == *compute.Spec.Port
			}
			Expect(app.Spec.Domains).To(ContainElement(Satisfy(supplied)), "the application supplies the program")
		}
		opens, problems := validation.CompileNetwork(network, app, compiler.UsualDNS())
		Expect(problems).To(BeEmpty())
		Expect(opens).NotTo(BeEmpty())
	})

})
