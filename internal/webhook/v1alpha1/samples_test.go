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
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
	"sigs.k8s.io/yaml"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

// Whoever sees chorister for the first time runs the commands of config/samples/README.md from top to bottom, so this
// does too. In between it does what the controller would: it notes what is in force in an application without
// links, and makes the namespace of the sandbox.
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
		files := []string{dir}
		if filepath.Ext(dir) != ".yaml" {
			var err error
			files, err = filepath.Glob(filepath.Join(dir, "*.yaml"))
			Expect(err).NotTo(HaveOccurred())
		}
		for _, file := range files {
			content, err := os.ReadFile(file)
			Expect(err).NotTo(HaveOccurred())
			for doc := range strings.SplitSeq(string(content), "\n---\n") {
				obj := &unstructured.Unstructured{}
				Expect(yaml.UnmarshalStrict([]byte(doc), &obj.Object)).To(Succeed(), file)
				objects = append(objects, obj)
			}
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
		var members []*choristerv1alpha1.ChoDomainMembership
		kinds, logins := map[string]bool{}, map[string]bool{}
		for _, command := range regexp.MustCompile(`(?m)^(?:kubectl (?:apply|create) (?:--as (\S+) )?-([kf]) (config/samples\S*)|chorister admin app create (\S+) --owners (\S+) --domains (\S+))$`).FindAllStringSubmatch(string(readme), -1) {
			objects := read
			switch {
			case command[2] == "k":
				objects = built
			case command[4] != "":
				objects = func(string) []*unstructured.Unstructured {
					bare := &choristerv1alpha1.ChoApplication{TypeMeta: metav1.TypeMeta{APIVersion: choristerv1alpha1.GroupVersion.String(), Kind: "ChoApplication"},
						ObjectMeta: metav1.ObjectMeta{Name: command[4], Namespace: "cho-system"},
						Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{command[5]}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
							Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}}}}
					for domain := range strings.SplitSeq(command[6], ",") {
						bare.Spec.Domains = append(bare.Spec.Domains, choristerv1alpha1.DomainSpec{Name: domain, Sensitivity: "internal"})
					}
					content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(bare)
					Expect(err).NotTo(HaveOccurred())
					delete(content, "status")
					return []*unstructured.Unstructured{{Object: content}}
				}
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
				err := person.Create(ctx, obj, client.FieldValidation("Strict"))
				if apierrors.IsAlreadyExists(err) {
					data, marshalErr := obj.MarshalJSON()
					Expect(marshalErr).NotTo(HaveOccurred())
					Expect(person.Patch(ctx, obj, client.RawPatch(types.MergePatchType, data), client.FieldValidation("Strict"))).To(Succeed(), what)
					if obj.GetKind() == "ChoApplication" {
						Expect(warnings.all).To(HaveEach(Or(HavePrefix("waits for approval: "), HavePrefix("until somebody else approves"))), what)
						into(obj, app)
					}
					continue
				}
				Expect(err).NotTo(HaveOccurred(), what)
				DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
				kinds[obj.GetKind()] = true

				switch domain, _, _ := unstructured.NestedString(obj.Object, "spec", "domain"); obj.GetKind() {
				case "ChoApplication":
					Expect(warnings.all).To(BeEmpty(), "nothing waits yet, so whom somebody makes a member now may approve what comes later")
					into(obj, app)
					app.Status.InForce = &choristerv1alpha1.InForce{Generation: app.Generation, Spec: opening.AllOf(app).Text()}
					Expect(opening.Seal(app, app.Status.InForce)).To(Succeed())
					Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
					continue
				case "ChoDomainMembership":
					member := &choristerv1alpha1.ChoDomainMembership{}
					into(obj, member)
					member.Status.Audited = &choristerv1alpha1.AuditedState{Generation: 1}
					Expect(k8sClient.Status().Update(ctx, member)).To(Succeed())
					members = append(members, member)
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

		By("Olga can approve the links, although the same administrator wrote them and made her an approver")
		req := &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: metav1.ObjectMeta{Name: app.Name + "-opens", Namespace: app.Namespace}, Spec: opening.Request(app)}
		Expect(req.Spec.Opens).NotTo(BeEmpty())
		req.Status.Phase = choristerv1alpha1.OpeningPending
		i := slices.IndexFunc(members, func(m *choristerv1alpha1.ChoDomainMembership) bool { return m.Spec.Role == "org-admin" })
		_, err = approval.MayDecide(ctx, k8sClient, app, req, members[i].Spec.Identity, "", true, time.Now())
		Expect(err).NotTo(HaveOccurred())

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
