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
	"errors"
	"fmt"
	"slices"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/controller"
	"github.com/chorister-dev/chorister/internal/edits"
)

// briefKind is a kind of chorister and what the audit log has of an object that somebody makes and deletes before a
// controller looks. The components of a sandbox have a test of their own, see brief_component_test.go.
type briefKind struct {
	object func(meta metav1.ObjectMeta) client.Object
	// looks is the controller, and at what it looks if that isn't the object.
	looks func(log audit.Logger) reconcile.Reconciler
	at    string
	// created and deleted are the actions of the two events.
	created, deleted string
	// says is what the two events say together about the object.
	says []string
	// own says that nobody but chorister makes one.
	own bool
}

const briefApp = "fleeting"

var briefKinds = map[string]briefKind{
	"ChoApplication": {
		object: func(meta metav1.ObjectMeta) client.Object {
			return &choristerv1alpha1.ChoApplication{ObjectMeta: meta, Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "shipping"}}, Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"org-admin"}}}}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoApplicationReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		},
		created: "ApplicationCreated", deleted: "ApplicationDeleted", says: []string{"owner@example.com", "shipping"},
	},
	"ChoCluster": {
		object: func(meta metav1.ObjectMeta) client.Object {
			meta.Namespace = ""
			return &choristerv1alpha1.ChoCluster{ObjectMeta: meta, Spec: choristerv1alpha1.ChoClusterSpec{ControllerRevision: "blue"}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoClusterReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		},
		created: "ClusterCreated", deleted: "ClusterDeleted", says: []string{"blue"},
	},
	"ChoSandbox": {
		object: func(meta metav1.ObjectMeta) client.Object {
			return &choristerv1alpha1.ChoSandbox{ObjectMeta: meta, Spec: choristerv1alpha1.ChoSandboxSpec{Application: briefApp, Domain: "web", Name: "dev", Owner: "mallory"}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoSandboxReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		},
		// It never had a namespace, so nothing was destroyed.
		created: "SandboxEdited", deleted: "SandboxDeleted", says: []string{"mallory", "dev"},
	},
	"ChoDomainMembership": {
		object: func(meta metav1.ObjectMeta) client.Object {
			return &choristerv1alpha1.ChoDomainMembership{ObjectMeta: meta, Spec: choristerv1alpha1.ChoDomainMembershipSpec{Application: briefApp, Domain: "web", Identity: "mallory", Role: "domain-admin"}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoDomainMembershipReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		},
		// Nobody got anything, so nothing was granted.
		created: "MembershipEdited", deleted: "MembershipRemoved", says: []string{"mallory", "domain-admin"},
	},
	"ChoPromotionRequest": {
		object: func(meta metav1.ObjectMeta) client.Object {
			return &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: meta, Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: briefApp, Domain: "web", Sandbox: "dev", RequestedBy: "alice"}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoPromotionRequestReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		},
		created: "PromotionRequested", deleted: "PromotionDeleted", says: []string{"dev"},
	},
	"ChoOpeningRequest": {
		own: true, // It asks, and ends before it could write that into the log.
		object: func(meta metav1.ObjectMeta) client.Object {
			return &choristerv1alpha1.ChoOpeningRequest{ObjectMeta: meta, Spec: choristerv1alpha1.ChoOpeningRequestSpec{Application: briefApp, Opens: []choristerv1alpha1.Opening{{Text: "web to example.org"}}}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoApplicationReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: log}
		},
		at: briefApp, created: "OpeningRequested", deleted: "OpeningRequestDeleted", says: []string{"web to example.org"},
	},
	"ChoVulnerabilityReport": {
		own: true,
		object: func(meta metav1.ObjectMeta) client.Object {
			return &choristerv1alpha1.ChoVulnerabilityReport{ObjectMeta: meta, Spec: choristerv1alpha1.ChoVulnerabilityReportSpec{Application: briefApp, Domain: "web", Trigger: "periodic", TargetRef: "fleeting-web", Images: []string{"registry.example.com/x:1"}}}
		},
		looks: func(log audit.Logger) reconcile.Reconciler {
			return &controller.ChoVulnerabilityReportReconciler{Client: k8sClient, AuditLogger: log}
		},
		// What it found has events of its own. One without findings says nothing that somebody could miss.
		deleted: "VulnerabilityReportDeleted", says: []string{"fleeting-web"},
	},
}

// onceLogger fails once, after as many events as wait says. Like the real log, it leaves out an event that it has.
type onceLogger struct {
	log  *audit.MemoryLogger
	wait int
	// written says that the event is in the log all the same.
	written bool
}

func (l *onceLogger) Log(ctx context.Context, event audit.Event) error {
	if slices.ContainsFunc(l.log.GetEvents(), func(e audit.Event) bool { return e.ID == event.ID }) {
		return nil
	}
	l.wait--
	if l.wait != -1 {
		return l.log.Log(ctx, event)
	}
	if l.written {
		_ = l.log.Log(ctx, event)
	}
	return errors.New("the log is away")
}

var _ = Describe("An object that is gone before chorister looks", func() {
	// Kinds that are not here and not components leave nothing in the audit log, if nobody thinks of them.
	It("is of a kind that has a test for that", func() {
		for kind := range scheme.Scheme.KnownTypes(choristerv1alpha1.GroupVersion) {
			obj, err := scheme.Scheme.New(choristerv1alpha1.GroupVersion.WithKind(kind))
			Expect(err).NotTo(HaveOccurred())
			if _, ok := obj.(client.Object); !ok {
				continue // a list, or the options of a request
			}
			_, known := briefKinds[kind]
			component := slices.ContainsFunc(briefComponents("x", "y", "z"), func(c client.Object) bool { return kindOfObject(c) == kind })
			Expect(known).NotTo(Equal(component), "%s: what does the audit log say about one that somebody makes and deletes within a second? "+
				"Add it to briefKinds, or to briefComponents if it is a component", kind)
			if known || kind == networkKind {
				Expect(choristerv1alpha1.AuditFinalizer(kind)).NotTo(BeEmpty(), kind)
			} else {
				Expect(choristerv1alpha1.AuditFinalizer(kind)).To(BeEmpty(), kind)
			}
		}
	})

	for kind, k := range briefKinds {
		It("is in the audit log with who made and who deleted it, each once: "+kind, func() {
			alice, bob := as("alice"), as("bob")
			kindsOfOthers()
			homeOf("default", briefApp, "web")
			name := "brief-" + strings.ToLower(strings.TrimPrefix(kind, "Cho"))
			log := audit.NewMemoryLogger()
			looks := k.looks(log)
			look := func(obj client.Object) {
				GinkgoHelper()
				key := client.ObjectKeyFromObject(obj)
				if k.at != "" {
					key = client.ObjectKey{Namespace: "default", Name: k.at}
				}
				for range 5 {
					_, err := looks.Reconcile(ctx, reconcile.Request{NamespacedName: key})
					Expect(err).NotTo(HaveOccurred())
				}
			}
			gone := func(obj client.Object) {
				GinkgoHelper()
				Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))).To(BeTrue())
			}
			events := func(obj client.Object) (all []string, said string) {
				for _, e := range log.GetEvents() {
					if e.Resource == kind+"/"+obj.GetName() || e.Details["request"] == obj.GetName() {
						all = append(all, e.Action+" by "+e.Actor)
						for _, value := range e.Details {
							said += value + "\n"
						}
					}
				}
				log.Events = nil
				return all, said
			}
			want := func(maker, deleter string) (all []string) {
				if k.created != "" {
					all = append(all, k.created+" by "+maker)
				}
				return append(all, k.deleted+" by "+deleter)
			}
			make := func(name string) client.Object { return k.object(metav1.ObjectMeta{Name: name, Namespace: "default"}) }
			maker, by := alice, "alice"
			if k.own {
				Expect(apierrors.IsForbidden(alice.Create(ctx, make(name)))).To(BeTrue())
				maker, by = k8sClient, edits.Controller
			}

			By("a dry run, and a creation that is refused after the webhook")
			dry := make(name)
			Expect(maker.Create(ctx, dry, client.DryRunAll)).To(Succeed())
			gone(dry)
			Expect(maker.Create(ctx, make("Refused_Name"))).NotTo(Succeed())
			look(dry)
			all, _ := events(dry)
			Expect(all).To(BeEmpty())

			By("deleting it at once")
			obj := make(name)
			Expect(maker.Create(ctx, obj)).To(Succeed())
			free := obj.DeepCopyObject().(client.Object)
			free.SetFinalizers(nil)
			Expect(bob.Update(ctx, free)).To(MatchError(ContainSubstring("only the controller may remove the finalizer")))
			Expect(bob.Delete(ctx, obj)).To(Succeed())
			look(obj)
			all, said := events(obj)
			Expect(all).To(Equal(want(by, "bob")))
			for _, part := range k.says {
				Expect(said).To(ContainSubstring(part))
			}
			gone(obj)

			By("deleting it while there are no webhooks and no controller")
			obj = make(name)
			Expect(maker.Create(ctx, obj)).To(Succeed())
			withoutWebhooks(func() { Expect(bob.Delete(ctx, obj)).To(Succeed()) })
			look(obj)
			all, _ = events(obj)
			Expect(all).To(Equal(want(by, "unknown")))
			gone(obj)

			// Every event is refused once, or written once by a chorister that ends before it could note that. Another
			// chorister goes on each time.
			for _, written := range []bool{false, true} {
				for miss := range len(want("", "")) {
					By(fmt.Sprintf("deleting it at once, while the log misses event %d (written: %v)", miss+1, written))
					obj = make(name)
					Expect(maker.Create(ctx, obj)).To(Succeed())
					Expect(bob.Delete(ctx, obj)).To(Succeed())
					once := &onceLogger{log: log, wait: miss, written: written}
					key := client.ObjectKeyFromObject(obj)
					if k.at != "" {
						key = client.ObjectKey{Namespace: "default", Name: k.at}
					}
					for range 5 {
						_, _ = k.looks(once).Reconcile(ctx, reconcile.Request{NamespacedName: key})
					}
					Expect(once.wait).To(BeNumerically("<", 0), "the log never failed")
					all, _ = events(obj)
					Expect(all).To(Equal(want(by, "bob")))
					gone(obj)
				}
			}
		})
	}
})
