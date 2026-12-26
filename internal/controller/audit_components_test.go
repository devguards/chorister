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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
)

// lagging is a client whose cache comes from an API server that is behind: it has one list and one object as they were. Whatever
// is read as unstructured comes from the API server itself, as with the client of a manager.
type lagging struct {
	client.Client
	list client.ObjectList
	one  client.Object
}

func (c *lagging) List(ctx context.Context, list client.ObjectList, options ...client.ListOption) error {
	if c.list != nil && reflect.TypeOf(list) == reflect.TypeOf(c.list) {
		reflect.ValueOf(list).Elem().Set(reflect.ValueOf(c.list.DeepCopyObject()).Elem())
		return nil
	}
	return c.Client.List(ctx, list, options...)
}

func (c *lagging) Get(ctx context.Context, key client.ObjectKey, one client.Object, options ...client.GetOption) error {
	if c.one != nil && reflect.TypeOf(one) == reflect.TypeOf(c.one) && client.ObjectKeyFromObject(c.one) == key {
		reflect.ValueOf(one).Elem().Set(reflect.ValueOf(c.one.DeepCopyObject()).Elem())
		return nil
	}
	return c.Client.Get(ctx, key, one, options...)
}

var _ = Describe("Who changes what in a sandbox", func() {
	ctx := context.Background()
	run := 0
	var log *audit.MemoryLogger
	var sandbox *choristerv1alpha1.ChoSandbox
	var web *choristerv1alpha1.ChoCompute

	look := func(logger audit.Logger, c client.Client) (reconcile.Result, error) {
		// Another one each time, as after a restart.
		r := &ChoSandboxReconciler{Client: c, Scheme: k8sClient.Scheme(), AuditLogger: logger}
		return r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
	}
	see := func() reconcile.Result {
		result, err := look(log, k8sClient)
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return result
	}
	status := func(change func(*choristerv1alpha1.ChoSandboxStatus)) {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		change(&sandbox.Status)
		ExpectWithOffset(1, k8sClient.Status().Update(ctx, sandbox)).To(Succeed())
	}
	later := func() { // than componentInterval
		status(func(s *choristerv1alpha1.ChoSandboxStatus) {
			for name, known := range s.Components {
				known.At = metav1.NewTime(time.Now().Add(-time.Minute))
				s.Components[name] = known
			}
			sealEditors(sandbox)
		})
	}
	// note does what the webhook does. There is none in these tests.
	note := func(obj client.Object, edit edits.Edit) {
		edit.At, edit.Generation = time.Now(), obj.GetGeneration()+1
		list, err := edits.AddSingly(edits.Of(obj), 0, edit)
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		obj.SetAnnotations(map[string]string{edits.Annotation: edits.Encode(obj, list)})
	}
	var named [2]string // Events go by the sandbox, whatever a component says.
	BeforeEach(func() { named = [2]string{"another", "wrong"} })
	create := func(user string) {
		web = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: sandbox.Status.Namespace},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: named[0], Domain: named[1], Image: "x:1", Command: []string{"run", "--key=hunter1"}}}
		if user != "" {
			note(web, edits.Edit{User: user, What: edits.Creation})
		}
		ExpectWithOffset(1, k8sClient.Create(ctx, web)).To(Succeed())
	}
	edit := func(user, image string) {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
		web.Spec.Image = image
		if user != "" {
			note(web, edits.Edit{User: user, What: edits.Spec, Fields: []string{"image"}})
		}
		ExpectWithOffset(1, k8sClient.Update(ctx, web)).To(Succeed())
	}
	// asks notes who asks for the deletion, as the webhook does before it happens.
	asks := func(user string, at time.Time) {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
		status(func(s *choristerv1alpha1.ChoSandboxStatus) {
			s.Deletions = append(s.Deletions, choristerv1alpha1.ComponentDeletion{Component: "ChoCompute/web", UID: web.UID, User: user,
				At: metav1.NewTime(at), Generation: web.Generation, Notes: web.Annotations[edits.Annotation]})
			edits.SealDeletion(sandbox, &s.Deletions[len(s.Deletions)-1])
		})
	}
	remove := func(user string) {
		if user != "" {
			asks(user, time.Now())
		}
		ExpectWithOffset(1, k8sClient.Delete(ctx, web)).To(Succeed())
	}
	told := func(events []audit.Event) []string {
		var lines []string
		for _, e := range events {
			if e.Resource != "ChoCompute/web" {
				continue
			}
			lines = append(lines, fmt.Sprintf("%s by %s", e.Action, e.Actor))
			ExpectWithOffset(2, e.Application+" "+e.Domain+" "+e.Details["sandbox"]).To(Equal(sandbox.Spec.Application+" d s"), "not what the component says")
			ExpectWithOffset(2, e.Namespace).To(Equal(web.Namespace))
			ExpectWithOffset(2, fmt.Sprint(e.Details)).NotTo(ContainSubstring("hunter"))
		}
		return lines
	}
	events := func() []string { return told(log.GetEvents()) }
	last := func() map[string]string { return log.GetEvents()[len(log.GetEvents())-1].Details }

	BeforeEach(func() {
		run++
		log = audit.NewMemoryLogger()
		name := fmt.Sprintf("whosb%d", run)
		sandbox = &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "d", Name: "s", Owner: "o@x"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		see()
		see()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, web))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sandbox))).To(Succeed())
			for range 3 {
				_, _ = look(audit.NewNoopLogger(), k8sClient)
			}
		})
	})

	It("is in the audit log, once for each change", func() {
		create("alice")
		see()
		see()
		Expect(events()).To(Equal([]string{"SandboxComponentCreated by alice"}))
		Expect(last()["spec"]).To(And(ContainSubstring(`"image":"x:1"`), ContainSubstring(`"command":"***"`)))

		By("editing it many times within a moment")
		edit("bob", "x:2")
		edit("carol", "x:3")
		edit("bob", "x:4")
		Expect(see().RequeueAfter).To(BeNumerically("<=", componentInterval))
		Expect(events()).To(HaveLen(1), "these are collected")
		later()
		see()
		Expect(events()[1:]).To(Equal([]string{"SandboxComponentChanged by carol", "SandboxComponentChanged by bob"}))
		Expect(last()).To(And(HaveKeyWithValue("edits", "2"), HaveKeyWithValue("changedFields", "image"), HaveKeyWithValue("spec", ContainSubstring("x:4"))))
		Expect(last()).NotTo(HaveKey("unknownEdits"))

		By("writing the status, and what is no content")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(web), web)).To(Succeed())
		web.Status.Ready = true
		Expect(k8sClient.Status().Update(ctx, web)).To(Succeed())
		web.Labels = map[string]string{"a": "b"}
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		later()
		see()
		Expect(events()).To(HaveLen(3))

		By("a write with chorister's own account, which chorister never makes")
		edit(edits.Controller, "x:5")
		see()
		later()
		see()
		Expect(events()[3:]).To(Equal([]string{"SandboxComponentChanged by " + edits.Controller}))
		Expect(last()).To(HaveKeyWithValue("account", edits.OwnAccount))

		By("deleting it and making another one before anybody looks")
		edit("dave", "x:6")
		remove("erin")
		create("frank")
		see()
		see()
		Expect(events()[4:]).To(Equal([]string{"SandboxComponentChanged by dave", "SandboxComponentDeleted by erin", "SandboxComponentCreated by frank"}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		Expect(sandbox.Status.Deletions).To(BeEmpty())
	})

	// Else chorister would accuse somebody of what it did itself: "0.5" and "500m" are the same,
	// but writing the one for the other is an edit.
	// The process is new, and its cache comes from an API server that is behind. The sandbox has a cache of its own, and that is up to date.
	It("accuses nobody when the list of components is older than what is on record", func() {
		cached := &lagging{Client: k8sClient}
		remember := func() {
			cached.list = &choristerv1alpha1.ChoComputeList{}
			Expect(k8sClient.List(ctx, cached.list, client.InNamespace(sandbox.Status.Namespace))).To(Succeed())
		}
		seeOld := func() reconcile.Result {
			r := &ChoSandboxReconciler{Client: cached, APIReader: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
			return result
		}
		create("alice")
		see()
		remember()
		edit("bob", "x:2")
		later()
		see()
		was := append(make([]string, 0, 6), "SandboxComponentCreated by alice", "SandboxComponentChanged by bob")
		Expect(events()).To(Equal(was))

		By("an edit that the list doesn't have")
		later()
		again := seeOld().RequeueAfter
		Expect(events()).To(Equal(was))
		Expect(again).To(BeNumerically("<=", time.Minute))
		later()
		see()
		Expect(events()).To(Equal(was))

		By("an edit that is in neither")
		edit("carol", "x:3")
		later()
		seeOld()
		see()
		was = append(was, "SandboxComponentChanged by carol")
		Expect(events()).To(Equal(was))

		By("a request, which would copy what is older than the log says")
		later()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		r := &ChoSandboxReconciler{Client: cached, APIReader: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		content, err := readPromotionContent(ctx, cached, sandbox.Status.Namespace)
		Expect(err).NotTo(HaveOccurred())
		_, err = r.auditContent(ctx, sandbox, sandbox.Status.Namespace, cached, content, true)
		Expect(err).To(MatchError(ContainSubstring("ChoCompute/web")))
		Expect(events()).To(Equal(was))

		By("a component that is gone")
		remember()
		remove("dave")
		see()
		was = append(was, "SandboxComponentDeleted by dave")
		Expect(events()).To(Equal(was))
		seeOld()
		see()
		Expect(events()).To(Equal(was))

		By("another one with its name")
		create("erin")
		see()
		was = append(was, "SandboxComponentCreated by erin")
		seeOld()
		see()
		Expect(events()).To(Equal(was))

		By("a record that somebody else wrote, which hides nothing")
		edit("", "x:9")
		later()
		status(func(s *choristerv1alpha1.ChoSandboxStatus) {
			known := s.Components["ChoCompute/web"]
			known.Generation = 1000
			s.Components["ChoCompute/web"] = known
		})
		see()
		Expect(events()).To(Equal(append(was, "SandboxComponentChanged by unknown")))
	})

	It("has no edits by chorister's own account that come from its finalizers", func() {
		web = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "none", Namespace: "default"}}
		half := map[string]any{"requests": map[string]any{"cpu": "0.5"}}
		for kind, part := range map[string]struct {
			reconcile.Reconciler
			spec map[string]any
		}{
			"ChoCache":    {&ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, map[string]any{"resources": half}},
			"ChoQueue":    {&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, map[string]any{"type": "nats", "resources": half}},
			"ChoStorage":  {&ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, map[string]any{"variant": "block", "size": "0.5Gi"}},
			"ChoDatabase": {&ChoDatabaseReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, map[string]any{"engine": "postgres", "resources": half}},
			"ChoDomainMembership": {&ChoDomainMembershipReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log},
				map[string]any{"identity": "a", "role": "viewer", "oidcGroup": ""}},
			"ChoPromotionRequest": {&ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log},
				map[string]any{"sandbox": "half", "requestedBy": "a", "externalRef": ""}},
			kindApplication: {&ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log},
				map[string]any{"owners": []any{"a"}, "domains": []any{map[string]any{"name": "d"}},
					"policy": map[string]any{"compliance": "essential", "promotion": map[string]any{"requiredApprovers": 1, "allowedRoles": []any{"developer"}},
						"quotas": map[string]any{"defaultPerDomain": map[string]any{"cpu": "0.5"}}}}},
			"ChoCluster": {&ChoClusterReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log},
				map[string]any{"observability": map[string]any{"enabled": false}, "finops": map[string]any{"rates": map[string]any{"cpuPerHour": "0.5"}}}},
		} {
			if kind != kindApplication && kind != "ChoCluster" {
				part.spec["application"], part.spec["domain"] = sandbox.Spec.Application, "d"
			}
			obj := &unstructured.Unstructured{Object: map[string]any{"spec": part.spec}}
			obj.SetGroupVersionKind(choristerv1alpha1.GroupVersion.WithKind(kind))
			obj.SetName("half")
			obj.SetNamespace(sandbox.Status.Namespace)
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			request := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)}
			_, _ = part.Reconcile(ctx, request) // What it needs may not be there. The finalizer comes first.
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			Expect(obj.GetFinalizers()).NotTo(BeEmpty(), kind)
			Expect(obj.GetGeneration()).To(BeEquivalentTo(1), kind)
			Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
			_, _ = part.Reconcile(ctx, request)
		}
	})

	It("names nobody who wasn't seen, or whose deletion was refused", func() {
		create("")
		see()
		Expect(events()).To(Equal([]string{"SandboxComponentCreated by unknown"}))
		Expect(last()).To(HaveKey(actorUnknownDetail))

		By("editing it while the webhook is off, after somebody whom it saw")
		edit("alice", "x:2")
		edit("", "x:3")
		later()
		see()
		Expect(events()[1:]).To(Equal([]string{"SandboxComponentChanged by alice", "SandboxComponentChanged by unknown"}))

		By("asking for a deletion that something else refuses")
		asks("mallory", time.Now().Add(-2*deletionTime))
		see()
		remove("")
		see()
		Expect(events()[3:]).To(Equal([]string{"SandboxComponentDeleted by unknown"}))
	})

	It("says whom notes without a good seal name, and why they don't count", func() {
		// A version before the seals left such notes, and so does somebody who writes them while the webhooks are off.
		written := func(obj client.Object, list ...edits.Edit) {
			for i := range list {
				list[i].Seq, list[i].Count, list[i].At, list[i].Seal = int64(i+1), 1, time.Now(), cmp.Or(list[i].Seal, "none")
			}
			data, err := json.Marshal(list)
			Expect(err).NotTo(HaveOccurred())
			obj.SetAnnotations(map[string]string{edits.Annotation: string(data)})
		}
		create("")
		web.Spec.Image = "x:2"
		written(web, edits.Edit{User: "mallory", What: edits.Creation, Generation: 1}, edits.Edit{User: "eve", What: edits.Spec, Generation: 2})
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		see()
		Expect(events()).To(Equal([]string{"SandboxComponentCreated by unknown", "SandboxComponentChanged by unknown"}))
		for i, who := range []string{"mallory", "eve"} {
			Expect(log.GetEvents()[i+len(log.GetEvents())-2].Details).To(And(HaveKeyWithValue(claimedDetail, who),
				HaveKeyWithValue(actorUnknownDetail, And(HavePrefix("there are notes about who did this, but "), ContainSubstring("seal")))))
		}

		By("several edits since then")
		web.Spec.Image = "x:3"
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		web.Spec.Image = "x:4"
		written(web, edits.Edit{User: "mallory", What: edits.Creation, Generation: 1}, edits.Edit{User: "eve", What: edits.Spec, Generation: 2},
			edits.Edit{User: "dana", What: edits.Spec, Generation: 3}, edits.Edit{User: "finn", What: edits.Spec, Generation: 4})
		Expect(k8sClient.Update(ctx, web)).To(Succeed())
		later()
		see()
		Expect(events()[2:]).To(Equal([]string{"SandboxComponentChanged by unknown"}))
		Expect(last()).To(HaveKeyWithValue(claimedDetail, "dana, finn"), "the others have their event")
		Expect(last()).To(HaveKeyWithValue("unknownEdits", And(HavePrefix("1 more edits have no name: there are notes about who did this, but "), ContainSubstring("seal"))))
	})

	It("waits for the audit log on the objects, while the sandbox goes on", func() {
		down := audit.NewFailingLogger(errors.New("the log is down"))
		create("alice")
		_, err := look(down, k8sClient)
		Expect(err).To(HaveOccurred())
		for i := range 30 {
			edit("bob", fmt.Sprintf("x:b%d", i))
			_, _ = look(down, k8sClient)
		}
		remove("carol")
		create("carol")
		_, err = look(down, k8sClient)
		Expect(err).To(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		Expect(sandbox.Status.Audited.Pending).To(HaveLen(1), "the rest waits as notes")

		see()
		Expect(events()).To(Equal([]string{"SandboxComponentCreated by alice", "SandboxComponentChanged by bob",
			"SandboxComponentDeleted by carol", "SandboxComponentCreated by carol"}))
		Expect(log.GetEvents()[len(log.GetEvents())-3].Details).To(HaveKeyWithValue("edits", "30"))
	})

	// Loki was away for a while, for instance, and many made big components in that time. They don't have room in one status.
	It("gets into the audit log also when many big ones wait", func() {
		web = &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "none", Namespace: "default"}} // for the cleanup
		const many = 10
		changes, want := make([]componentChange, 0, many), make([]string, 0, many)
		for i := range many {
			var spec strings.Builder // Letters that nobody can pack.
			for spec.Len() < 200<<10 {
				spec.WriteString(rand.Text())
			}
			name := fmt.Sprintf("ChoCompute/big-%d", i)
			want = append(want, name)
			changes = append(changes, componentChange{component: name, record: &choristerv1alpha1.AuditedComponent{At: metav1.Now()},
				events: []audit.Event{{Action: actionComponentCreated, Resource: name, Details: map[string]string{"spec": spec.String()}}}})
		}
		r := &ChoSandboxReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		Expect(r.recordComponents(ctx, sandbox, changes)).To(Succeed())
		var got []string
		for _, e := range log.GetEvents() {
			if e.Action == actionComponentCreated {
				got = append(got, e.Resource)
			}
		}
		Expect(got).To(Equal(want))
	})

	// An approver could hide that they wrote a change: with another edit right after the request
	// it got into one event with that, which had only the time of the last.
	It("is in the audit log before a request copies it, apart from what comes after", func() {
		named = [2]string{sandbox.Spec.Application, "d"} // or it isn't promoted
		create("alice")
		see()
		edit("bob", "x:evil") // within componentInterval of the event about alice
		net := &choristerv1alpha1.ChoNetwork{ObjectMeta: metav1.ObjectMeta{Name: "in", Namespace: web.Namespace},
			Spec: choristerv1alpha1.ChoNetworkSpec{Application: sandbox.Spec.Application, Domain: "d"}}
		note(net, edits.Edit{User: "carol", What: edits.Spec})
		Expect(k8sClient.Create(ctx, net)).To(Succeed())
		gone := &choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "gone", Namespace: web.Namespace},
			Spec: choristerv1alpha1.ChoComputeSpec{Application: sandbox.Spec.Application, Domain: "d", Image: "x:1"}}
		note(gone, edits.Edit{User: "dave", What: edits.Creation})
		Expect(k8sClient.Create(ctx, gone)).To(Succeed())
		status(func(s *choristerv1alpha1.ChoSandboxStatus) {
			s.Deletions = append(s.Deletions, choristerv1alpha1.ComponentDeletion{Component: "ChoCompute/gone", UID: gone.UID, User: "erin",
				At: metav1.Now(), Generation: 1, Notes: gone.Annotations[edits.Annotation]})
			edits.SealDeletion(sandbox, &s.Deletions[len(s.Deletions)-1])
		})
		Expect(k8sClient.Delete(ctx, gone)).To(Succeed())

		request := func(name string) (names []string, asked audit.Event) {
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: sandbox.Name + name, Namespace: "default"},
				Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: sandbox.Spec.Application, Domain: "d", Sandbox: "s", RequestedBy: "alice"}}
			Expect(k8sClient.Create(ctx, pr)).To(Succeed())
			before := len(log.GetEvents())
			pr = seeRequest(ctx, log, pr)
			for _, e := range log.GetEvents()[before:] {
				if e.Action == "PromotionRequested" {
					return names, e
				}
				names = append(names, fmt.Sprintf("%s %s by %s", e.Action, e.Resource, e.Actor))
				Expect(e.Timestamp).To(BeTemporally("<", pr.Status.Content.ReadAt.Time))
			}
			Fail("no request in the log")
			return
		}
		names, asked := request("-1")
		Expect(names).To(ConsistOf("SandboxComponentChanged ChoCompute/web by bob", "NetworkCreated ChoNetwork/in by carol",
			"SandboxComponentCreated ChoCompute/gone by dave", "SandboxComponentDeleted ChoCompute/gone by erin"))
		Expect(asked.Details).To(HaveKey("readAt"))

		By("changing it back and forth after the request")
		edit("bob", "x:3")
		edit("bob", "x:evil")
		names, _ = request("-2")
		Expect(names).To(Equal([]string{"SandboxComponentChanged ChoCompute/web by bob"}))
		all := log.GetEvents()
		later := all[slices.IndexFunc(all, func(e audit.Event) bool { return e.ID == asked.ID })+1:]
		at := slices.IndexFunc(later, func(e audit.Event) bool { return e.Action == actionComponentChanged })
		Expect(later[at].Details).To(And(HaveKeyWithValue("edits", "2"), HaveKey("firstEditedAt"), HaveKeyWithValue("previous.generation", "2")))
		readAt, err := time.Parse(time.RFC3339, asked.Details["readAt"])
		Expect(err).NotTo(HaveOccurred())
		Expect(later[at].Timestamp).To(BeTemporally(">", readAt))
	})

	It("holds a request back while the audit log can't have who made it", func() {
		named = [2]string{sandbox.Spec.Application, "d"} // or it isn't promoted
		create("alice")
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: sandbox.Name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: sandbox.Spec.Application, Domain: "d", Sandbox: "s", RequestedBy: "alice"}}
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		r := &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: audit.NewFailingLogger(errors.New("the log is down"))}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
		Expect(err).To(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
		Expect(pr.Status.Content).To(BeNil())
		Expect(meta.IsStatusConditionFalse(pr.Status.Conditions, conditionAuditReady)).To(BeTrue(), "it says what it waits for")
		Expect(seeRequest(ctx, log, pr).Status.Content).NotTo(BeNil())
		Expect(events()).To(Equal([]string{"SandboxComponentCreated by alice"}))
	})

	It("is in the audit log before the sandbox goes", func() {
		create("alice")
		Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		_, _ = look(log, k8sClient)
		_, _ = look(log, k8sClient)
		all := log.GetEvents()
		created := slices.IndexFunc(all, func(e audit.Event) bool { return e.Action == actionComponentCreated })
		destroyed := slices.IndexFunc(all, func(e audit.Event) bool { return e.Action == "SandboxDestroyed" })
		Expect(created).To(And(BeNumerically(">=", 0), BeNumerically("<", destroyed)))
		Expect(events()).To(HaveLen(1))
	})

	It("is in the audit log once when the controller is killed at any step", func() {
		create("alice")
		edit("bob", "x:2")
		done := false
		for steps := 0; !done; steps++ {
			Expect(steps).To(BeNumerically("<", 30))
			kill := &killSwitch{left: steps}
			_, err := look(killedLogger{kill, log}, kill.client())
			done = err == nil && !kill.dead
			if steps == 2 {
				remove("carol")
			}
		}
		see()
		seen := map[string]bool{}
		Expect(told(slices.DeleteFunc(log.GetEvents(), func(e audit.Event) bool {
			again := seen[e.ID]
			seen[e.ID] = true
			return again
		}))).To(Equal([]string{"SandboxComponentCreated by alice", "SandboxComponentChanged by bob", "SandboxComponentDeleted by carol"}))
	})
})

// seeRequest is the first look of the controller at a request.
func seeRequest(ctx context.Context, log audit.Logger, pr *choristerv1alpha1.ChoPromotionRequest) *choristerv1alpha1.ChoPromotionRequest {
	r := &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
	return pr
}
