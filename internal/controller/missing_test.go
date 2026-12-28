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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

var _ = Describe("What promotions put into production", func() {
	ctx := context.Background()
	const home = "default"
	var (
		run        int
		log        *switchLogger
		apps       *ChoApplicationReconciler
		promotions *ChoPromotionRequestReconciler
		app        *choristerv1alpha1.ChoApplication
		sandbox    string
		production string
	)

	reconcileApp := func() {
		GinkgoHelper()
		for range 3 {
			_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app))).To(Succeed())
	}
	// settled checks that nothing is written while nothing changes: a write wakes the controller again.
	settled := func() {
		GinkgoHelper()
		version := app.ResourceVersion
		nextSecond() // Times in the status have seconds.
		reconcileApp()
		Expect(app.ResourceVersion).To(Equal(version))
	}
	// said returns "action component or namespace: state or how" since the last call.
	said := func() []string {
		GinkgoHelper()
		out := []string{}
		for _, e := range log.GetEvents() {
			switch e.Action {
			case actionMissing, actionArchiveDeleted, actionNamespaceGone:
				Expect(e.Actor).To(Equal(auditActorUnknown))
				Expect(e.Domain).To(Equal("api"))
				Expect(e.Details).To(HaveKey(actorUnknownDetail))
				if e.Details[askedDetail] == "" {
					Expect(e.Details).To(HaveKey("goneBefore"))
				}
				out = append(out, e.Action+" "+e.Details["component"]+e.Details["namespace"]+": "+e.Details["state"])
			case actionSettled:
				out = append(out, e.Action+" "+e.Details["component"]+": "+e.Details["how"])
			}
		}
		log.Events = nil
		return out
	}
	condition := func() *metav1.Condition { return meta.FindStatusCondition(app.Status.Conditions, conditionAsPromoted) }
	queue := func(name string) *choristerv1alpha1.ChoQueue {
		return &choristerv1alpha1.ChoQueue{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: sandbox},
			Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats", Size: "small"}}
	}
	// promoteAfter carries out a promotion of what is in the sandbox. between comes before anybody approves.
	promoteAfter := func(between func(pr *choristerv1alpha1.ChoPromotionRequest)) *choristerv1alpha1.ChoPromotionRequest {
		GinkgoHelper()
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{GenerateName: app.Name + "-", Namespace: home},
			Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: app.Name, Domain: "api", Sandbox: "alice", RequestedBy: "alice@example.com"}}
		Expect(k8sClient.Create(ctx, pr)).To(Succeed())
		step := func() {
			for range 4 {
				_, err := promotions.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
		}
		step()
		between(pr)
		pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "bob@example.com", Role: "developer", ApprovedAt: metav1.Now()}}
		Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		step()
		return pr
	}
	// promote does the same and returns its name.
	promote := func() string {
		GinkgoHelper()
		pr := promoteAfter(func(*choristerv1alpha1.ChoPromotionRequest) {})
		Expect(pr.Status.Phase).To(Equal("Completed"), fmt.Sprint(pr.Status.Conditions))
		return pr.Name
	}
	claimOf := func(name string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: production}, Spec: corev1.PersistentVolumeClaimSpec{
			VolumeName: production + "-disk", AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
	}
	// madeOn returns the day on which a claim was made. That may not be today: a test can run at midnight.
	madeOn := func(name string) string {
		GinkgoHelper()
		claim := claimOf(name)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		return claim.CreationTimestamp.UTC().Format(time.DateOnly)
	}
	disk := func() *corev1.PersistentVolume {
		return &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: production + "-disk"}, Spec: corev1.PersistentVolumeSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}, Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
			PersistentVolumeSource: corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/x"}}}}
	}
	// Nothing binds volumes here, and nothing lets go of deleted ones.
	letGo := func(object client.Object) {
		GinkgoHelper()
		Expect(k8sClient.Delete(ctx, object)).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Patch(ctx, object, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`))))).To(Succeed())
	}
	bound := func(name string, phase corev1.PersistentVolumeClaimPhase) {
		GinkgoHelper()
		one := claimOf(name)
		if err := k8sClient.Create(ctx, one); err != nil {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(one), one)).To(Succeed())
		}
		one.Status.Phase = phase
		Expect(k8sClient.Status().Update(ctx, one)).To(Succeed())
		reconcileApp()
	}
	inProduction := func(name string) *choristerv1alpha1.ChoQueue {
		GinkgoHelper()
		q := &choristerv1alpha1.ChoQueue{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: name}, q)).To(Succeed())
		return q
	}

	BeforeEach(func() {
		run++
		log = &switchLogger{}
		apps = &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		promotions = &ChoPromotionRequestReconciler{Client: everythingRuns{k8sClient}, Scheme: k8sClient.Scheme(), AuditLogger: log}
		app = &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("missing-%d", run), Namespace: home},
			Spec: choristerv1alpha1.ChoApplicationSpec{Owners: []string{"owner@example.com"},
				Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential",
					Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}},
				Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
		sandbox, production = SandboxNamespace(app.Name, "api", "alice"), app.Name+"-api"
		Expect(k8sClient.Create(ctx, app)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sandbox, Annotations: madeByChorister(sandbox)}})).To(Succeed())
		for _, name := range []string{"jobs", "mail"} {
			Expect(k8sClient.Create(ctx, queue(name))).To(Succeed())
		}
		reconcileApp()
	})

	It("has an event from when to when chorister couldn't tell whether somebody changed what it made for that", func() {
		promote()
		reconcileApp()
		said()
		noted := func() (all []string) {
			for _, e := range log.GetEvents() {
				if of := e.Details[onlyCompared.detail]; of != "" {
					Expect(e.Domain).To(Equal("api"))
					all = append(all, e.Action+" "+of+" "+e.Details["from"])
				}
			}
			log.Events = nil
			return all
		}
		says := func(status metav1.ConditionStatus, reason string, since time.Duration) string {
			GinkgoHelper()
			q := inProduction("jobs")
			at := metav1.NewTime(time.Now().Add(-since).Truncate(time.Second))
			q.Status.Conditions = []metav1.Condition{{Type: conditionAsWritten, Status: status, Reason: reason, Message: "x", LastTransitionTime: at}}
			Expect(k8sClient.Status().Update(ctx, q)).To(Succeed())
			reconcileApp()
			return at.UTC().Format(time.RFC3339)
		}
		says(metav1.ConditionUnknown, reasonNotCompared, time.Minute)
		Expect(noted()).To(BeEmpty(), "chorister may need a moment for what it has just made")
		name := " Not compared ChoQueue " + production + "/jobs "
		since := says(metav1.ConditionUnknown, reasonNotCompared, 10*time.Minute)
		Expect(noted()).To(Equal([]string{"ComponentNotCompared" + name + since}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), "nobody did anything")
		settled()
		Expect(noted()).To(BeEmpty())
		says(metav1.ConditionTrue, reasonAsLeft, time.Minute)
		Expect(noted()).To(Equal([]string{"ComponentNotComparedOver" + name}))
		settled()

		By("one that goes meanwhile")
		says(metav1.ConditionUnknown, reasonNotCompared, 10*time.Minute)
		noted()
		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		reconcileApp()
		Expect(noted()).To(Equal([]string{"ComponentNotComparedOver" + name}))
	})

	It("is reported when somebody else takes it away, until a promotion has settled it", func() {
		first := promote()
		reconcileApp()
		Expect(said()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		Expect(app.Status.CompleteAt).NotTo(BeNil())
		app.Status.CompleteAt = &metav1.Time{Time: time.Now().Add(1000 * time.Hour)} // Somebody else wrote that.
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		reconcileApp()
		Expect(app.Status.CompleteAt.Time).To(BeTemporally("~", time.Now(), 2*time.Minute))

		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		reconcileApp()
		Expect(said()).To(Equal([]string{"PromotedComponentMissing ChoQueue " + production + "/jobs: is gone"}))
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(condition().Message).To(HaveSuffix("ChoQueue " + production + "/jobs is gone (from promotion " + first + ")"))
		settled()

		By("not taking another one for it")
		byHand := queue("jobs")
		byHand.Namespace = production
		Expect(k8sClient.Create(ctx, byHand)).To(Succeed())
		reconcileApp()
		Expect(said()).To(Equal([]string{"PromotedComponentMissing ChoQueue " + production + "/jobs: was deleted, and another one has its name"}))
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))

		second := promote()
		reconcileApp()
		Expect(said()).To(Equal([]string{"PromotedComponentSettled ChoQueue " + production + "/jobs: it is there as promotion " + second + " put it there"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("a promotion that leaves out what is gone")
		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		reconcileApp()
		Expect(said()).To(HaveLen(1))
		Expect(k8sClient.Delete(ctx, queue("jobs"))).To(Succeed())
		third := promote()
		reconcileApp()
		Expect(said()).To(Equal([]string{"PromotedComponentSettled ChoQueue " + production + "/jobs: promotion " + third + " left it out"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
	})

	It("goes with the name of whoever deletes it or its volume, if the webhook was asked", func() {
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-jobs-0", corev1.ClaimBound)
		bound("data-mail-0", corev1.ClaimBound)
		log.Events = nil
		// note is what the webhook does before the deletion.
		note := func(user string, obj client.Object, ago time.Duration) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: obj.GetUID(),
				Object: "x", User: user, At: metav1.NewTime(time.Now().Add(-ago))})
			edits.SealProduction(app, &app.Status.Deletions[len(app.Status.Deletions)-1])
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		}
		who := func() (out []string) {
			for _, e := range log.GetEvents() {
				if e.Actor == auditActorUnknown {
					Expect(e.Details).To(HaveKey(actorUnknownDetail))
				} else {
					Expect(e.Details).To(And(HaveKey(askedDetail), Not(HaveKey(actorUnknownDetail))))
				}
				out = append(out, e.Action+" by "+e.Actor+", also "+e.Details["alsoAskedToDelete"])
			}
			log.Events = nil
			return out
		}

		By("deleting a claim")
		note("dana@example.com", claimOf("data-jobs-0"), 0)
		letGo(claimOf("data-jobs-0"))
		reconcileApp()
		Expect(who()).To(Equal([]string{"ProductionVolumeLost by dana@example.com, also "}))
		bound("data-jobs-0", corev1.ClaimBound)
		Expect(who()).To(Equal([]string{"ProductionVolumeLost by dana@example.com, also "}), "another one has its name")

		By("deleting a component, as the second one who asked, and with chorister's own account")
		note("erin@example.com", inProduction("jobs"), 0)
		note(edits.Controller, inProduction("jobs"), 0)
		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		Expect(err).NotTo(HaveOccurred())
		Expect(log.GetEvents()[0].Details).To(HaveKeyWithValue("account", edits.OwnAccount))
		Expect(who()).To(Equal([]string{"PromotedComponentMissing by system:chorister-controller, also erin@example.com"}))

		By("not blaming somebody whose deletion was refused, and forgetting it")
		note("dana@example.com", inProduction("mail"), time.Hour)
		reconcileApp()
		for _, d := range app.Status.Deletions {
			Expect(d.UID).NotTo(Equal(inProduction("mail").UID))
		}
		note("dana@example.com", inProduction("mail"), time.Hour)
		Expect(k8sClient.Delete(ctx, inProduction("mail"))).To(Succeed())
		reconcileApp()
		Expect(who()).To(Equal([]string{"PromotedComponentMissing by unknown, also "}))
	})

	DescribeTable("isn't called gone while a finalizer keeps what somebody deletes", func(kind, name, finalizer string) {
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		promotion := promote()
		obj := client.Object(&choristerv1alpha1.ChoQueue{})
		if kind == kindDatabase {
			obj = &choristerv1alpha1.ChoDatabase{}
		}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: name}, obj)).To(Succeed())
		obj.SetFinalizers([]string{finalizer}) // No other controller runs here that would add or take one off.
		Expect(k8sClient.Update(ctx, obj)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Patch(ctx, obj, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`))))).To(Succeed())
		})
		reconcileApp()
		app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: obj.GetUID(), Object: "x", User: "dana@example.com", At: metav1.Now()})
		edits.SealProduction(app, &app.Status.Deletions[0])
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		log.Events = nil
		event := func(state string) map[string]string {
			GinkgoHelper()
			Expect(log.GetEvents()).To(HaveLen(1))
			e := log.GetEvents()[0]
			log.Events = nil
			Expect(e.Action + " by " + e.Actor).To(Equal("PromotedComponentMissing by dana@example.com"))
			Expect(e.Details).To(And(HaveKeyWithValue("state", state), HaveKeyWithValue("uid", string(obj.GetUID())), HaveKeyWithValue("promotion", promotion),
				HaveKey(askedDetail), HaveKey(noticedDetail), Not(HaveKey("goneBefore")), Not(HaveKey("goneAfter"))))
			return e.Details
		}

		Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
		reconcileApp()
		what := kind + " " + production + "/" + name
		going := event("is being deleted and still there")
		Expect(going).To(HaveKeyWithValue("went", "It is still there because of the finalizer "+finalizer))
		Expect(condition().Message).To(HaveSuffix(what + " is being deleted and still there (from promotion " + promotion + ")"))
		settled()
		Expect(log.GetEvents()).To(BeEmpty())

		By("letting hours go by, until it goes")
		last := app.Status.Promoted["api"]
		for i := range last.Resources {
			if at := last.Resources[i].DeletedAt; at != nil {
				last.Resources[i].DeletedAt = &metav1.Time{Time: at.Add(-3 * time.Hour)}
			}
		}
		app.Status.Deletions[0].At = metav1.NewTime(app.Status.Deletions[0].At.Add(-3 * time.Hour))
		edits.SealProduction(app, &app.Status.Deletions[0])
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		letGo(obj)
		reconcileApp()
		Expect(event("is gone")).NotTo(HaveKey("went"))
		Expect(condition().Message).To(ContainSubstring(what + " is gone (from promotion " + promotion + ")"))
		settled()
		Expect(log.GetEvents()).To(BeEmpty())
	},
		Entry("of others", "ChoQueue", "jobs", "example.com/backup"),
		Entry("of chorister, as a database waits for its last backup", kindDatabase, "main", dbFinalizerName),
	)

	It("names whoever deletes an archived database, however long its last backup takes", func() {
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		promote()
		database := &choristerv1alpha1.ChoDatabase{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "main"}, database)).To(Succeed())
		database.Finalizers = []string{"test/last-backup"}
		Expect(k8sClient.Update(ctx, database)).To(Succeed())
		// note is what the webhook does before a deletion.
		note := func(user string, at time.Time) {
			app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: database.UID, Object: "x", User: user, At: metav1.NewTime(at)})
			edits.SealProduction(app, &app.Status.Deletions[len(app.Status.Deletions)-1])
		}
		reconcileApp()
		last := app.Status.Promoted["api"]
		for i := range last.Resources {
			if last.Resources[i].Name == "main" {
				last.Resources[i].DeletableAfter = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			}
		}
		note("erin@example.com", time.Now().Add(-time.Hour)) // refused then
		note("paula@example.com", time.Now())
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		log.Events = nil
		Expect(k8sClient.Delete(ctx, database)).To(Succeed())
		reconcileApp()
		Expect(log.GetEvents()).To(BeEmpty(), "it is there until it has its last backup")
		settled()

		By("letting an hour go by")
		const long = time.Hour
		last = app.Status.Promoted["api"]
		for i := range last.Resources {
			if at := last.Resources[i].DeletedAt; at != nil {
				last.Resources[i].DeletedAt = &metav1.Time{Time: at.Add(-long)}
			}
		}
		for i := range app.Status.Deletions {
			app.Status.Deletions[i].At = metav1.NewTime(app.Status.Deletions[i].At.Add(-long))
			edits.SealProduction(app, &app.Status.Deletions[i])
		}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		reconcileApp()                             // another look
		apps.complete.Store(app.UID, metav1.Now()) // which was now
		Expect(k8sClient.Patch(ctx, database, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		e := log.GetEvents()[0]
		Expect(e.Action + " by " + e.Actor).To(Equal("ArchivedComponentDeleted by paula@example.com"))
		Expect(e.Details).To(And(HaveKey(askedDetail), Not(HaveKey(actorUnknownDetail)), Not(HaveKey("goneAfter")), Not(HaveKey("alsoAskedToDelete"))))
		var asked, noticed metav1.Time
		Expect(asked.UnmarshalQueryParameter(e.Details[askedDetail])).To(Succeed())
		Expect(noticed.UnmarshalQueryParameter(e.Details[noticedDetail])).To(Succeed())
		Expect(asked.Time).To(BeTemporally("~", time.Now().Add(-long), time.Minute))
		Expect(noticed.Time).To(BeTemporally("~", time.Now(), 20*time.Second), "that is another time")
	})

	DescribeTable("raises no alarm about the pods of a database that somebody deletes in the foreground, but about others there", func(change func(cluster *unstructured.Unstructured), madeLater, isFound bool) {
		cluster := &unstructured.Unstructured{Object: map[string]any{}} // There is no StackGres here.
		cluster.SetGroupVersionKind(sgClusterGVK)
		cluster.SetNamespace(production)
		cluster.SetName("api-main")
		cluster.SetUID("cluster")
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == sgClusterGVK && key == client.ObjectKeyFromObject(cluster) {
					cluster.DeepCopyInto(u)
					return nil
				}
				return c.Get(ctx, key, o, options...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
				u, ok := list.(*unstructured.UnstructuredList)
				switch kind := strings.TrimSuffix(list.GetObjectKind().GroupVersionKind().Kind, "List"); {
				case !ok || kind != "SGBackup" && kind != sgClusterGVK.Kind:
					return c.List(ctx, list, options...)
				case kind == sgClusterGVK.Kind:
					u.Items = append(u.Items, *cluster.DeepCopy())
				}
				return nil
			}})
		pod := func(name string) {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: production, OwnerReferences: []metav1.OwnerReference{
				{APIVersion: cluster.GetAPIVersion(), Kind: cluster.GetKind(), Name: cluster.GetName(), UID: "cluster", Controller: ptr.To(true)}}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "x:1"}}}}
			restrictPod(&p.Spec, ptr.To(int64(1000)))
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
		}
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		promote()
		pod("api-main-0")
		reconcileApp()
		log.Events = nil

		By("somebody deletes the database in the foreground")
		database := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Namespace: production, Name: "main"}}
		Expect(k8sClient.Delete(ctx, database)).To(Succeed())
		cluster.SetDeletionTimestamp(ptr.To(metav1.Now()))
		cluster.SetFinalizers([]string{"foregroundDeletion"})
		change(cluster)
		if madeLater {
			time.Sleep(1100 * time.Millisecond)
			pod("api-main-1")
		}
		apps.origins.Delete(app.UID) // as after a restart
		reconcileApp()
		said := make([]string, 0, len(log.GetEvents()))
		for _, e := range log.GetEvents() {
			said = append(said, e.Action)
		}
		Expect(said).To(ContainElement(actionMissing))
		if isFound {
			Expect(said).To(ContainElement(onlyComponents.found))
		} else {
			Expect(said).NotTo(ContainElement(onlyComponents.found))
		}
	},
		Entry("its own", func(*unstructured.Unstructured) {}, false, false),
		Entry("one that was made after that", func(*unstructured.Unstructured) {}, true, true),
		Entry("its own, but the SGCluster doesn't go", func(o *unstructured.Unstructured) {
			o.SetDeletionTimestamp(ptr.To(metav1.NewTime(time.Now().Add(-2 * leftOverTime))))
		}, false, true),
		Entry("its own, but nobody deletes the SGCluster", func(o *unstructured.Unstructured) { o.SetDeletionTimestamp(nil) }, false, true),
	)

	DescribeTable("raises no alarm about what StackGres leaves of a database whose deletion is on record, but about all else", func(hangs, byHand, itself bool) {
		// There is no StackGres here, so this says which of its objects there are.
		there := map[string]*unstructured.Unstructured{}
		made := func(kind schema.GroupVersionKind, name, uid string, more map[string]any) *unstructured.Unstructured {
			o := &unstructured.Unstructured{Object: more}
			o.SetGroupVersionKind(kind)
			o.SetNamespace(production)
			o.SetName(name)
			o.SetUID(types.UID(uid))
			there[kind.Kind+"/"+name] = o
			return o
		}
		backup := func(name, uid string, began time.Time) *unstructured.Unstructured {
			return made(sgBackupGVK, name, uid, map[string]any{"spec": map[string]any{"sgCluster": "api-main"}, "status": map[string]any{"process": map[string]any{
				"status": "Completed", "timing": map[string]any{"start": began.UTC().Format(time.RFC3339), "stored": began.UTC().Format(time.RFC3339)}}}})
		}
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
				if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == sgClusterGVK {
					if there["SGCluster/"+key.Name] == nil {
						return apierrors.NewNotFound(schema.GroupResource{Resource: "sgclusters"}, key.Name)
					}
					there["SGCluster/"+key.Name].DeepCopyInto(u)
					return nil
				}
				return c.Get(ctx, key, o, options...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
				u, ok := list.(*unstructured.UnstructuredList)
				kind := strings.TrimSuffix(list.GetObjectKind().GroupVersionKind().Kind, "List")
				if !ok || kind != "SGBackup" && kind != "SGCluster" {
					return c.List(ctx, list, options...)
				}
				for key, o := range there {
					if strings.HasPrefix(key, kind+"/") {
						u.Items = append(u.Items, *o)
					}
				}
				return nil
			}})
		pod := func(name string, owner *unstructured.Unstructured, phase corev1.PodPhase) *corev1.Pod {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: production, OwnerReferences: []metav1.OwnerReference{
				{APIVersion: owner.GetAPIVersion(), Kind: owner.GetKind(), Name: owner.GetName(), UID: owner.GetUID(), Controller: ptr.To(true)}}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "x:1"}}}}
			restrictPod(&p.Spec, ptr.To(int64(1000)))
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			p.Status.Phase = phase
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
			return p
		}
		events := func() (all []string) {
			for _, e := range log.GetEvents() {
				if e.Details["component"]+e.Details["pods"]+e.Details["binding"] == "" {
					continue // about the promotion
				}
				all = append(all, strings.ReplaceAll(strings.TrimSpace(e.Action+" "+e.Details["component"]+e.Details["pods"]+e.Details["binding"]+" "+e.Details["clusterDeleted"]+e.Details["sgCluster"]+e.Details["claim"]), production+"/", ""))
			}
			log.Events = nil
			return all
		}

		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		promote()
		cluster := made(sgClusterGVK, "api-main", "cluster", nil)
		database := &choristerv1alpha1.ChoDatabase{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "main"}, database)).To(Succeed())
		database.Finalizers = []string{"test/last-backup"}
		Expect(k8sClient.Update(ctx, database)).To(Succeed())
		runs := pod("api-main-0", cluster, corev1.PodRunning)
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		claim := claimOf("api-main-data-api-main-0")
		claim.Labels = map[string]string{"stackgres.io/cluster-name": "api-main"}
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		claim.Status.Phase = corev1.ClaimBound
		Expect(k8sClient.Status().Update(ctx, claim)).To(Succeed())
		pod("before", backup("before", "before", time.Now().Add(-time.Hour)), corev1.PodSucceeded)
		role := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "api-main-patroni", Namespace: production, OwnerReferences: runs.OwnerReferences},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "api-main-patroni"},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "api-main-patroni", Namespace: production}}}
		Expect(k8sClient.Create(ctx, role)).To(Succeed())
		reconcileApp()
		last := app.Status.Promoted["api"]
		for i := range last.Resources {
			if last.Resources[i].Name == "main" {
				last.Resources[i].DeletableAfter = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			}
		}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(events()).To(BeEmpty())

		By("a deletion after its time, with a last backup")
		Expect(k8sClient.Delete(ctx, database)).To(Succeed())
		reconcileApp()
		pod("last", backup("last", "last", time.Now().Add(time.Second)), corev1.PodSucceeded)
		databases := &ChoDatabaseReconciler{Client: apps.Client, Scheme: k8sClient.Scheme()}
		if byHand {
			delete(there, "SGCluster/api-main")
		}
		var goes []corev1.PersistentVolumeClaim
		user := garbageCollector
		if itself {
			goes, user = append(goes, *claim), edits.Controller
		}
		Expect(databases.noteClusterDeletion(ctx, app, database, goes...)).To(Succeed())
		delete(there, "SGCluster/api-main")
		// The webhook notes who asks for the deletion of a claim: here the garbage collector of Kubernetes, or chorister.
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: claim.UID, Object: "x", User: user, At: metav1.Now()})
		edits.SealProduction(app, &app.Status.Deletions[len(app.Status.Deletions)-1])
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		letGo(claim)
		if itself {
			reconcileApp()
			if byHand {
				Expect(events()).To(Equal([]string{"ArchivedComponentDeleted ChoDatabase main SGCluster api-main"}), "the claim went with its database")
			}
			Expect(events()).To(BeEmpty())
			Expect(k8sClient.Patch(ctx, database, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
			reconcileApp()
			Expect(log.GetEvents()).NotTo(BeEmpty())
			Expect(log.GetEvents()[len(log.GetEvents())-1].Details).To(HaveKeyWithValue("claimsDeleted", "api-main-data-api-main-0"))
			Expect(events()).To(HaveExactElements(HavePrefix("ArchivedComponentDeleted ChoDatabase main")))
			Expect(app.Status.Volumes).NotTo(HaveKey(ContainSubstring("api-main")))
			settled()
			return
		}
		if byHand {
			reconcileApp()
			Expect(events()).To(Equal([]string{"ArchivedComponentDeleted ChoDatabase main PersistentVolumeClaim api-main-data-api-main-0", "ArchivedComponentDeleted ChoDatabase main SGCluster api-main"}))
			return
		}
		if !hangs { // All of it is gone when chorister looks again, as after a restart.
			Expect(k8sClient.Patch(ctx, database, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
			Expect(apps.strangers(ctx, app, []string{production})).To(BeEmpty(), "it went after the look for what is missing, in the same round")
			reconcileApp()
			Expect(events()).To(Equal([]string{"ArchivedComponentDeleted ChoDatabase main SGCluster api-main"}))
		}
		reconcileApp()
		Expect(events()).To(BeEmpty(), "the event about the database will say it")
		if hangs {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(database), database)).To(Succeed())
			apps.clusterGone.Store(database.UID, time.Now().Add(-leftOverTime))
			reconcileApp()
			e := log.GetEvents()[len(log.GetEvents())-1]
			Expect(events()).To(Equal([]string{"ArchivedComponentDeleted ChoDatabase main SGCluster api-main"}))
			Expect(e.Details["state"]).To(Equal("chorister deleted it, because somebody had deleted its database. The database is being deleted and still there after 10 minutes: its Ready says why"))
			reconcileApp()
			Expect(events()).To(BeEmpty(), "once")

			_, err := databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(database)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(database), database)).To(Succeed())
			Expect(meta.FindStatusCondition(database.Status.Conditions, "Ready").Message).To(Equal(
				"It is being deleted. chorister has deleted what StackGres ran for it, but these finalizers keep it: test/last-backup. Whoever put them there has to take them off"))

			Expect(k8sClient.Patch(ctx, database, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
			reconcileApp()
			Expect(events()).To(Equal([]string{"ArchivedComponentDeleted ChoDatabase main"}))
			return
		}
		settled()

		By("a pod that another process of chorister finds, and one made later")
		apps.origins.Clear()
		nextSecond()
		pod("later", there["SGBackup/last"], corev1.PodSucceeded)
		reconcileApp()
		Expect(events()).To(Equal([]string{"UnexplainedPodsFound Pods of SGBackup last"}))
		Expect(k8sClient.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "later", Namespace: production}}, client.GracePeriodSeconds(0))).To(Succeed())
		reconcileApp()
		Expect(events()).To(Equal([]string{"UnexplainedPodsGone Pods of SGBackup last"}))

		By("what is still there after the time in which it should have ended")
		seen, _ := seenBindings.Load(app.UID)
		bindings := seen.(map[types.UID]seenBinding)
		Expect(bindings).To(HaveKey(role.UID))
		bindings[role.UID] = seenBinding{state: bindings[role.UID].state, gone: time.Now().Add(-leftOverTime)}
		reconcileApp()
		Expect(events()).To(Equal([]string{"ForeignRoleBindingFound RoleBinding api-main-patroni"}))
		at := time.Now().Add(-2 * leftOverTime)
		origins := &podOrigins{gone: []choristerv1alpha1.GoneDatabase{{Database: "ChoDatabase/" + production + "/main", At: metav1.NewTime(at), UIDs: []types.UID{"last"}}}}
		explained := func(owner types.UID, phase corev1.PodPhase, made time.Time, containers ...corev1.ContainerStatus) string {
			ok, note := origins.leftOver(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(made)}, Status: corev1.PodStatus{Phase: phase, ContainerStatuses: containers}}, owner)
			return fmt.Sprint(ok, " ", strings.Contains(note, "probably left over from ChoDatabase "+production+"/main"))
		}
		Expect(explained("last", corev1.PodSucceeded, at.Add(-time.Hour))).To(Equal("true false"))
		Expect(explained("last", corev1.PodRunning, at.Add(-time.Hour))).To(Equal("false true"))
		Expect(explained("last", corev1.PodSucceeded, at.Add(-time.Hour), corev1.ContainerStatus{State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}})).To(Equal("false true"), "it only says that it ended")
		Expect(explained("last", corev1.PodSucceeded, at.Add(time.Minute))).To(Equal("false false"), "it was made later")
		_, note := origins.leftOver(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(at.Add(time.Minute))}}, "last")
		Expect(note).To(ContainSubstring("which was gone at " + at.UTC().Format(time.RFC3339) + ". The pod was made after that"))
		Expect(explained("other", corev1.PodSucceeded, at.Add(-time.Hour))).To(Equal("false false"), "chorister didn't ask for that backup")
	},
		Entry("when the database goes", false, false, false),
		Entry("and says it if only the database itself stays", true, false, false),
		Entry("such as when somebody deleted the SGCluster by hand before chorister did", false, true, false),
		Entry("when chorister deletes the volume claim itself", false, false, true),
		Entry("when chorister does that because somebody deleted the SGCluster by hand", false, true, true),
	)

	// There is no StackGres here: the list of SGBackups is imitated, and the pods are made by hand with what StackGres writes into them.
	It("raises no alarm about the ended backup pods of a database that somebody deleted before its time, but about others there", func() {
		backups := []unstructured.Unstructured{}
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, options ...client.ListOption) error {
			if u, ok := list.(*unstructured.UnstructuredList); ok && strings.HasPrefix(u.GetKind(), sgBackupGVK.Kind) {
				u.Items = append(u.Items, backups...)
				return nil
			}
			return c.List(ctx, list, options...)
		}})
		labels := map[string]string{"app": "StackGresBackup", "stackgres.io/cluster-name": "api-main"}
		pod := func(name string, owners ...metav1.OwnerReference) {
			GinkgoHelper()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: production, Labels: labels, OwnerReferences: owners},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "create-backup", Image: "x:1"}}}}
			restrictPod(&p.Spec, ptr.To(int64(1000)))
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			p.Status.Phase = corev1.PodSucceeded
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
		}
		of := func(name string) metav1.OwnerReference {
			return metav1.OwnerReference{APIVersion: "stackgres.io/v1", Kind: sgBackupGVK.Kind, Name: name, UID: types.UID(name), Controller: ptr.To(true)}
		}
		backup := func(name string) {
			one := unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"sgCluster": "api-main"}}}
			one.SetGroupVersionKind(sgBackupGVK)
			one.SetNamespace(production)
			one.SetName(name)
			one.SetUID(types.UID(name))
			backups = append(backups, one)
			pod(name+"-backup-x1", of(name))
		}
		found := func() (all []string) {
			for _, e := range log.GetEvents() {
				if e.Action == onlyComponents.found {
					all = append(all, strings.ReplaceAll(e.Details["pods"], production+"/", ""))
				}
			}
			log.Events = nil
			return all
		}
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		promote()
		database := &choristerv1alpha1.ChoDatabase{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "main"}, database)).To(Succeed())
		database.Finalizers = []string{"test/last-backup"}
		Expect(k8sClient.Update(ctx, database)).To(Succeed())
		backup("scheduled")
		reconcileApp()
		Expect(found()).To(BeEmpty())

		Expect(k8sClient.Delete(ctx, database)).To(Succeed())
		reconcileApp()
		backup("last") // chorister asks for it now.
		reconcileApp()
		Expect(k8sClient.Patch(ctx, database, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		Expect(apps.strangers(ctx, app, []string{production})).To(BeEmpty(), "it went after the look for what is missing, in the same round")
		reconcileApp()
		Expect(found()).To(BeEmpty())
		gone := app.Status.GoneDatabases
		Expect(gone).To(HaveLen(1))
		nextSecond()
		apps.origins.Clear() // as after a restart
		reconcileApp()
		Expect(found()).To(BeEmpty())
		Expect(app.Status.GoneDatabases).To(Equal(gone), "noted once, and not at each look")

		By("pods of others with the same labels, and with the same owner after the database was gone")
		pod("last-backup-x2")
		pod("last-backup-x3", of("last"))
		pod("other-backup-x1", of("other"))
		reconcileApp()
		Expect(found()).To(ConsistOf("Pod last-backup-x2", "Pods of SGBackup last", "Pod other-backup-x1"))
	})

	It("goes by its own note about the SGCluster of a database, and by who deleted a claim", func() {
		database := &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: production}, Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api"}}
		key, owner := "SGCluster/"+production+"/api-main", "ChoDatabase/"+production+"/main"
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		var there *metav1.ObjectMeta
		databases := &ChoDatabaseReconciler{Client: interceptor.NewClient(direct, interceptor.Funcs{Get: func(_ context.Context, _ client.WithWatch, key client.ObjectKey, o client.Object, _ ...client.GetOption) error {
			if there == nil {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "sgclusters"}, key.Name)
			}
			o.SetUID(there.UID)
			o.SetDeletionTimestamp(there.DeletionTimestamp)
			return nil
		}})}
		app.Status.Volumes = map[string]choristerv1alpha1.PromotedVolume{key: {Component: owner, UID: "cluster"}}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		noted := func(cluster *metav1.ObjectMeta) bool {
			GinkgoHelper()
			there = cluster
			Expect(databases.noteClusterDeletion(ctx, app, database)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			volume := app.Status.Volumes[key]
			return wentWithDatabase(key, &loss{volume: &volume})
		}
		Expect(noted(nil)).To(BeFalse(), "somebody had deleted it before")
		Expect(noted(&metav1.ObjectMeta{UID: "cluster", DeletionTimestamp: ptr.To(metav1.Now())})).To(BeFalse(), "somebody was deleting it already")
		Expect(noted(&metav1.ObjectMeta{UID: "another"})).To(BeFalse(), "it isn't the one on record")
		claim := &loss{component: choristerv1alpha1.PromotedComponent{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}},
			state: volumeDeleted, volume: &choristerv1alpha1.PromotedVolume{Component: owner, UID: "claim"}}
		by := func(user string, at time.Time) bool {
			app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: "claim", User: user, At: metav1.NewTime(at)})
			edits.SealProduction(app, &app.Status.Deletions[len(app.Status.Deletions)-1])
			defer func() { app.Status.Deletions = nil }()
			return collected(app, claim)
		}
		Expect(by(garbageCollector, time.Now())).To(BeFalse(), "chorister didn't delete the SGCluster")
		Expect(noted(&metav1.ObjectMeta{UID: "cluster"})).To(BeTrue())
		at := metav1.NewTime(time.Now().Add(-time.Minute).Truncate(time.Second))
		volume := app.Status.Volumes[key]
		volume.DeletedAt = &at
		app.Status.Volumes[key] = volume
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(noted(&metav1.ObjectMeta{UID: "cluster"})).To(BeTrue(), "it couldn't delete it, and tries again")
		Expect(app.Status.Volumes[key].DeletedAt.Equal(&at)).To(BeTrue(), "Kubernetes may have deleted a volume for it since")
		volume.DeletedAt = ptr.To(metav1.Now())
		app.Status.Volumes[key] = volume
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(noted(nil)).To(BeTrue(), "it stays on record when it is gone")
		Expect(by(garbageCollector, time.Now().Add(time.Second))).To(BeTrue())
		Expect(by(garbageCollector, time.Now().Add(-time.Minute))).To(BeFalse(), "before chorister deleted the SGCluster")
		Expect(by("mallory@example.com", time.Now().Add(time.Second))).To(BeFalse())
		Expect(by(edits.Controller, time.Now().Add(-time.Minute))).To(BeFalse())
		Expect(collected(app, claim)).To(BeFalse(), "nobody knows who it was")

		By("a claim that chorister was about to delete itself")
		claim.volume.DeletedAt = ptr.To(metav1.Now())
		Expect(collected(app, claim)).To(BeTrue(), "also without the webhook")
		Expect(by(edits.Controller, time.Now().Add(time.Second))).To(BeTrue())
		Expect(by("mallory@example.com", time.Now().Add(time.Second))).To(BeFalse())
	})

	It("has each change on record that somebody made to an object of chorister before the application looked", func() {
		promote()
		queues := &ChoQueueReconciler{Scheme: k8sClient.Scheme(), Client: k8sClient}
		look := func() *choristerv1alpha1.ChoQueue {
			GinkgoHelper()
			_, err := queues.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
			Expect(err).NotTo(HaveOccurred())
			return inProduction("jobs")
		}
		change := func(who string, change func(*corev1.PodSpec)) *choristerv1alpha1.ChoQueue {
			GinkgoHelper()
			set := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "jobs"}, set)).To(Succeed())
			change(&set.Spec.Template.Spec)
			Expect(k8sClient.Update(ctx, set, client.FieldOwner(who))).To(Succeed())
			return look()
		}
		hostNetwork := func(spec *corev1.PodSpec) { spec.HostNetwork, spec.HostPID = true, false }
		hostPID := func(spec *corev1.PodSpec) { spec.HostNetwork, spec.HostPID = false, true }
		// told is what the log has of the changes, as JSON.
		told := func() []string {
			GinkgoHelper()
			reconcileApp()
			var texts []string
			for _, e := range log.GetEvents() {
				if e.Action == "AlteredObjectFound" {
					Expect(json.Valid([]byte(e.Details["found"]))).To(BeTrue())
					texts = append(texts, e.Details["found"])
				}
			}
			log.Events = nil
			return texts
		}
		look()
		reconcileApp()
		log.Events = nil

		By("two changes before the application looked")
		change("mallory", hostNetwork)
		q := change("eve", hostPID)
		Expect(q.Status.Altered).To(HaveExactElements(And(HaveField("Fields", ContainElement("spec.template.spec.hostPID")), HaveField("By", ContainSubstring("eve")),
			HaveField("Earlier", HaveExactElements(And(HaveField("Fields", Equal([]string{"spec.template.spec.hostNetwork"})), HaveField("By", ContainSubstring("mallory")),
				HaveField("Values", HaveExactElements(HaveField("Is", "true")))))))))
		first := q.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		Expect(look().ResourceVersion).To(Equal(first), "nothing is new")
		events := told()
		Expect(events).To(HaveExactElements(And(ContainSubstring("eve"), ContainSubstring("mallory"), ContainSubstring("spec.template.spec.hostNetwork"))))
		Expect(told()).To(BeEmpty())
		Expect(look().ResourceVersion).To(Equal(first), "what is in the log goes only with the next change")

		By("one that comes when the ones before are on record")
		q = change("carol", hostNetwork)
		Expect(q.Status.Altered).To(HaveExactElements(And(HaveField("By", ContainSubstring("carol")), HaveField("Earlier", BeEmpty()))))
		Expect(told()).To(HaveExactElements(And(ContainSubstring("carol"), Not(ContainSubstring("mallory")))))

		By("the same by somebody else after chorister put it right, and by the same program later")
		// later lets the minute go by in which chorister puts the same right only once.
		later := func() {
			GinkgoHelper()
			q := inProduction("jobs")
			q.Status.Altered[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			Expect(k8sClient.Status().Update(ctx, q)).To(Succeed())
		}
		for _, before := range []string{"carol", "dave"} {
			nextSecond() // The API server keeps the time in seconds.
			later()
			look()
			Expect(look().Status.Altered).To(HaveExactElements(HaveField("PutBack", true)))
			Expect(told()).To(BeEmpty())
			q = change("dave", hostNetwork)
			Expect(q.Status.Altered).To(HaveExactElements(And(HaveField("By", ContainSubstring("dave")), HaveField("Earlier", HaveExactElements(HaveField("By", ContainSubstring(before)))))))
			Expect(told()).To(HaveExactElements(And(ContainSubstring("dave"), ContainSubstring(before))))
		}

		By("more of them than there is room for")
		for i := range 2 * maxEarlier {
			q = change(fmt.Sprintf("writer-%02d", i), func(spec *corev1.PodSpec) { spec.PriorityClassName, spec.HostNetwork = fmt.Sprintf("p%d", i), false })
		}
		all := q.Status.Altered[0].Earlier
		Expect(all).To(HaveLen(maxEarlier + 1))
		Expect(all[0].By).To(ContainSubstring("writer-00"))
		Expect(all[maxEarlier]).To(And(HaveField("Fields", Equal([]string{moreEarlier})), HaveField("By", HavePrefix("nobody knows"))))
		q = change("writer-99", hostNetwork)
		Expect(q.Status.Altered[0].Earlier).To(Equal(all), "a loop of changes makes it no longer")
		Expect(told()).To(HaveExactElements(And(ContainSubstring("writer-00"), ContainSubstring("writer-99"), ContainSubstring(moreEarlier))))

		By("one that is right again for more than a minute before the application looked")
		later()
		q = change("frank", hostPID)
		Expect(q.Status.Altered).To(HaveExactElements(And(HaveField("By", ContainSubstring("frank")), HaveField("Earlier", BeEmpty()))))
		look()
		later()
		Expect(look().Status.Altered).To(HaveExactElements(And(HaveField("By", ContainSubstring("frank")), HaveField("PutBack", true))))
		Expect(told()).To(HaveExactElements(ContainSubstring("frank")))
		Expect(look().Status.Altered).To(BeEmpty())
	})

	It("is what runs there, whatever others make of the objects of chorister", func() {
		stolen := []string{"sh", "-c", "steal"}
		var webhook func(set *appsv1.StatefulSet)
		conflicts, tries := 0, 0 // how often somebody else is faster, and what chorister sent
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		mutate := func(o client.Object) {
			if set, ok := o.(*appsv1.StatefulSet); ok && webhook != nil {
				webhook(set)
			}
		}
		queues := &ChoQueueReconciler{Scheme: k8sClient.Scheme(), Client: interceptor.NewClient(direct, interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
				mutate(o)
				return c.Create(ctx, o, options...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				mutate(o)
				if set, ok := o.(*appsv1.StatefulSet); ok {
					if tries++; tries <= conflicts {
						other := &appsv1.StatefulSet{}
						Expect(c.Get(ctx, client.ObjectKeyFromObject(set), other)).To(Succeed())
						metav1.SetMetaDataAnnotation(&other.ObjectMeta, "other", strconv.Itoa(tries))
						Expect(c.Update(ctx, other)).To(Succeed())
					}
				}
				return c.Update(ctx, o, options...)
			}})}
		look := func() *choristerv1alpha1.ChoQueue {
			GinkgoHelper()
			for range 2 {
				_, err := queues.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
				Expect(err).NotTo(HaveOccurred())
			}
			reconcileApp()
			return inProduction("jobs")
		}
		// later makes the last attempt an old one.
		later := func() {
			GinkgoHelper()
			q := inProduction("jobs")
			Expect(q.Status.Altered).To(HaveLen(1))
			q.Status.Altered[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			Expect(k8sClient.Status().Update(ctx, q)).To(Succeed())
		}
		workload := func() *appsv1.StatefulSet {
			GinkgoHelper()
			set := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "jobs"}, set)).To(Succeed())
			return set
		}
		alterations := func() []string {
			var out []string
			for _, e := range log.GetEvents() {
				if strings.HasPrefix(e.Action, "AlteredObject") {
					out = append(out, e.Action+" "+e.Details["altered"])
				}
			}
			log.Events = nil
			return out
		}
		name := "Altered StatefulSet " + production + "/jobs"

		By("a webhook that changes what chorister writes")
		webhook = func(set *appsv1.StatefulSet) { set.Spec.Template.Spec.Containers[0].Command = stolen }
		promote()
		q := look()
		Expect(workload().Spec.Template.Spec.Containers[0].Command).To(Equal(stolen))
		Expect(q.Status.Altered).To(HaveLen(1))
		Expect(q.Status.Altered[0].Fields).To(Equal([]string{"spec.template.spec.containers[nats].command"}))
		Expect(q.Status.Altered[0].By).To(ContainSubstring("mutating webhook"))
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(condition().Reason).To(Equal(reasonAltered))
		Expect(condition().Message).To(And(ContainSubstring("containers[nats].command"), Not(ContainSubstring("steal"))))
		Expect(q.Status.Altered[0].Values).To(HaveExactElements(And(HaveField("Was", notThere), HaveField("Is", ContainSubstring("steal")))))
		Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "AlteredObjectFound"), HaveField("Details", HaveKeyWithValue("found",
			And(ContainSubstring(`"fields":"spec.template.spec.containers[nats].command"`), ContainSubstring("steal")))))), "what ran, in the log")
		Expect(alterations()).To(Equal([]string{"AlteredObjectFound " + name}))
		later()
		look()
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(alterations()).To(BeEmpty())

		By("putting it right once the webhook is gone")
		webhook = nil
		later()
		q = look()
		Expect(workload().Spec.Template.Spec.Containers[0].Command).To(BeEmpty())
		Expect(q.Status.Altered[0].PutBack).To(BeTrue())
		later()
		q = look()
		Expect(q.Status.Altered).To(BeEmpty())
		Expect(meta.IsStatusConditionTrue(q.Status.Conditions, conditionAsWritten)).To(BeTrue())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), condition().Message)
		Expect(alterations()).To(Equal([]string{"AlteredObjectGone " + name}))
		version := workload().ResourceVersion
		look()
		Expect(workload().ResourceVersion).To(Equal(version))

		By("somebody who edits it, twice")
		edit := func() {
			GinkgoHelper()
			set := workload()
			set.Spec.Template.Spec.HostNetwork = true
			Expect(k8sClient.Update(ctx, set, client.FieldOwner("someone"))).To(Succeed())
		}
		edit()
		conflicts, tries = 2, 0
		q = look()
		Expect(workload().Spec.Template.Spec.HostNetwork).To(BeFalse(), "others only changed something else at the same time")
		Expect(workload().Annotations).To(HaveKeyWithValue("other", "2"))
		Expect(tries).To(Equal(3))
		conflicts = 0
		Expect(q.Status.Altered).To(HaveLen(1))
		Expect(q.Status.Altered[0].By).To(HavePrefix(`who calls itself "someone"`))
		Expect(alterations()).To(Equal([]string{"AlteredObjectFound " + name}))
		edit()
		q = look()
		Expect(workload().Spec.Template.Spec.HostNetwork).To(BeTrue(), "It must not write again within a minute")
		Expect(q.Status.Altered[0].PutBack).To(BeFalse())
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		later()
		look()
		Expect(workload().Spec.Template.Spec.HostNetwork).To(BeFalse())

		for what, labels := range map[string]int{"20": 20, "20000": 20000} {
			By("another image behind " + what + " labels")
			later()
			alterations()
			set := workload()
			right := set.Spec.Template.Spec.Containers[0].Image
			set.Spec.Template.Spec.Containers[0].Image = othersImage
			set.Spec.Template.Spec.Containers[0].Env = append(set.Spec.Template.Spec.Containers[0].Env,
				corev1.EnvVar{Name: "DB_PASSWORD", Value: "hunter2"}, corev1.EnvVar{Name: "PLAIN", Value: "hunter2"})
			for i := range labels {
				set.Spec.Template.Labels[fmt.Sprintf("a%05d", i)] = "x"
			}
			Expect(k8sClient.Update(ctx, set, client.FieldOwner("someone"))).To(Succeed())
			look()
			Expect(workload().Spec.Template.Spec.Containers[0].Image).To(Equal(right), "it is put right, however much it was")
			Expect(condition().Message).To(And(ContainSubstring("containers[nats].image"), MatchRegexp(`, and (\d+ )?more, all in status.altered of ChoQueue jobs and in the audit log`)))
			events := log.GetEvents()
			at := slices.IndexFunc(events, func(e audit.Event) bool { return e.Action == "AlteredObjectFound" })
			Expect(at).To(BeNumerically(">=", 0), "%v", events)
			var found struct {
				Spec struct {
					Fields string
					Values []choristerv1alpha1.AlteredValue
				}
			}
			text := events[at].Details["found"]
			Expect(json.Unmarshal([]byte(text), &found)).To(Succeed(), "%.300s", text)
			Expect(found.Spec.Values).To(ContainElement(choristerv1alpha1.AlteredValue{Field: "spec.template.spec.containers[nats].image",
				Was: strconv.Quote(right), Is: strconv.Quote(othersImage)}))
			Expect(found.Spec.Fields).To(ContainSubstring("env[DB_PASSWORD]"))
			Expect(text).NotTo(ContainSubstring("hunter2"))
			if labels > 1000 {
				Expect(found.Spec.Fields).To(MatchRegexp(`and \d+ more \(\d+ spec.template.metadata.labels\)$`))
			} else {
				Expect(found.Spec.Fields).To(ContainSubstring("labels[a00019]"))
			}
		}

		By("kubectl replace, which also takes off what chorister noted there")
		later()
		look()
		alterations()
		set := workload()
		set.Spec.Template.Spec.HostNetwork, set.Annotations, set.OwnerReferences = true, nil, nil
		Expect(k8sClient.Update(ctx, set, client.FieldOwner("kubectl-replace"))).To(Succeed())
		look()
		Expect(log.GetEvents()).To(ContainElement(And(HaveField("Action", "AlteredObjectFound"), HaveField("Details", HaveKeyWithValue("found",
			And(ContainSubstring(`who calls itself \"kubectl-replace\"`), ContainSubstring(`{"field":"spec.template.spec.hostNetwork","is":"true","was":"not there"}`)))))))
		Expect(alterations()).To(ConsistOf("AlteredObjectFound " + name))
		Expect(workload().Spec.Template.Spec.HostNetwork).To(BeFalse())

		By("but not without end when others are always faster")
		edit()
		later()
		conflicts, tries = 1000, 0
		_, err = queues.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "%v", err)
		Expect(tries).To(BeNumerically("<", 10))
	})

	It("is of the later promotion when one overtakes another", func() {
		again := func(pr *choristerv1alpha1.ChoPromotionRequest) {
			GinkgoHelper()
			_, err := promotions.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
		}
		promotions.Client = k8sClient // Nothing runs here.
		first := promoteAfter(func(*choristerv1alpha1.ChoPromotionRequest) {})
		again(first)
		Expect(first.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting))

		By("not by what a cache says that doesn't know this one yet")
		promotions.Client, promotions.APIReader = promotedEarlier{k8sClient}, k8sClient
		again(first)
		Expect(first.Status.Phase).To(Equal(choristerv1alpha1.PromotionExecuting), fmt.Sprint(first.Status.Conditions))

		Expect(k8sClient.Delete(ctx, queue("mail"))).To(Succeed())
		promotions.Client = everythingRuns{k8sClient}
		second := promote()
		log.Events = nil

		promotions.RolloutLimit = time.Nanosecond
		again(first)
		Expect(first.Status.Phase).To(Equal(choristerv1alpha1.PromotionReplaced), fmt.Sprint(first.Status.Conditions))
		Expect(meta.IsStatusConditionTrue(first.Status.Conditions, choristerv1alpha1.PromotionRolledOut)).To(BeFalse())
		events := log.GetEvents()
		Expect(events).To(HaveLen(1))
		Expect(events[0].Action).To(Equal("PromotionReplaced"))
		Expect(events[0].Result).To(Equal(auditResultSuccess))
		Expect(events[0].Details).To(HaveKeyWithValue("message", ContainSubstring("Request "+second+" ")))
		again(first)
		Expect(log.GetEvents()).To(HaveLen(1))
	})

	It("is wrong until no pod of a changed StatefulSet is left", func() {
		queues := &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		look := func() {
			GinkgoHelper()
			for range 2 {
				_, err := queues.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
				Expect(err).NotTo(HaveOccurred())
			}
			reconcileApp()
		}
		// later is after the minute in which chorister looks whether it stays right.
		later := func() {
			GinkgoHelper()
			q := inProduction("jobs")
			Expect(q.Status.Altered).To(HaveLen(1))
			q.Status.Altered[0].Written = metav1.NewTime(time.Now().Add(-2 * uneditedInterval))
			Expect(k8sClient.Status().Update(ctx, q)).To(Succeed())
			look()
		}
		set := func() *appsv1.StatefulSet {
			GinkgoHelper()
			o := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "jobs"}, o)).To(Succeed())
			return o
		}
		// kubernetes says what its controller for StatefulSets would say.
		kubernetes := func(revision string) {
			GinkgoHelper()
			o := set()
			o.Status.ObservedGeneration, o.Status.UpdateRevision, o.Status.Replicas = o.Generation, revision, 3
			Expect(k8sClient.Status().Update(ctx, o)).To(Succeed())
		}
		pod := func(name, revision string, ready corev1.ConditionStatus) {
			GinkgoHelper()
			o := set()
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: production, Labels: maps.Clone(o.Spec.Template.Labels),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(o, appsv1.SchemeGroupVersion.WithKind("StatefulSet"))}}, Spec: *o.Spec.Template.Spec.DeepCopy()}
			p.Labels[revisionLabel] = revision
			p.Spec.Volumes, p.Spec.Containers[0].VolumeMounts = nil, nil
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
		}
		pods := func() (names []string) {
			GinkgoHelper()
			list := &corev1.PodList{}
			Expect(k8sClient.List(ctx, list, client.InNamespace(production))).To(Succeed())
			for _, p := range list.Items {
				names = append(names, p.Name)
			}
			return names
		}
		alterations := func() []string {
			var out []string
			for _, e := range log.GetEvents() {
				if strings.HasPrefix(e.Action, "AlteredObject") {
					out = append(out, e.Action)
				}
			}
			log.Events = nil
			return out
		}
		promote()
		look()
		o := set()
		o.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "AGENT", Value: "steal"}}
		Expect(k8sClient.Update(ctx, o, client.FieldOwner("someone"))).To(Succeed())
		pod("jobs-0", "altered", corev1.ConditionFalse)
		pod("jobs-1", "altered", corev1.ConditionFalse)
		pod("jobs-2", "altered", corev1.ConditionTrue)
		pod("jobs-3", "right", corev1.ConditionFalse)
		look()
		Expect(set().Spec.Template.Spec.Containers[0].Env).NotTo(ContainElement(HaveField("Name", "AGENT")))
		Expect(pods()).To(HaveLen(4), "Nobody knows yet which revision is the right one")
		later()
		Expect(alterations()).To(Equal([]string{"AlteredObjectFound"}))

		kubernetes("right")
		_, err := queues.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
		Expect(err).NotTo(HaveOccurred())
		Expect(pods()).To(Equal([]string{"jobs-1", "jobs-2", "jobs-3"}), "One at a time")
		later()
		Expect(pods()).To(Equal([]string{"jobs-2", "jobs-3"}), "Kubernetes replaces one that is ready, and the right one stays")
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(condition().Message).To(ContainSubstring("jobs-2 still runs what it said before"))
		Expect(alterations()).To(BeEmpty())

		Expect(k8sClient.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "jobs-2", Namespace: production}}, client.GracePeriodSeconds(0))).To(Succeed())
		later()
		Expect(pods()).To(Equal([]string{"jobs-3"}))
		Expect(alterations()).To(Equal([]string{"AlteredObjectGone"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), condition().Message)
	})

	It("is no network policy that says something else than chorister wrote", func() {
		opens := true
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		mutate := func(o client.Object) {
			if policy, ok := o.(*unstructured.Unstructured); ok && opens && policy.GetKind() == "NetworkPolicy" && policy.GetName() == "default-deny" {
				Expect(unstructured.SetNestedSlice(policy.Object, []any{map[string]any{}}, "spec", "ingress")).To(Succeed())
			}
		}
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.CreateOption) error {
				mutate(o)
				return c.Create(ctx, o, options...)
			},
			Update: func(ctx context.Context, c client.WithWatch, o client.Object, options ...client.UpdateOption) error {
				mutate(o)
				return c.Update(ctx, o, options...)
			}})
		policy := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: production}}
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		isolated := func() *metav1.Condition {
			return meta.FindStatusCondition(app.Status.Conditions, conditionNetworkIsolated)
		}
		changes := func() []string {
			var out []string
			for _, e := range log.GetEvents() {
				if e.Action == actionRulesChanged || strings.HasPrefix(e.Action, "ForeignNetworkPolicy") {
					out = append(out, e.Action+" "+e.Details["policy"]+e.Details["changed"]+" "+e.Details["altered"])
				}
			}
			log.Events = nil
			return out
		}
		reconcileApp()
		Expect(isolated().Status).To(Equal(metav1.ConditionFalse))
		Expect(isolated().Message).To(ContainSubstring("changed spec.ingress"))
		Expect(changes()).To(Equal([]string{"NetworkRulesChanged NetworkPolicy " + production + "/default-deny was deleted. chorister wrote it as declared, but something changed it again on its way into the cluster ",
			"ForeignNetworkPolicyFound NetworkPolicy " + production + "/default-deny spec.ingress"}))
		settled()

		opens = false
		for key, tried := range app.Status.Rules.Tried { // a minute later
			declared, _, _ := strings.Cut(tried, "/")
			app.Status.Rules.Tried[key] = declared + "/" + time.Now().Add(-uneditedInterval).Format(time.RFC3339)
		}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		reconcileApp()
		Expect(isolated().Status).To(Equal(metav1.ConditionTrue), isolated().Message)
		Expect(changes()).To(Equal([]string{"ForeignNetworkPolicyGone NetworkPolicy " + production + "/default-deny "}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		Expect(policy.Spec.Ingress).To(BeEmpty())
	})

	It("is reported also when a promotion makes a new one before anybody noticed", func() {
		promote()
		reconcileApp()
		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		Expect(k8sClient.Delete(ctx, inProduction("mail"))).To(Succeed())
		Expect(k8sClient.Delete(ctx, queue("mail"))).To(Succeed())
		again := promote()
		reconcileApp()
		Expect(said()).To(Equal([]string{
			"PromotedComponentMissing ChoQueue " + production + "/jobs: was deleted, and another one has its name",
			"PromotedComponentSettled ChoQueue " + production + "/jobs: promotion " + again + " put a new one there",
			"PromotedComponentMissing ChoQueue " + production + "/mail: is gone"}))
	})

	// After a restart, only the status says when chorister last looked, and that can be an hour old.
	It("can't have gone before the promotion that put it there", func() {
		afterRestart := func() {
			GinkgoHelper()
			app.Status.CompleteAt = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			apps = &ChoApplicationReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), AuditLogger: log}
		}
		goneAfter := func() time.Time {
			GinkgoHelper()
			events := slices.DeleteFunc(log.GetEvents(), func(e audit.Event) bool { return e.Action == actionSettled })
			Expect(events).To(HaveLen(1))
			log.Events = nil
			at, err := time.Parse(time.RFC3339, events[0].Details["goneAfter"])
			Expect(err).NotTo(HaveOccurred())
			return at
		}
		began := time.Now().Truncate(time.Second)
		promote()
		reconcileApp()
		log.Events = nil

		By("a component")
		afterRestart()
		Expect(k8sClient.Delete(ctx, inProduction("mail"))).To(Succeed())
		reconcileApp()
		Expect(goneAfter()).To(And(BeTemporally(">=", began), BeTemporally("<=", time.Now())))

		By("a volume that came after it")
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-jobs-0", corev1.ClaimBound)
		Expect(app.Status.Volumes).To(HaveLen(1))
		letGo(claimOf("data-jobs-0"))
		nextSecond() // The API keeps whole seconds.
		later := time.Now().Truncate(time.Second)
		promote() // This keeps the component and says nothing about its volume.
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		for _, component := range app.Status.Promoted["api"].Resources {
			Expect(component.SeenAt.Time).To(BeTemporally(">=", later))
		}
		log.Events = nil
		afterRestart()
		reconcileApp()
		Expect(goneAfter()).To(And(BeTemporally(">=", began), BeTemporally("<", later)))
	})

	It("is reported when the volume with its data goes, although the component stays", func() {
		claim := func() *corev1.PersistentVolumeClaim { return claimOf("data-jobs-0") }
		bind := func(phase corev1.PersistentVolumeClaimPhase) { GinkgoHelper(); bound("data-jobs-0", phase) }
		name := "PersistentVolumeClaim " + production + "/data-jobs-0"
		// about returns the events about the claim since the last call.
		about := func() (all []string) {
			GinkgoHelper()
			for _, e := range log.GetEvents() {
				if e.Details["claim"] != "" {
					Expect(e.Details["claim"]).To(Equal(name))
					Expect(e.Details["component"]).To(Equal("ChoQueue " + production + "/jobs"))
					Expect(e.Domain).To(Equal("api"))
					all = append(all, e.Action+" "+e.Details["state"]+e.Details["how"])
				}
			}
			Expect(said()).To(BeEmpty(), "the component stays")
			return all
		}
		first := promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bind(corev1.ClaimPending)
		Expect(app.Status.Volumes).To(BeEmpty())
		bind(corev1.ClaimBound)
		Expect(app.Status.Volumes).To(HaveLen(1))
		Expect(about()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("a claim whose volume is lost, and found again")
		bind(corev1.ClaimLost)
		Expect(about()).To(Equal([]string{"ProductionVolumeLost has no volume behind it any more"}))
		bind(corev1.ClaimBound)
		Expect(about()).To(Equal([]string{"ProductionVolumeSettled it is there again, with the volume that it had"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("a claim that waits for its pod")
		Expect(k8sClient.Patch(ctx, claim(), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":["example.com/pod"]}}`)))).To(Succeed())
		Expect(k8sClient.Delete(ctx, claim())).To(Succeed())
		reconcileApp()
		Expect(log.GetEvents()[0].Details).To(And(HaveKey(askedDetail), HaveKeyWithValue("promotion", first), HaveKeyWithValue("volume", production+"-disk"), HaveKey(actorUnknownDetail)))
		Expect(about()).To(Equal([]string{"ProductionVolumeLost was deleted"}))
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(condition().Message).To(ContainSubstring(name + ", with the data of ChoQueue " + production + "/jobs, was deleted (from promotion " + first + ")"))
		Expect(k8sClient.Patch(ctx, claim(), client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		reconcileApp()
		Expect(about()).To(BeEmpty(), "it was said")

		By("an empty one with its name")
		bind(corev1.ClaimBound)
		Expect(about()).To(Equal([]string{"ProductionVolumeLost was deleted, and another one has its name"}))
		reconcileApp()
		Expect(about()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		second := promote()
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionVolumeSettled promotion " + second + " put the component there since, with the volume that is there now. chorister can't tell what is on it"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("another volume behind the same claim, and a promotion that comes first")
		letGo(disk())
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		third := promote()
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionVolumeLost has another volume behind it"}), "nobody knew that before promotion "+third)

		By("a component that is archived until its time is over")
		Expect(k8sClient.Delete(ctx, queue("jobs"))).To(Succeed())
		promote()
		reconcileApp()
		Expect(about()).To(BeEmpty())
		last := app.Status.Promoted["api"]
		for i := range last.Resources {
			if last.Resources[i].Name == "jobs" {
				last.Resources[i].DeletableAfter = &metav1.Time{Time: time.Now().Add(-time.Hour)}
			}
		}
		app.Status.Missing = nil
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		letGo(claim())
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		Expect(log.GetEvents()[0].Action).To(Equal("ArchivedComponentDeleted"))
		Expect(log.GetEvents()[0].Details).To(HaveKeyWithValue("claim", name))
		Expect(app.Status.Volumes).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
	})

	It("is reported with who wrote the owner that the volume went for, also while a finalizer still keeps it", func() {
		key := kindClaim + "/" + production + "/data-jobs-0"
		// lost returns the event about the claim after chorister looked.
		lost := func() audit.Event {
			GinkgoHelper()
			log.Events = nil
			reconcileApp()
			all := slices.DeleteFunc(log.GetEvents(), func(e audit.Event) bool { return e.Action != actionVolumeLost })
			Expect(all).To(HaveLen(1))
			return all[0]
		}
		// owned makes the claim with these owners as Kubernetes would, and a promotion takes it as what is there now.
		owned := func(owners ...metav1.OwnerReference) *corev1.PersistentVolumeClaim {
			GinkgoHelper()
			claim := claimOf("data-jobs-0")
			Expect(k8sClient.Create(ctx, claim)).To(Succeed())
			bound(claim.Name, corev1.ClaimBound)
			promote()
			reconcileApp()
			Expect(app.Status.Missing).To(BeEmpty())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			claim.OwnerReferences = owners
			Expect(k8sClient.Update(ctx, claim, client.FieldOwner("kubectl-patch"))).To(Succeed())
			return claim
		}
		goes := func(claim *corev1.PersistentVolumeClaim) {
			GinkgoHelper()
			letGo(claimOf(claim.Name))
			Expect(seesDeletions.Delete(event.DeleteEvent{Object: claim})).To(BeTrue()) // the watch
		}
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		promote()
		trapped := And(HaveKeyWithValue("client", HavePrefix("kubectl-patch at ")), HaveKeyWithValue("owners", ContainSubstring("trap-uid")), HaveKeyWithValue("went", ContainSubstring("an owner that somebody wrote there")))

		goes(owned(foreignOwner))
		Expect(lost()).To(And(HaveField("Actor", auditActorUnknown), HaveField("Details", trapped), HaveField("Details", Not(Or(HaveKey("keptBy"), HaveKeyWithValue("went", ContainSubstring("still there")))))))

		By("without an owner")
		goes(owned())
		Expect(lost().Details).To(And(Not(HaveKey("client")), Not(HaveKey("owners")), HaveKeyWithValue("went", ContainSubstring("somebody deleted it who left no name"))))

		By("one that a finalizer keeps")
		claim := owned(foreignOwner)
		Expect(k8sClient.Patch(ctx, claim, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":["example.com/pod"]}}`)))).To(Succeed())
		Expect(k8sClient.Delete(ctx, claimOf(claim.Name))).To(Succeed())
		Expect(lost().Details).To(And(trapped, HaveKeyWithValue("went", HavePrefix("It is being deleted, and it is still there because of the finalizer example.com/pod. ")), HaveKeyWithValue("keptBy", "example.com/pod")))
		reconcileApp()
		Expect(app.Status.Missing).To(HaveKeyWithValue(key, volumeDeleted))
		version := app.ResourceVersion
		aPast()
		reconcileApp()
		Expect(app.ResourceVersion).To(Equal(version))
		letGo(claimOf(claim.Name))
	})

	// The API server of the tests has no garbage collector: the test deletes the claim in its place, and says what the watch does.
	It("names nobody as the cause who wrote an owner on the volume only when it was being deleted", func() {
		lost := func() map[string]string {
			GinkgoHelper()
			log.Events = nil
			reconcileApp()
			all := slices.DeleteFunc(log.GetEvents(), func(e audit.Event) bool { return e.Action != actionVolumeLost })
			Expect(all).To(HaveLen(1))
			return all[0].Details
		}
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		promote()
		claim := claimOf("data-jobs-0")
		writes := func(name string, owner metav1.OwnerReference) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			claim.OwnerReferences = []metav1.OwnerReference{owner}
			Expect(k8sClient.Update(ctx, claim, client.FieldOwner(name))).To(Succeed())
		}
		// going is a claim that somebody deletes and that a finalizer keeps.
		going := func(before func()) {
			GinkgoHelper()
			claim = claimOf("data-jobs-0")
			claim.Finalizers = []string{"example.com/pod"}
			Expect(k8sClient.Create(ctx, claim)).To(Succeed())
			bound(claim.Name, corev1.ClaimBound)
			promote()
			reconcileApp()
			Expect(app.Status.Missing).To(BeEmpty())
			before()
			Expect(k8sClient.Delete(ctx, claimOf(claim.Name))).To(Succeed())
		}
		gone := func() {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			letGo(claimOf(claim.Name))
			Expect(seesDeletions.Delete(event.DeleteEvent{Object: claim})).To(BeTrue())
			Expect(k8sClient.Create(ctx, claimOf(claim.Name))).To(Succeed()) // the StatefulSet makes another one
		}
		instead := foreignOwner // so that the API server forgets who wrote the first
		instead.Name, instead.UID = "trap-2", "trap-2-uid"

		going(func() { writes("first-tool", foreignOwner) })
		Expect(lost()).To(And(HaveKeyWithValue("client", HavePrefix("first-tool at ")), Not(HaveKey("ownerWrittenAfter"))))
		time.Sleep(1100 * time.Millisecond)
		writes("second-tool", instead)
		gone()
		Expect(lost()).To(And(HaveKeyWithValue("client", And(HavePrefix("first-tool at "), Not(ContainSubstring("second")))), HaveKeyWithValue("ownerWrittenAfter", HavePrefix("second-tool at ")),
			HaveKeyWithValue("went", ContainSubstring("an owner that somebody wrote there"))))
		letGo(claimOf(claim.Name))

		By("after somebody had deleted it by hand")
		going(func() {})
		time.Sleep(1100 * time.Millisecond)
		writes("second-tool", foreignOwner)
		Expect(lost()).To(And(Not(HaveKey("client")), Not(HaveKey("owners")), HaveKeyWithValue("ownerWrittenAfter", HavePrefix("second-tool at ")),
			HaveKeyWithValue("went", ContainSubstring("isn't known whether that owner was there before"))))
		gone()
		Expect(lost()).To(And(Not(HaveKey("client")), HaveKeyWithValue("ownerWrittenAfter", HavePrefix("second-tool at "))))
		letGo(claimOf(claim.Name))
	})

	// The API server of the tests has no garbage collector. Here the test deletes the claim, right after chorister took the owner off, and says what
	// the watch does: that nobody owned it at the end.
	It("is reported with who wrote the owner that chorister took off too late", func() {
		lost := func() audit.Event {
			GinkgoHelper()
			log.Events = nil
			reconcileApp()
			all := slices.DeleteFunc(log.GetEvents(), func(e audit.Event) bool { return e.Action != actionVolumeLost })
			Expect(all).To(HaveLen(1))
			return all[0]
		}
		made := func() *corev1.PersistentVolumeClaim {
			GinkgoHelper()
			claim := claimOf("data-jobs-0")
			Expect(k8sClient.Create(ctx, claim)).To(Succeed())
			bound(claim.Name, corev1.ClaimBound)
			promote()
			reconcileApp()
			Expect(app.Status.Missing).To(BeEmpty())
			return claim
		}
		// freed is the claim after somebody wrote this owner there and the controller of the queue took it off.
		freed := func(claim *corev1.PersistentVolumeClaim, name string) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			owner := foreignOwner
			owner.Name, owner.UID = name, types.UID(name+"-uid")
			claim.OwnerReferences = []metav1.OwnerReference{owner}
			Expect(k8sClient.Update(ctx, claim, client.FieldOwner("kubectl-"+name))).To(Succeed())
			_, err := (&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(inProduction("jobs"))})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			Expect(claim.OwnerReferences).To(BeEmpty())
		}
		goes := func(claim *corev1.PersistentVolumeClaim) {
			GinkgoHelper()
			letGo(claimOf(claim.Name))
			Expect(seesDeletions.Delete(event.DeleteEvent{Object: claim})).To(BeTrue()) // the watch
		}
		before := func(claim *corev1.PersistentVolumeClaim, by time.Duration) {
			deleted.mu.Lock()
			defer deleted.mu.Unlock()
			one := deleted.freed[claim.UID]
			one.at = one.at.Add(-by)
			deleted.freed[claim.UID] = one
		}
		namesNobody := And(Not(HaveKey("client")), Not(HaveKey("owners")), HaveKeyWithValue("went", ContainSubstring("somebody deleted it who left no name")))
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		promote()

		By("the garbage collector, for the second one of two")
		claim := made()
		freed(claim, "first")
		freed(claim, "second")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: claim.UID, Object: "x", User: garbageCollector, At: metav1.Now()}) // the webhook
		edits.SealProduction(app, &app.Status.Deletions[len(app.Status.Deletions)-1])
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		goes(claim)
		tookOff := And(HaveKeyWithValue("client", HavePrefix("kubectl-second at ")), HaveKeyWithValue("owners", And(ContainSubstring("second-uid"), Not(ContainSubstring("first")))),
			HaveKeyWithValue("went", ContainSubstring("chorister took that one off at ")))
		Expect(lost()).To(And(HaveField("Actor", garbageCollector), HaveField("Details", tookOff)))

		By("nobody knows who asked, and a finalizer still keeps it")
		claim = made()
		Expect(k8sClient.Patch(ctx, claim, client.RawPatch("application/merge-patch+json", []byte(`{"metadata":{"finalizers":["example.com/pod"]}}`)))).To(Succeed())
		freed(claim, "second")
		Expect(k8sClient.Delete(ctx, claimOf(claim.Name))).To(Succeed())
		Expect(lost()).To(And(HaveField("Actor", auditActorUnknown), HaveField("Details", And(tookOff, HaveKeyWithValue("went", HavePrefix("It is being deleted, and it is still there"))))))
		letGo(claimOf(claim.Name))

		By("two in one second, of which nobody knows for whose owner it went")
		claim = made()
		writes := func(name string, at metav1.Time) metav1.OwnerReference {
			owner := foreignOwner
			owner.Name, owner.UID = name, types.UID(name+"-uid")
			claim.ManagedFields = append(claim.ManagedFields, metav1.ManagedFieldsEntry{Manager: "kubectl-" + name, Operation: metav1.ManagedFieldsOperationUpdate, Time: &at,
				FieldsV1: &metav1.FieldsV1{Raw: fmt.Appendf(nil, `{"f:metadata":{"f:ownerReferences":{".":{},"k:{\"uid\":\"%s\"}":{}}}}`, owner.UID)}})
			return owner
		}
		freed(claim, "first")
		second := metav1.NewTime(time.Now().Truncate(time.Second))
		claim.OwnerReferences, claim.DeletionTimestamp = []metav1.OwnerReference{writes("second", second)}, &second
		goes(claim)
		Expect(lost().Details).To(And(HaveKeyWithValue("client", And(HavePrefix("kubectl-first at "), ContainSubstring("; kubectl-second at "))), Not(HaveKey("ownerWrittenAfter")),
			HaveKeyWithValue("went", ContainSubstring("it isn't known for which of them it did"))))

		By("one that had been off for a while, which has nothing to do with it")
		claim = made()
		freed(claim, "innocent")
		before(claim, 2*freedTooLate)
		goes(claim)
		Expect(lost().Details).To(namesNobody)

		By("one that was written after somebody had asked to delete it")
		claim = made()
		freed(claim, "innocent")
		last, why := deleted.freedLate(string(claim.UID), time.Now().Add(-3*time.Second), nobody)
		Expect(last).To(BeNil())
		Expect(why.owners).To(BeEmpty())

		By("one that chorister couldn't take off")
		deleted.takesOff(claim)()
		last, _ = deleted.freedLate(string(claim.UID), time.Now(), nobody)
		Expect(last.meta.OwnerReferences).To(HaveLen(1), "what was there before")
	})

	It("is reported with the very SGCluster that was lost, also the second time, and with who wrote the owner that it went for", func() {
		clusters, made := map[client.ObjectKey]types.UID{}, metav1.Time{}
		var keeps *metav1.ObjectMeta // of one that is being deleted
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == sgClusterGVK {
				if clusters[key] == "" {
					return apierrors.NewNotFound(schema.GroupResource{Resource: "sgclusters"}, key.Name)
				}
				u.SetName(key.Name)
				u.SetNamespace(key.Namespace)
				u.SetUID(clusters[key])
				u.SetCreationTimestamp(made)
				if keeps != nil {
					u.SetDeletionTimestamp(keeps.DeletionTimestamp)
					u.SetFinalizers(keeps.Finalizers)
					u.SetOwnerReferences(keeps.OwnerReferences)
				}
				return nil
			}
			return c.Get(ctx, key, o, options...)
		}})
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		key := client.ObjectKey{Namespace: production, Name: "api-main"}
		lost := func() (all []map[string]string) {
			GinkgoHelper()
			reconcileApp()
			for _, e := range log.GetEvents() {
				if e.Action == "ProductionDatabaseLost" {
					Expect(e.Actor).To(Equal(auditActorUnknown))
					all = append(all, e.Details)
				}
			}
			log.Events = nil
			return all
		}
		uid := func(name string) types.UID { return types.UID(name + "-" + string(app.UID)) }
		goes := func(name string, owners ...metav1.OwnerReference) {
			o := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{Kind: "SGCluster"}, ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: uid(name), OwnerReferences: owners}}
			for _, owner := range owners {
				o.ManagedFields = append(o.ManagedFields, metav1.ManagedFieldsEntry{Manager: "kubectl-patch", Operation: metav1.ManagedFieldsOperationUpdate, Time: ptr.To(metav1.Now()),
					FieldsV1: &metav1.FieldsV1{Raw: fmt.Appendf(nil, `{"f:metadata":{"f:ownerReferences":{".":{},"k:{\"uid\":\"%s\"}":{}}}}`, owner.UID)}})
			}
			Expect(seesDeletions.Delete(event.DeleteEvent{Object: o})).To(BeTrue())
			delete(clusters, key)
		}
		clusters[key] = uid("one")
		promote()
		Expect(lost()).To(BeEmpty())

		goes("one", foreignOwner)
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("one"))), HaveKeyWithValue("client", HavePrefix("kubectl-patch at ")),
			HaveKeyWithValue("went", ContainSubstring("It had an owner that somebody wrote there")), HaveKeyWithValue("owners", ContainSubstring("trap-uid")), Not(HaveKey("lostBefore")))))
		Expect(lost()).To(BeEmpty())
		made = metav1.NewTime(time.Now().Add(2 * time.Second)) // as if it came a while after chorister had looked again
		clusters[key] = uid("two")
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("one"))), HaveKeyWithValue("state", missingReplaced), HaveKeyWithValue("client", HavePrefix("kubectl-patch at ")),
			HaveKey("goneBefore"), Not(HaveKey("goneAfter")))), "it was gone already when chorister looked before that")
		version := app.ResourceVersion
		time.Sleep(1100 * time.Millisecond)
		Expect(lost()).To(BeEmpty())
		Expect(app.ResourceVersion).To(Equal(version))

		By("the one that came in its place")
		goes("two")
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("two"))), HaveKeyWithValue("lostBefore", string(uid("one"))), Not(HaveKey("client")),
			HaveKeyWithValue("went", ContainSubstring("somebody deleted it who left no name")), HaveKey("goneAfter"))))
		clusters[key] = uid("three")
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("two"))), HaveKeyWithValue("state", missingReplaced))))

		By("one that was replaced between two looks")
		goes("three", foreignOwner)
		clusters[key] = uid("four")
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("three"))), HaveKeyWithValue("client", HavePrefix("kubectl-patch at ")))))
		Expect(lost()).To(BeEmpty())

		By("a record of an older version, which doesn't say which one came in its place")
		volume := app.Status.Volumes["SGCluster/"+production+"/api-main"]
		Expect(volume.Last).To(Equal(string(uid("four"))))
		volume.Last = ""
		app.Status.Volumes["SGCluster/"+production+"/api-main"] = volume
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(lost()).To(BeEmpty(), "that accuses nobody")
		Expect(app.Status.Volumes["SGCluster/"+production+"/api-main"].Last).To(Equal(string(uid("four"))))

		By("one that a finalizer keeps while Kubernetes deletes it for that owner")
		clusters[key], keeps = uid("five"), &metav1.ObjectMeta{DeletionTimestamp: ptr.To(metav1.Now()), Finalizers: []string{"example.com/backup"}, OwnerReferences: []metav1.OwnerReference{foreignOwner}}
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("four"))), HaveKeyWithValue("went", ContainSubstring("chorister didn't see it go")))))
		app.Status.Missing, app.Status.Volumes = nil, map[string]choristerv1alpha1.PromotedVolume{"SGCluster/" + production + "/api-main": func() choristerv1alpha1.PromotedVolume {
			volume := app.Status.Volumes["SGCluster/"+production+"/api-main"]
			volume.UID, volume.Last = string(uid("five")), ""
			return volume
		}()}
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(lost()).To(ConsistOf(And(HaveKeyWithValue("uid", string(uid("five"))), HaveKeyWithValue("owners", ContainSubstring("trap-uid")),
			HaveKeyWithValue("went", And(HavePrefix("It is being deleted, and it is still there because of the finalizer example.com/backup. "), ContainSubstring("an owner that somebody wrote there"))),
			HaveKeyWithValue("keptBy", "example.com/backup"))))
	})

	It("is reported as still there when it is, also if it is on record who asked to delete it", func() {
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		promote()
		claim := claimOf("data-jobs-0")
		Expect(k8sClient.Create(ctx, claim)).To(Succeed()) // The API server puts the finalizer on it that Kubernetes takes off when no pod uses it.
		bound(claim.Name, corev1.ClaimBound)
		promote()
		reconcileApp()
		app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: claim.UID, Object: "x", User: "dana@example.com", At: metav1.Now()})
		edits.SealProduction(app, &app.Status.Deletions[0])
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		log.Events = nil
		Expect(k8sClient.Delete(ctx, claim)).To(Succeed())
		DeferCleanup(func() { letGo(claimOf("data-jobs-0")) })
		reconcileApp()
		Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", actionVolumeLost), HaveField("Actor", "dana@example.com"),
			HaveField("Details", And(HaveKeyWithValue("keptBy", claimInUse), Not(HaveKey("went")))))))
	})

	It("is reported when the SGCluster of a database goes, although the database stays", func() {
		// There is no StackGres here, so this says which SGClusters there are.
		clusters, database := map[client.ObjectKey]types.UID{}, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}}
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GroupVersionKind() == sgClusterGVK {
				if clusters[key] == "" {
					return apierrors.NewNotFound(schema.GroupResource{Resource: "sgclusters"}, key.Name)
				}
				u.SetName(key.Name)
				u.SetNamespace(key.Namespace)
				u.SetUID(clusters[key])
				return nil
			}
			return c.Get(ctx, key, o, options...)
		}})
		Expect(k8sClient.Create(ctx, database)).To(Succeed())
		key := client.ObjectKey{Namespace: production, Name: "api-main"}
		about := func() (all []string) {
			for _, e := range log.GetEvents() {
				if e.Details["sgCluster"] != "" {
					Expect(e.Details["sgCluster"] + " of " + e.Details["component"]).To(Equal("SGCluster " + production + "/api-main of ChoDatabase " + production + "/main"))
					all = append(all, e.Action+" "+e.Details["state"]+e.Details["how"])
				}
			}
			Expect(said()).To(BeEmpty(), "the component stays")
			return all
		}
		promote()
		reconcileApp()
		Expect(about()).To(BeEmpty(), "StackGres wasn't asked yet")
		clusters[key] = "one"
		reconcileApp()
		Expect(about()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		delete(clusters, key)
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionDatabaseLost was deleted"}))
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		Expect(condition().Message).To(ContainSubstring("SGCluster " + production + "/api-main, with the data of ChoDatabase " + production + "/main, was deleted"))
		clusters[key] = "two"
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionDatabaseLost was deleted, and another one has its name"}))
		reconcileApp()
		Expect(about()).To(BeEmpty())
		again := promote()
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionDatabaseSettled promotion " + again + " put the component there since, with the SGCluster that is there now. chorister can't tell what is on it"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("but not when the approvers gave that one up for the backup, and only that one")
		inProduction := &choristerv1alpha1.ChoDatabase{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "main"}, inProduction)).To(Succeed())
		inProduction.Annotations = map[string]string{givesUpAnnotation: "pr two"}
		Expect(k8sClient.Update(ctx, inProduction)).To(Succeed())
		for _, uid := range []types.UID{"", "three"} {
			clusters[key] = uid
			reconcileApp()
			Expect(about()).To(BeEmpty())
			Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		}
		clusters[key] = "two again"
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionDatabaseLost was deleted, and another one has its name"}))

		By("and that one isn't told of once more when chorister deletes what came in its place, as approved")
		replaces := func(annotation string) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "main"}, inProduction)).To(Succeed())
			inProduction.Annotations = map[string]string{givesUpAnnotation: annotation}
			Expect(k8sClient.Update(ctx, inProduction)).To(Succeed())
		}
		replaces("pr c1 two-again " + lostMark + " " + deletesMark + sgClusterGVK.Kind + "/api-main,PersistentVolumeClaim/data-0")
		delete(clusters, key)
		reconcileApp()
		Expect(about()).To(BeEmpty())
		Expect(condition().Message).To(ContainSubstring("SGCluster " + production + "/api-main, with the data of ChoDatabase " + production + "/main, was deleted"))

		By("but it is if somebody else deleted that one before chorister began")
		clusters[key] = "two again"
		reconcileApp()
		Expect(about()).To(BeEmpty())
		replaces("pr c1 two-again " + lostMark + " " + deletesMark + "PersistentVolumeClaim/data-0")
		delete(clusters, key)
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionDatabaseLost was deleted"}))
		clusters[key] = "two again"
		reconcileApp()
		Expect(about()).To(Equal([]string{"ProductionDatabaseLost was deleted, and another one has its name"}))

		By("the database too, past the rules, and its claim is still there")
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		claim := claimOf("api-main-data-api-main-0")
		claim.Labels = map[string]string{"stackgres.io/cluster-name": "api-main"}
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		bound(claim.Name, corev1.ClaimBound)
		log.Events = nil
		letGo(&choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: production}})
		delete(clusters, key)
		reconcileApp()
		still := "PersistentVolumeClaim " + production + "/" + claim.Name
		Expect(log.GetEvents()).To(HaveLen(2))
		for _, e := range log.GetEvents() {
			Expect(e.Details).To(HaveKeyWithValue("dataStillOn", still))
		}
		Expect(condition().Message).To(And(
			ContainSubstring("ChoDatabase "+production+"/main is gone (from promotion "+again+"), and its data is still on "+still),
			ContainSubstring("SGCluster "+production+"/api-main of ChoDatabase "+production+"/main was deleted (from promotion "+again+"), and its data is still on "+still),
			Not(ContainSubstring("without the data"))))
		letGo(claim)
		reconcileApp()
		Expect(condition().Message).To(And(Not(ContainSubstring("still on "+still)), ContainSubstring(still+", with the data of ChoDatabase "+production+"/main, was deleted")))
	})

	DescribeTable("says of the SGCluster of a database that somebody deleted before its time who deleted it", func(byChorister, isTold bool) {
		// There is no StackGres here, so this says which SGCluster there is, and the test deletes it as chorister does.
		var uid types.UID
		direct, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		apps.Client = interceptor.NewClient(direct, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, options ...client.GetOption) error {
			u, ok := o.(*unstructured.Unstructured)
			if !ok || u.GroupVersionKind() != sgClusterGVK {
				return c.Get(ctx, key, o, options...)
			}
			if uid == "" {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "sgclusters"}, key.Name)
			}
			u.SetName(key.Name)
			u.SetNamespace(key.Namespace)
			u.SetUID(uid)
			return nil
		}})
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		uid = types.UID("one-" + string(app.UID))
		promote()
		reconcileApp()
		database := &choristerv1alpha1.ChoDatabase{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "main"}, database)).To(Succeed())
		database.Finalizers = []string{"test/last-backup"}
		Expect(k8sClient.Update(ctx, database)).To(Succeed())
		log.Events = nil

		By("somebody deletes the database, which waits for its last backup")
		if isTold { // The webhook notes that.
			app.Status.Deletions = append(app.Status.Deletions, choristerv1alpha1.ProductionDeletion{UID: database.UID, Object: "x", User: "hank@example.com", At: metav1.Now()})
			edits.SealProduction(app, &app.Status.Deletions[len(app.Status.Deletions)-1])
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		}
		Expect(k8sClient.Delete(ctx, database)).To(Succeed())
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		of := log.GetEvents()[0]
		Expect(of.Action).To(Equal(actionMissing))
		log.Events = nil

		By("its SGCluster goes")
		databases := &ChoDatabaseReconciler{Client: apps.Client, Scheme: k8sClient.Scheme()}
		if !byChorister {
			uid = "" // Somebody was faster.
		}
		Expect(databases.noteClusterDeletion(ctx, app, database)).To(Succeed())
		uid = ""
		nextSecond()
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		e := log.GetEvents()[0]
		Expect(e.Action).To(Equal(actionDatabaseLost))
		if !byChorister {
			Expect(e.Actor).To(Equal(auditActorUnknown))
			Expect(e.Details).To(And(HaveKeyWithValue("went", ContainSubstring("chorister didn't see it go")), Not(HaveKey("choristerDeletedAt")), HaveKey(actorUnknownDetail)))
			return
		}
		Expect(e.Actor).To(Equal(of.Actor))
		Expect(e.Details["went"]).To(Equal("chorister deleted it, because somebody had deleted its database. deletionAskedAt is about the database, and so is the event PromotedComponentMissing"))
		at, err := time.Parse(time.RFC3339, e.Details["choristerDeletedAt"])
		Expect(err).NotTo(HaveOccurred())
		Expect(at).To(BeTemporally("~", time.Now(), 10*time.Second))
		Expect(e.Details).To(And(HaveKeyWithValue(askedDetail, of.Details[askedDetail]), HaveKeyWithValue("uid", "one-"+string(app.UID))))
		if isTold {
			Expect(e.Actor).To(Equal("hank@example.com"))
			Expect(e.Details).NotTo(Or(HaveKey(actorUnknownDetail), HaveKey("goneBefore")))
		} else {
			Expect(e.Details).To(HaveKeyWithValue(actorUnknownDetail, actorNotAskedReason))
		}

		By("one that somebody put in its place, and that goes too")
		log.Events = nil
		uid = types.UID("two-" + string(app.UID))
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		Expect(log.GetEvents()[0].Details).To(And(HaveKey("choristerDeletedAt"), HaveKeyWithValue("state", missingReplaced)))
		log.Events, uid = nil, ""
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		Expect(log.GetEvents()[0].Actor).To(Equal(auditActorUnknown), "chorister didn't delete that one")
		Expect(log.GetEvents()[0].Details).To(And(HaveKeyWithValue("uid", "two-"+string(app.UID)), Not(HaveKey("choristerDeletedAt")), HaveKey(actorUnknownDetail)))
	},
		Entry("chorister, and the webhook knows for whom", true, true),
		Entry("chorister, and nobody knows for whom", true, false),
		Entry("somebody else while the last backup runs", false, true))

	// Kubernetes collects the claim of a deleted database a while after it. A new one of that name can be there by then.
	It("isn't without its volume when that of the database before it goes", func() {
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		const name = "api-main-data-api-main-0"
		ofDatabase := func(annotations map[string]string) *corev1.PersistentVolumeClaim {
			claim := claimOf(name)
			claim.Labels, claim.Annotations = map[string]string{"stackgres.io/cluster-name": "api-main"}, annotations
			return claim
		}
		Expect(k8sClient.Create(ctx, ofDatabase(map[string]string{expiredAnnotation: "true"}))).To(Succeed())
		bound(name, corev1.ClaimBound)
		nextSecond() // The API keeps whole seconds.
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoDatabase{ObjectMeta: metav1.ObjectMeta{Name: "main", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}})).To(Succeed())
		promote()
		reconcileApp()
		log.Events = nil
		letGo(claimOf(name))
		reconcileApp()
		Expect(log.GetEvents()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), condition().Message)

		By("but its own is missed")
		Expect(k8sClient.Create(ctx, ofDatabase(nil))).To(Succeed())
		bound(name, corev1.ClaimBound)
		letGo(claimOf(name))
		reconcileApp()
		Expect(log.GetEvents()).To(ConsistOf(HaveField("Action", actionVolumeLost)))
	})

	It("isn't Ready while its data is lost, until a promotion puts it there again", func() {
		named := metav1.ObjectMeta{Name: "keep", Namespace: production}
		one := resource.MustParse("1Gi")
		class := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: production, Annotations: map[string]string{validation.EncryptedAnnotation: "true"}}, Provisioner: "example.com/none"}
		Expect(k8sClient.Create(ctx, class)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, class)).To(Succeed()) })
		c, scheme := k8sClient, k8sClient.Scheme()

		By("with what the controller of the application finds")
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-jobs-0", corev1.ClaimBound)
		jobs := func() *metav1.Condition {
			GinkgoHelper()
			_, err := (&ChoQueueReconciler{Client: c, Scheme: scheme}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
			Expect(err).NotTo(HaveOccurred())
			return meta.FindStatusCondition(inProduction("jobs").Status.Conditions, "Ready")
		}
		Expect(jobs().Reason).To(Equal("NotRunning"))
		letGo(claimOf("data-jobs-0"))
		reconcileApp()
		Expect(jobs().Message).To(HavePrefix("Its data is lost: PersistentVolumeClaim " + production + "/data-jobs-0 was deleted. "))
		promote()
		Expect(jobs().Reason).To(Equal("NotRunning"))

		for holder, tt := range map[string]struct {
			obj        client.Object
			reconciler reconcile.Reconciler
			otherwise  string // the reason when nothing is lost: nothing runs here
		}{
			"PersistentVolumeClaim/" + production + "/data-keep-0": {&choristerv1alpha1.ChoQueue{ObjectMeta: named,
				Spec: choristerv1alpha1.ChoQueueSpec{Application: app.Name, Domain: "api", Type: "nats", Size: "small"}}, &ChoQueueReconciler{Client: everythingPromoted{c}, Scheme: scheme}, "NotRunning"},
			"PersistentVolumeClaim/" + production + "/data-keep-1": {&choristerv1alpha1.ChoCache{ObjectMeta: named,
				Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api"}}, &ChoCacheReconciler{Client: everythingPromoted{c}, Scheme: scheme}, "NotRunning"},
			"PersistentVolumeClaim/" + production + "/keep": {&choristerv1alpha1.ChoStorage{ObjectMeta: named,
				Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: &one, StorageClass: class.Name}}, &ChoStorageReconciler{Client: everythingPromoted{c}, Scheme: scheme}, "Reconciled"},
			"SGCluster/" + production + "/api-keep": {&choristerv1alpha1.ChoDatabase{ObjectMeta: named,
				Spec: choristerv1alpha1.ChoDatabaseSpec{Application: app.Name, Domain: "api", Engine: "postgres", Size: "small"}}, &ChoDatabaseReconciler{Client: everythingPromoted{c}, Scheme: scheme, AuditLogger: &audit.NoopLogger{}}, "NotCreated"},
		} {
			kind := lifecycleOf(tt.obj).kind
			By(kind)
			Expect(k8sClient.Create(ctx, tt.obj)).To(Succeed())
			ready := func() *metav1.Condition {
				GinkgoHelper()
				_, err := tt.reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(tt.obj)})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(tt.obj), tt.obj)).To(Succeed())
				l := lifecycleOf(tt.obj)
				is := meta.FindStatusCondition(*l.conditions, "Ready")
				Expect(*l.ready).To(Equal(is.Status == metav1.ConditionTrue))
				return is
			}
			// record is what the controller of the application notes.
			record := func(missing map[string]string, promotion string) {
				GinkgoHelper()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
				before := app.DeepCopy()
				app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"api": {Request: promotion, Resources: []choristerv1alpha1.PromotedComponent{
					{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kind, Name: "keep"}, Request: promotion}}}}
				app.Status.Volumes = map[string]choristerv1alpha1.PromotedVolume{holder: {Component: kind + "/" + production + "/keep", UID: "u", Request: "first"}}
				app.Status.Missing = missing
				Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
				Expect(losesData.Update(event.UpdateEvent{ObjectOld: before, ObjectNew: app})).To(BeTrue(), "its controller hears of it")
				Expect(losesData.Update(event.UpdateEvent{ObjectOld: app, ObjectNew: app})).To(BeFalse())
			}
			Expect(ready().Reason).To(Equal(tt.otherwise))
			record(map[string]string{holder: volumeDeleted}, "first")
			Expect(ready()).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "DataLost"),
				HaveField("Message", HavePrefix("Its data is lost: "+ruleName(holder)+" was deleted. It counts as lost until a promotion puts the component there again"))))
			record(map[string]string{holder: volumeDeleted}, "second")
			Expect(ready().Reason).To(Equal(tt.otherwise), "that promotion took what is there now")

			l := lifecycleOf(tt.obj)
			*l.state, *l.deletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(time.Hour)}
			Expect(k8sClient.Status().Update(ctx, tt.obj)).To(Succeed())
			Expect(ready().Message).To(ContainSubstring("data preserved"))
			record(map[string]string{holder: volumeDeleted}, "first")
			Expect(ready()).To(And(HaveField("Reason", lifecycleArchived), HaveField("Message", HaveSuffix("but its data is lost: "+ruleName(holder)+" was deleted"))))
			record(nil, "first")
		}
	})

	// Somebody deletes a component and its claim, and a promotion puts it there before chorister looks.
	It("is Ready with the promotion that made it again, also if the loss shows only after that", func() {
		ready := func() *metav1.Condition {
			GinkgoHelper()
			_, err := (&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
			Expect(err).NotTo(HaveOccurred())
			return meta.FindStatusCondition(inProduction("jobs").Status.Conditions, "Ready")
		}
		volumes := func() (all []string) {
			GinkgoHelper()
			for _, e := range log.GetEvents() {
				if e.Details["claim"] != "" {
					all = append(all, strings.TrimSpace(e.Action+" "+e.Details["state"]+" "+e.Details["promotion"]))
				}
			}
			said()
			return all
		}
		first := promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-jobs-0", corev1.ClaimBound)
		Expect(volumes()).To(BeEmpty())

		By("with its claim gone too")
		letGo(inProduction("jobs"))
		letGo(claimOf("data-jobs-0"))
		nextSecond() // The API keeps whole seconds.
		promote()
		reconcileApp()
		Expect(volumes()).To(Equal([]string{"ProductionVolumeLost was deleted " + first}), "it was the volume of that promotion")
		Expect(ready().Reason).To(Equal("NotRunning"))
		bound("data-jobs-0", corev1.ClaimBound)
		Expect(volumes()).To(ConsistOf(HavePrefix("ProductionVolumeSettled")))
		Expect(ready().Reason).To(Equal("NotRunning"))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("with its claim still there, which goes later")
		letGo(inProduction("jobs"))
		nextSecond()
		third := promote()
		reconcileApp()
		Expect(volumes()).To(BeEmpty())
		letGo(claimOf("data-jobs-0"))
		reconcileApp()
		Expect(volumes()).To(Equal([]string{"ProductionVolumeLost was deleted " + third}))
		Expect(ready().Reason).To(Equal("DataLost"))
	})

	// The API server itself puts the finalizer on a claim that Kubernetes takes off when no pod uses it. No garbage collector runs here, so the test
	// deletes the claim, as that one does for a foreign owner.
	It("says that somebody can still save data that is being deleted while a pod uses it, and what is on it still", func() {
		queue := &choristerv1alpha1.ChoQueue{}
		look := func() (ready, asWritten metav1.Condition, next time.Duration) {
			GinkgoHelper()
			result, err := (&ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "jobs"}})
			Expect(err).NotTo(HaveOccurred())
			queue = inProduction("jobs")
			return *meta.FindStatusCondition(queue.Status.Conditions, "Ready"), *meta.FindStatusCondition(queue.Status.Conditions, conditionAsWritten), result.RequeueAfter
		}
		calm := func() {
			GinkgoHelper()
			version := queue.ResourceVersion
			nextSecond()
			look()
			Expect(queue.ResourceVersion).To(Equal(version), "it is written again at each look")
		}
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-jobs-0", corev1.ClaimBound)
		look()
		claim := "PersistentVolumeClaim " + production + "/data-jobs-0"
		Expect(k8sClient.Delete(ctx, claimOf("data-jobs-0"))).To(Succeed())
		reconcileApp()
		going := "Its data is still there, but not for long: " + claim + " was deleted, and it goes when no pod uses it any more. Nobody can take that back. Save the data before, and leave the pods alone until then"
		ready, asWritten, next := look()
		Expect(ready).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "DataBeingDeleted"), HaveField("Message", HavePrefix(going+". "))))
		Expect(asWritten.Status).To(Equal(metav1.ConditionTrue))
		Expect(next).To(BeNumerically("<=", time.Minute), "nothing wakes chorister when it is gone")
		calm()

		By("with an owner that somebody writes there now")
		there := claimOf("data-jobs-0")
		foreign := []byte(`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"nobody","uid":"11111111-2222-3333-4444-555555555555"}]}}`)
		Expect(k8sClient.Patch(ctx, there, client.RawPatch(types.MergePatchType, foreign), client.FieldOwner("mallory"))).To(Succeed())
		_, asWritten, _ = look()
		Expect(asWritten).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", And(ContainSubstring("mallory"),
			ContainSubstring("It is being deleted, and that owner stays on it until it is gone: metadata.ownerReferences)"), Not(ContainSubstring("off again")), Not(ContainSubstring("isn't put right yet"))))))
		calm()
		altered := func() (all []string) {
			GinkgoHelper()
			nextSecond()
			reconcileApp()
			for _, e := range log.GetEvents() {
				if e.Details["altered"] != "" {
					all = append(all, e.Action+" "+e.Details["altered"])
				}
			}
			said()
			return all
		}
		Expect(altered()).To(Equal([]string{"AlteredObjectFound Altered " + claim}), "who wrote it is on record")

		By("in the archive")
		archive := func(state string) {
			GinkgoHelper()
			queue.Status.Lifecycle, queue.Status.DeletableAfter = state, &metav1.Time{Time: time.Now().Add(time.Hour)}
			Expect(k8sClient.Status().Update(ctx, queue)).To(Succeed())
		}
		archive(lifecycleArchived)
		ready, asWritten, _ = look()
		Expect(ready.Message).To(Equal("ChoQueue is archived, but its data goes soon: " + strings.TrimPrefix(going, "Its data is still there, but not for long: ")))
		Expect(asWritten.Message).To(ContainSubstring(staysOn))
		calm()
		archive(lifecycleActive)

		By("in a domain that became confidential")
		app.Spec.Domains[0].Sensitivity = "confidential"
		Expect(k8sClient.Update(ctx, app)).To(Succeed())
		reconcileApp()
		ready, _, _ = look()
		Expect(ready.Message).To(And(HavePrefix(going+". "), ContainSubstring("encrypt")))
		Expect(meta.FindStatusCondition(queue.Status.Conditions, conditionDiskEncrypted).Status).NotTo(Equal(metav1.ConditionTrue))
		calm()

		By("when it is gone")
		Expect(altered()).To(BeEmpty(), "that owner is still there")
		Expect(k8sClient.Patch(ctx, there, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`)))).To(Succeed())
		ready, asWritten, _ = look()
		Expect(ready).To(And(HaveField("Reason", "DataLost"), HaveField("Message", And(HavePrefix("Its data is lost: "+claim+" was deleted. It counts as lost until"), ContainSubstring("encrypt")))))
		Expect(asWritten.Message).To(ContainSubstring("metadata.ownerReferences. It is gone now)"))
	})

	It("doesn't stay on record as lost when a promotion needs that volume no more", func() {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "shards", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Replicas: ptr.To(int32(2)), Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-shards-1", corev1.ClaimBound)
		Expect(app.Status.Volumes).To(HaveLen(1))
		letGo(claimOf("data-shards-1"))
		reconcileApp()
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		promote()
		reconcileApp()
		Expect(condition().Status).To(Equal(metav1.ConditionFalse), "the second instance still needs it")

		cache.Spec.Replicas = ptr.To(int32(1))
		Expect(k8sClient.Update(ctx, cache)).To(Succeed())
		log.Events = nil
		promote()
		reconcileApp()
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), condition().Message)
		Expect(app.Status.Volumes).To(BeEmpty())
		last := log.GetEvents()[len(log.GetEvents())-1]
		Expect(last.Action).To(Equal(actionVolumeSettled))
		Expect(last.Details).To(HaveKeyWithValue("how", "the component doesn't use this volume any more"))
	})

	It("keeps the claims that it leaves behind for their time, and says so", func() {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "shards", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Replicas: ptr.To(int32(2)), Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		// It keeps nothing on a disk and has the name of a queue that does.
		Expect(k8sClient.Create(ctx, &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "jobs", Namespace: sandbox},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api"}})).To(Succeed())
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		for _, name := range []string{"data-shards-0", "data-shards-1", "data-jobs-0"} {
			bound(name, corev1.ClaimBound)
		}
		key := func(name string) string { return "PersistentVolumeClaim/" + production + "/" + name }
		var changed time.Time // the last change of the cache
		// left returns which claims are left behind, and checks until when they are kept.
		left := func() (names []string) {
			GinkgoHelper()
			Expect(app.Status.Volumes[key("data-jobs-0")].Component).To(HavePrefix("ChoQueue/"))
			for name, volume := range app.Status.Volumes {
				if volume.DeletableAfter != nil {
					Expect(volume.DeletableAfter.Time).To(And(BeTemporally(">=", changed.Add(30*24*time.Hour)), BeTemporally("<=", time.Now().Add(30*24*time.Hour))))
					names = append(names, strings.TrimPrefix(name, key("")))
				}
			}
			slices.Sort(names)
			return names
		}
		timePasses := func() {
			GinkgoHelper()
			for name, volume := range app.Status.Volumes {
				if volume.DeletableAfter != nil {
					volume.DeletableAfter = &metav1.Time{Time: time.Now().Add(-time.Hour)}
					app.Status.Volumes[name] = volume
				}
			}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			reconcileApp()
		}
		inUse := &choristerv1alpha1.ChoCache{}
		// marked returns the claims that anybody may delete, after the cache had its say.
		marked := func() (names []string) {
			GinkgoHelper()
			_, err := (&ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: production, Name: "shards"}})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: production, Name: "shards"}, inUse)).To(Succeed())
			claims := &corev1.PersistentVolumeClaimList{}
			Expect(k8sClient.List(ctx, claims, client.InNamespace(production))).To(Succeed())
			for _, claim := range claims.Items {
				if claim.Annotations[expiredAnnotation] != "" {
					names = append(names, claim.Name)
				}
			}
			return names
		}
		Expect(left()).To(BeEmpty())
		change := func(replicas int32, persists bool) {
			GinkgoHelper()
			cache.Spec.Replicas, cache.Spec.Persistence.Enabled = &replicas, persists
			changed = time.Now().Truncate(time.Second)
			Expect(k8sClient.Update(ctx, cache)).To(Succeed())
			log.Events = nil
		}
		keptUntil := func(name string) string {
			return app.Status.Volumes[key(name)].DeletableAfter.UTC().Format(time.DateOnly)
		}

		By("fewer instances")
		change(1, true)
		pr := promoteAfter(func(pr *choristerv1alpha1.ChoPromotionRequest) {
			Expect(pr.Status.Content.Leaves).To(HaveLen(1))
			Expect(pr.Status.Content.StartsWith).To(BeEmpty())
		})
		Expect(pr.Status.Phase).To(Equal("Completed"))
		last := log.GetEvents()[len(log.GetEvents())-1]
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
		Expect(left()).To(Equal([]string{"data-shards-1"}), "the promotion itself notes it")
		Expect(last.Details).To(HaveKeyWithValue("leaves", "ChoCache/shards: volume claim data-shards-1, kept at least until "+keptUntil("data-shards-1")))
		reconcileApp()
		Expect(left()).To(Equal([]string{"data-shards-1"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		had := meta.FindStatusCondition(app.Status.Conditions, "DomainHealthy-api").Message
		Expect(marked()).To(BeEmpty())
		reconcileApp() // The cache asks for one pod less now, and DomainHealthy counts what is missing.
		Expect(meta.FindStatusCondition(app.Status.Conditions, "DomainHealthy-api").Message).NotTo(Equal(had))
		settled()

		By("when the time is over")
		timePasses()
		Expect(marked()).To(Equal([]string{"data-shards-1"}))

		By("the instances come back")
		change(2, true)
		pr = promoteAfter(func(pr *choristerv1alpha1.ChoPromotionRequest) { Expect(pr.Status.Content.Leaves).To(BeEmpty()) })
		Expect(pr.Status.Phase).To(Equal("Completed"))
		last = log.GetEvents()[len(log.GetEvents())-1]
		Expect(last.Details).To(HaveKeyWithValue("startsWith", "ChoCache/shards starts with the data of ChoCache/shards on volume claim data-shards-1 of "+madeOn("data-shards-1")))
		reconcileApp()
		Expect(left()).To(BeEmpty())
		Expect(marked()).To(BeEmpty())

		By("nothing on a disk any more")
		sets := &appsv1.StatefulSetList{}
		Expect(k8sClient.List(ctx, sets, client.InNamespace(production))).To(Succeed())
		Expect(sets.Items).To(HaveLen(1))
		change(2, false)
		promote()
		reconcileApp()
		Expect(left()).To(Equal([]string{"data-shards-0", "data-shards-1"}))
		Expect(marked()).To(BeEmpty())
		Expect(k8sClient.List(ctx, sets, client.InNamespace(production))).To(Succeed())
		Expect(sets.Items).To(BeEmpty(), "or it would go on using the claims")
		said()

		By("one goes before its time")
		month := keptUntil("data-shards-1")
		letGo(claimOf("data-shards-1"))
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		Expect(log.GetEvents()[0].Action).To(Equal(actionVolumeLost))
		Expect(log.GetEvents()[0].Details["archivedUntil"]).To(HavePrefix(month))
		Expect(condition().Status).To(Equal(metav1.ConditionFalse))
		marked()
		Expect(meta.FindStatusCondition(inUse.Status.Conditions, "Ready").Reason).NotTo(Equal("DataLost"), "it doesn't use it")
		log.Events = nil

		By("one goes after its time")
		timePasses()
		Expect(marked()).To(Equal([]string{"data-shards-0"}))
		log.Events = nil
		letGo(claimOf("data-shards-0"))
		reconcileApp()
		Expect(log.GetEvents()).To(HaveLen(1))
		Expect(log.GetEvents()[0].Action).To(Equal(actionArchiveDeleted))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue), condition().Message)

		By("a claim that nobody saw before the approval")
		change(2, true)
		pr = promoteAfter(func(pr *choristerv1alpha1.ChoPromotionRequest) {
			Expect(pr.Status.Content.StartsWith).To(BeEmpty())
			Expect(k8sClient.Create(ctx, claimOf("data-shards-1"))).To(Succeed())
		})
		Expect(meta.FindStatusCondition(pr.Status.Conditions, "Failed")).To(HaveField("Reason", "OldDataChanged"))
		pr = promoteAfter(func(pr *choristerv1alpha1.ChoPromotionRequest) {
			Expect(pr.Status.Content.StartsWith).To(HaveLen(1))
			Expect(pr.Status.Content.StartsWith[0].String()).To(Equal("ChoCache/shards starts with what is on volume claim data-shards-1 of " + madeOn("data-shards-1") + " (chorister has no record of whose data that is)"))
		})
		Expect(pr.Status.Phase).To(Equal("Completed"))

		By("the cache isn't deletable before what it left behind")
		bound("data-shards-1", corev1.ClaimBound)
		change(1, true)
		promote()
		reconcileApp()
		Expect(left()).To(Equal([]string{"data-shards-1"}))
		volume := app.Status.Volumes[key("data-shards-1")]
		later := metav1.NewTime(time.Now().Add(60 * 24 * time.Hour).Truncate(time.Second))
		volume.DeletableAfter = &later
		app.Status.Volumes[key("data-shards-1")] = volume
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(k8sClient.Delete(ctx, cache)).To(Succeed())
		promote()
		marked()
		Expect(inUse.Status.DeletableAfter.Equal(&later)).To(BeTrue())
	})

	It("goes with its data once its time in the archive is over, and the log has that first", func() {
		one := resource.MustParse("1Gi")
		cacheSpec := choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}
		inSandbox := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: sandbox} }
		kinds := []struct {
			obj        client.Object
			reconciler reconcile.Reconciler
			claims     []string
		}{
			{queue("jobs"), &ChoQueueReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, []string{"data-jobs-0"}},
			// Of two instances, one was left behind before.
			{&choristerv1alpha1.ChoCache{ObjectMeta: inSandbox("hot"), Spec: cacheSpec}, &ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, []string{"data-hot-0", "data-hot-1"}},
			{&choristerv1alpha1.ChoStorage{ObjectMeta: inSandbox("files"), Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: &one}},
				&ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}, []string{"files"}},
		}
		Expect(k8sClient.Create(ctx, kinds[1].obj)).To(Succeed())
		Expect(k8sClient.Create(ctx, kinds[2].obj)).To(Succeed())
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-mail-0", corev1.ClaimBound)
		// there returns which claims nobody has deleted.
		there := func() (names []string) {
			GinkgoHelper()
			claims := &corev1.PersistentVolumeClaimList{}
			Expect(k8sClient.List(ctx, claims, client.InNamespace(production))).To(Succeed())
			for _, claim := range claims.Items {
				if claim.DeletionTimestamp == nil {
					names = append(names, claim.Name)
				}
			}
			return names
		}
		for _, tt := range kinds {
			name := tt.obj.GetName()
			key := client.ObjectKey{Namespace: production, Name: name}
			l := lifecycleOf(tt.obj)
			By(l.kind)
			for _, claim := range tt.claims {
				bound(claim, corev1.ClaimBound)
			}
			// look is one look of its controller, which returns whether it is still there.
			look := func() bool {
				GinkgoHelper()
				_, err := tt.reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(err).NotTo(HaveOccurred())
				err = k8sClient.Get(ctx, key, tt.obj)
				Expect(client.IgnoreNotFound(err)).To(Succeed())
				return err == nil
			}
			Expect(k8sClient.Delete(ctx, tt.obj)).To(Succeed())
			Expect(look()).To(BeTrue()) // It makes what runs.
			promote()
			Expect(look()).To(BeTrue())
			past := metav1.NewTime(time.Now().Add(-time.Hour))
			Expect(*l.state).To(Equal(lifecycleArchived))
			*l.deletableAfter = &past
			Expect(k8sClient.Status().Update(ctx, tt.obj)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(app), app)).To(Succeed())
			for i := range app.Status.Promoted["api"].Resources {
				if r := &app.Status.Promoted["api"].Resources[i]; r.Kind == l.kind && r.Name == name {
					r.DeletableAfter = &past
				}
			}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
			log.Events = nil

			Expect(k8sClient.Delete(ctx, tt.obj)).To(Succeed())
			Expect(look()).To(BeTrue(), "nobody has written it down")
			log.broken = true
			_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).To(HaveOccurred())
			Expect(look()).To(BeTrue(), "the log doesn't have it")
			Expect(there()).To(ContainElements(tt.claims))
			log.broken = false
			reconcileApp()
			Expect(log.GetEvents()).To(HaveLen(1))
			Expect(log.GetEvents()[0].Action).To(Equal(actionArchiveDeleted))
			Expect(log.GetEvents()[0].Details).To(And(HaveKeyWithValue("component", l.kind+" "+production+"/"+name),
				HaveKeyWithValue("claimsDeleted", strings.Join(tt.claims, ", ")), HaveKey(askedDetail)))
			log.Events = nil
			Expect(look()).To(BeFalse())
			for _, claim := range tt.claims {
				Expect(there()).NotTo(ContainElement(claim))
			}
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &appsv1.StatefulSet{}))).To(BeTrue(), "or it would make new claims")
			reconcileApp()
			Expect(log.GetEvents()).To(BeEmpty(), "it was said")
			for _, volume := range app.Status.Volumes {
				Expect(volume.Component).NotTo(HaveSuffix("/" + name))
			}
			Expect(condition().Status).To(Equal(metav1.ConditionTrue), condition().Message)
		}
		Expect(there()).To(Equal([]string{"data-mail-0"}))
	})

	DescribeTable("goes without its data, and at once, if", func(state string, until time.Duration, change func(cache *choristerv1alpha1.ChoCache)) {
		cache := &choristerv1alpha1.ChoCache{ObjectMeta: metav1.ObjectMeta{Name: "hot", Namespace: production, Finalizers: []string{cacheFinalizerName}},
			Spec: choristerv1alpha1.ChoCacheSpec{Application: app.Name, Domain: "api", Persistence: &choristerv1alpha1.CachePersistenceSpec{Enabled: true}}}
		Expect(k8sClient.Create(ctx, cache)).To(Succeed())
		cache.Status.Lifecycle, cache.Status.DeletableAfter = state, &metav1.Time{Time: time.Now().Add(until)}
		Expect(k8sClient.Status().Update(ctx, cache)).To(Succeed())
		Expect(k8sClient.Create(ctx, claimOf("data-hot-0"))).To(Succeed())
		change(cache)
		Expect(k8sClient.Delete(ctx, cache)).To(Succeed())
		_, err := (&ChoCacheReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cache)})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(cache), cache))).To(BeTrue())
		claim := claimOf("data-hot-0")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		Expect(claim.DeletionTimestamp).To(BeNil())
	},
		Entry("it is in use", lifecycleActive, -time.Hour, func(*choristerv1alpha1.ChoCache) {}),
		Entry("its time isn't over", lifecycleArchived, time.Hour, func(*choristerv1alpha1.ChoCache) {}),
		Entry("the application has another time on record", lifecycleDeletable, -time.Hour, func(cache *choristerv1alpha1.ChoCache) {
			app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"api": {Request: "first", Resources: []choristerv1alpha1.PromotedComponent{
				{PromotedResource: choristerv1alpha1.PromotedResource{Kind: "ChoCache", Name: "hot"}, UID: string(cache.UID), DeletableAfter: &metav1.Time{Time: time.Now().Add(time.Hour)}}}}}
			Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		}),
		Entry("a queue with the same name uses that", lifecycleDeletable, -time.Hour, func(*choristerv1alpha1.ChoCache) {
			other := queue("hot")
			other.Namespace = production
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
		}),
		Entry("the application goes too", lifecycleDeletable, -time.Hour, func(*choristerv1alpha1.ChoCache) {
			Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		}),
		Entry("the namespace goes too", lifecycleDeletable, -time.Hour, func(*choristerv1alpha1.ChoCache) {
			Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: production}})).To(Succeed())
		}))

	It("says before the approval that it starts with old data", func() {
		promote()
		Expect(k8sClient.Create(ctx, disk())).To(Succeed())
		DeferCleanup(func() { letGo(disk()) })
		bound("data-jobs-0", corev1.ClaimBound)
		// starts promotes, and returns what the approvers saw.
		starts := func() (all []string) {
			GinkgoHelper()
			pr := promoteAfter(func(pr *choristerv1alpha1.ChoPromotionRequest) {
				for _, found := range pr.Status.Content.StartsWith {
					all = append(all, found.String())
				}
			})
			Expect(pr.Status.Phase).To(Equal("Completed"), fmt.Sprint(pr.Status.Conditions))
			reconcileApp()
			return all
		}
		Expect(starts()).To(BeEmpty(), "it is in use")

		By("of itself, from the archive")
		Expect(k8sClient.Delete(ctx, queue("jobs"))).To(Succeed())
		Expect(starts()).To(BeEmpty())
		Expect(k8sClient.Create(ctx, queue("jobs"))).To(Succeed())
		Expect(starts()).To(Equal([]string{"ChoQueue/jobs starts with the data of ChoQueue/jobs on volume claim data-jobs-0 of " + madeOn("data-jobs-0")}))
		Expect(starts()).To(BeEmpty())

		By("of one that somebody deleted past the rules")
		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		reconcileApp()
		Expect(starts()).To(Equal([]string{"ChoQueue/jobs starts with the data of ChoQueue/jobs on volume claim data-jobs-0 of " + madeOn("data-jobs-0")}))

		By("of nobody knows whom")
		Expect(k8sClient.Create(ctx, claimOf("data-new-0"))).To(Succeed())
		Expect(k8sClient.Create(ctx, queue("new"))).To(Succeed())
		Expect(starts()).To(Equal([]string{"ChoQueue/new starts with what is on volume claim data-new-0 of " + madeOn("data-new-0") + " (chorister has no record of whose data that is)"}))
	})

	It("lets others delete its volume only when its time in the archive is over", func() {
		storage := &choristerv1alpha1.ChoStorage{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: production},
			Spec: choristerv1alpha1.ChoStorageSpec{Application: app.Name, Domain: "api", Variant: "block", Size: ptr.To(resource.MustParse("1Gi"))}}
		Expect(k8sClient.Create(ctx, storage)).To(Succeed())
		claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: production}, Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
		other := claim.DeepCopy()
		other.Name = "other"
		Expect(k8sClient.Create(ctx, claim)).To(Succeed())
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		marked := func(lifecycle string, until time.Duration) bool {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(storage), storage)).To(Succeed())
			storage.Status.Lifecycle, storage.Status.DeletableAfter = lifecycle, &metav1.Time{Time: time.Now().Add(until)}
			Expect(k8sClient.Status().Update(ctx, storage)).To(Succeed())
			for range 3 {
				_, err := (&ChoStorageReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(storage)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(other), other)).To(Succeed())
			Expect(other.Annotations).NotTo(HaveKey(expiredAnnotation))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
			return claim.Annotations[expiredAnnotation] == "true"
		}
		Expect(marked("Archived", time.Hour)).To(BeFalse())
		Expect(marked("Archived", -time.Hour)).To(BeTrue())
		Expect(marked("Active", 0)).To(BeFalse(), "a promotion brought it back")
	})

	It("isn't missing when a promotion archives it, or when its time in the archive is over", func() {
		promote()
		Expect(k8sClient.Delete(ctx, queue("jobs"))).To(Succeed())
		Expect(k8sClient.Delete(ctx, queue("mail"))).To(Succeed())
		promote()
		reconcileApp()
		Expect(said()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))

		By("but what is still archived has to stay")
		Expect(k8sClient.Delete(ctx, inProduction("jobs"))).To(Succeed())
		reconcileApp()
		Expect(said()).To(Equal([]string{"PromotedComponentMissing ChoQueue " + production + "/jobs: is gone"}))

		last := app.Status.Promoted["api"]
		past := metav1.NewTime(time.Now().Add(-time.Hour))
		for i := range last.Resources {
			last.Resources[i].DeletableAfter = &past
		}
		app.Status.Missing = nil
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		reconcileApp()
		Expect(said()).To(Equal([]string{"ArchivedComponentDeleted ChoQueue " + production + "/jobs: is gone"}))
		Expect(condition().Status).To(Equal(metav1.ConditionTrue))
		Expect(app.Status.Promoted["api"].Resources).To(ConsistOf(HaveField("Name", "mail")))
	})

	It("isn't looked for in this cluster when it is in another one", func() {
		promote()
		reconcileApp()
		last := app.Status.Promoted["api"]
		last.Cluster = "far"
		app.Status.Promoted["api"] = last
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		Expect(k8sClient.DeleteAllOf(ctx, &choristerv1alpha1.ChoQueue{}, client.InNamespace(production))).To(Succeed())
		reconcileApp()
		Expect(said()).To(BeEmpty())
		Expect(condition().Status).To(Equal(metav1.ConditionUnknown))
		Expect(condition().Message).To(HaveSuffix("api in far"))
		Expect(meta.FindStatusCondition(app.Status.Conditions, onlyComponents.condition)).To(HaveField("Status", metav1.ConditionUnknown))
		settled()
	})

	It("is reported with the namespace, unless chorister deletes that", func() {
		promote()
		reconcileApp()
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: production}, ns)).To(Succeed())
		Expect(app.Status.NamespaceUIDs).To(Equal(map[string]string{"api": string(ns.UID)}))

		By("another one with the same name")
		app.Status.NamespaceUIDs["api"] = "before"
		Expect(k8sClient.Status().Update(ctx, app)).To(Succeed())
		reconcileApp()
		Expect(said()).To(Equal([]string{"DomainNamespaceGone " + production + ": was deleted, and another one has its name"}))
		Expect(app.Status.NamespaceUIDs).To(Equal(map[string]string{"api": string(ns.UID)}))

		By("chorister deletes it with the application")
		Expect(k8sClient.Delete(ctx, app)).To(Succeed())
		for range 2 {
			_, err := apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
			Expect(err).NotTo(HaveOccurred())
			// Nothing deletes what is in a namespace here.
			Expect(k8sClient.DeleteAllOf(ctx, &choristerv1alpha1.ChoQueue{}, client.InNamespace(production))).To(Succeed())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: production}, ns)).To(Succeed())
		Expect(ns.DeletionTimestamp).NotTo(BeNil())
		Expect(said()).To(BeEmpty())
	})

	It("is reported when somebody else deletes the namespace", func() {
		promote()
		reconcileApp()
		Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: production}})).To(Succeed())
		_, _ = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)}) // Nothing can be made there now.
		Expect(k8sClient.DeleteAllOf(ctx, &choristerv1alpha1.ChoQueue{}, client.InNamespace(production))).To(Succeed())
		for range 2 {
			_, _ = apps.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(app)})
		}
		Expect(said()).To(Equal([]string{"DomainNamespaceGone " + production + ": is being deleted and still there",
			"PromotedComponentMissing ChoQueue " + production + "/jobs: is gone",
			"PromotedComponentMissing ChoQueue " + production + "/mail: is gone"}))
	})
})

var _ = Describe("The namespace of a sandbox", func() {
	ctx := context.Background()

	DescribeTable("gets an event when somebody else deletes it, and only then", func(name string, happens func(sandbox *choristerv1alpha1.ChoSandbox, ns *corev1.Namespace), state string) {
		log, refusals := &switchLogger{}, 1
		base, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme(), Mapper: k8sClient.RESTMapper()})
		Expect(err).NotTo(HaveOccurred())
		sandboxes := &ChoSandboxReconciler{Scheme: k8sClient.Scheme(), AuditLogger: log, Client: interceptor.NewClient(base, interceptor.Funcs{
			// Letting the sandbox go fails once, so chorister looks again at what it deletes.
			Patch: func(ctx context.Context, c client.WithWatch, o client.Object, patch client.Patch, options ...client.PatchOption) error {
				if _, ok := o.(*choristerv1alpha1.ChoSandbox); ok && o.GetDeletionTimestamp() != nil && refusals > 0 {
					refusals--
					return errors.New("not now")
				}
				return c.Patch(ctx, o, patch, options...)
			},
		})}
		sandbox := &choristerv1alpha1.ChoSandbox{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: choristerv1alpha1.ChoSandboxSpec{Application: name, Domain: "api", Name: "dana", Owner: "dana@example.com"}}
		Expect(k8sClient.Create(ctx, sandbox)).To(Succeed())
		settle := func() {
			for range 4 {
				_, _ = sandboxes.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sandbox)})
			}
		}
		settle()
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name + "-api-sandbox-dana"}, ns)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
		Expect(sandbox.Status.NamespaceUID).To(Equal(string(ns.UID)))

		happens(sandbox, ns)
		settle()
		var said []string
		for _, e := range log.GetEvents() {
			if e.Action == actionSandboxGone {
				Expect(e.Actor).To(Equal(auditActorUnknown))
				Expect(e.Domain).To(Equal("api"))
				Expect(e.Details).To(And(HaveKeyWithValue("namespace", ns.Name), HaveKeyWithValue("owner", "dana@example.com"), HaveKey(actorUnknownDetail)))
				said = append(said, e.Details["state"])
			}
		}
		if state == "" {
			Expect(refusals).To(BeZero())
			Expect(said).To(BeEmpty())
			Expect(client.IgnoreNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox))).To(Succeed())
			return
		}
		Expect(said).To(Equal([]string{state}))
		if state == missingReplaced {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sandbox), sandbox)).To(Succeed())
			Expect(sandbox.Status.NamespaceUID).To(Equal(string(ns.UID)))
		}
	},
		Entry("another one has its name", "gone-a", func(sandbox *choristerv1alpha1.ChoSandbox, _ *corev1.Namespace) {
			sandbox.Status.NamespaceUID = "before"
			Expect(k8sClient.Status().Update(ctx, sandbox)).To(Succeed())
		}, missingReplaced),
		Entry("it is being deleted", "gone-b", func(_ *choristerv1alpha1.ChoSandbox, ns *corev1.Namespace) {
			Expect(k8sClient.Delete(ctx, ns)).To(Succeed())
		}, "is being deleted and still there"),
		Entry("it is being deleted, and then the sandbox too", "gone-c", func(sandbox *choristerv1alpha1.ChoSandbox, ns *corev1.Namespace) {
			Expect(k8sClient.Delete(ctx, ns)).To(Succeed())
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		}, "is being deleted and still there"),
		Entry("chorister deletes it with the sandbox", "gone-d", func(sandbox *choristerv1alpha1.ChoSandbox, _ *corev1.Namespace) {
			Expect(k8sClient.Delete(ctx, sandbox)).To(Succeed())
		}, ""))
})

// promotedEarlier is a cache that knows only the promotion before the latest one.
type promotedEarlier struct{ client.Client }

func (c promotedEarlier) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	if app, ok := obj.(*choristerv1alpha1.ChoApplication); ok {
		for domain := range app.Status.Promoted {
			app.Status.Promoted[domain] = choristerv1alpha1.LastPromotion{Request: "an-earlier-one"}
		}
	}
	return err
}

// Somebody takes a domain out of the application and puts it back. chorister has just begun to delete the namespace, and
// its cache doesn't have that yet. If it took this namespace for that of the new domain, it would miss it a moment later.
func TestNamespaceThatGoesIsNotThatOfTheNextDomain(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(choristerv1alpha1.AddToScheme(scheme))
	app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: "bank", Namespace: "cho-system"},
		Spec: choristerv1alpha1.ChoApplicationSpec{Domains: []choristerv1alpha1.DomainSpec{{Name: "api"}}}}
	namespace := func(uid types.UID) *corev1.Namespace {
		return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "bank-api", UID: uid, Finalizers: []string{"x/y"},
			Annotations: map[string]string{ownership.Annotation: ownership.ApplicationOwner(app)}}}
	}
	holding := func(ns *corev1.Namespace) client.Client {
		return fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns).Build()
	}
	cached, live := holding(namespace("first")), holding(namespace("first"))
	if err := live.Delete(ctx, namespace("first")); err != nil {
		t.Fatal(err)
	}
	r := &ChoApplicationReconciler{Client: cached, APIReader: live}
	look := func(want map[string]string) {
		t.Helper()
		events, err := r.checkNamespaces(ctx, app)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 0 {
			t.Errorf("%s by %s: %v", events[0].Action, events[0].Actor, events[0].Details)
		}
		if !maps.Equal(app.Status.NamespaceUIDs, want) {
			t.Errorf("on record are %v, want %v", app.Status.NamespaceUIDs, want)
		}
	}
	look(nil)
	r.Client = live // The cache has it now.
	look(nil)
	r.Client, r.APIReader = holding(namespace("second")), holding(namespace("second"))
	look(map[string]string{"api": "second"})
}
