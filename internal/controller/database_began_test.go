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
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/multicluster"
	"github.com/chorister-dev/chorister/internal/query"
)

// oneCluster has production in c, and the rest in the cluster of these tests.
type oneCluster struct {
	multicluster.ClientFactory
	c   client.Client
	err error // why there is no client for it
}

func (o oneCluster) ClientForRole(context.Context, multicluster.ClusterRole) (client.Client, string, error) {
	return o.c, "far", nil
}
func (o oneCluster) ClientFor(context.Context, string) (client.Client, error) { return o.c, o.err }

// unbornWorld is all that a database leaves that StackGres can't start with its backup, as seen on a cluster on 2026-12-26: PostgreSQL ended with
// "recovery ended before configured recovery target was reached", again and again.
type unbornWorld struct {
	app       *choristerv1alpha1.ChoApplication
	namespace *corev1.Namespace
	db        *choristerv1alpha1.ChoDatabase
	cluster   *unstructured.Unstructured
	claim     *corev1.PersistentVolumeClaim
	volume    *corev1.PersistentVolume
	leader    *corev1.Endpoints //nolint:staticcheck // Patroni writes it.
	config    *corev1.Endpoints //nolint:staticcheck // Patroni writes it.
	pod       *corev1.Pod
	more      []client.Object
	files     []string
	away      bool
	noBackup  bool           // The SGBackup that cluster was to begin with isn't there.
	storage   map[string]any // what that SGBackup has of its bucket, where it differs from the one of the ChoCluster
}

const (
	unbornFrom   = "s3://safe/sgbackups.stackgres.io/bank-pay/pay-main/2026-12-25-04-24-21/16"
	unbornOther  = "s3://safe/sgbackups.stackgres.io/bank-pay/pay-main/2026-12-24-04-24-21/16"
	unbornFolder = "sgbackups.stackgres.io/bank-pay/pay-main/2026-12-26-10-01-17/16"
)

var _ = Describe("A database that never began with its backup", func() {
	at := func(clock string) metav1.Time {
		t, err := time.Parse(time.TimeOnly, clock)
		if err != nil {
			panic(err)
		}
		return metav1.Date(2026, 12, 26, t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
	}
	ended := func(from, to string) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{ExitCode: 1, StartedAt: at(from), FinishedAt: at(to)}
	}

	var w *unbornWorld
	BeforeEach(func() {
		namespace, db := databaseAtWork()
		namespace.Annotations = map[string]string{"chorister.dev/owner": "ChoApplication/cho-system/bank"}
		w = &unbornWorld{namespace: namespace, db: db,
			app: &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank", UID: "a"}}}
		db.UID, db.CreationTimestamp = "d", at("10:01:00")
		db.Spec.RestoreFrom, db.Spec.RestoreTime = unbornFrom, &metav1.Time{Time: at("09:00:00").Time}

		w.cluster = buildSGCluster(db, "pay-main", "pay-main", 1, "")
		w.cluster.SetUID("c1")
		w.cluster.SetCreationTimestamp(at("10:01:15"))
		Expect(unstructured.SetNestedField(w.cluster.Object, restoredName(db), "spec", "initialData", "restore", "fromBackup", "name")).To(Succeed())
		Expect(unstructured.SetNestedStringSlice(w.cluster.Object, []string{unbornFolder}, "status", "backupPaths")).To(Succeed())

		w.claim = &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "data-0", UID: "u1", CreationTimestamp: at("10:01:20"),
			Labels: map[string]string{"stackgres.io/cluster-name": "pay-main"}}}
		w.claim.Spec.VolumeName, w.claim.Status.Phase = "pv-0", corev1.ClaimBound
		w.volume = &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "pv-0", CreationTimestamp: at("10:01:25"),
			Annotations: map[string]string{"pv.kubernetes.io/provisioned-by": "driver.longhorn.io"}}}
		w.leader = &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main", CreationTimestamp: at("10:01:16")}}       //nolint:staticcheck // As above.
		w.config = &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-config", CreationTimestamp: at("10:01:16"), //nolint:staticcheck // As above.
			Annotations: map[string]string{"config": "{}"}}}
		w.pod = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-0"}, Spec: corev1.PodSpec{NodeName: "m1",
			Volumes: []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-0"}}}}},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "patroni", RestartCount: 3,
				State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				LastTerminationState: corev1.ContainerState{Terminated: ended("10:05:00", "10:05:40")}}}}}
	})

	// starts returns the cluster and the bucket with all of w.
	starts := func() client.Client {
		GinkgoHelper()
		server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, q *http.Request) {
			if w.away {
				rw.WriteHeader(http.StatusServiceUnavailable)
			}
			_, _ = fmt.Fprint(rw, "<ListBucketResult>")
			for _, name := range w.files {
				if strings.HasPrefix(name, q.URL.Query().Get("prefix")) && name > q.URL.Query().Get("start-after") {
					_, _ = fmt.Fprintf(rw, "<Contents><Key>%s</Key><LastModified>2026-12-26T10:30:00Z</LastModified><Size>9</Size></Contents>", name)
				}
			}
			_, _ = fmt.Fprint(rw, "</ListBucketResult>")
		}))
		DeferCleanup(server.Close)
		bucket := &choristerv1alpha1.ChoCluster{ObjectMeta: metav1.ObjectMeta{Name: "cluster"}, Spec: choristerv1alpha1.ChoClusterSpec{
			DatabaseBackups: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: server.URL, CredentialsSecret: "bucket"}}}
		key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace(), Name: "bucket"},
			Data: map[string][]byte{backupAccessKey: []byte("me"), backupSecretKey: []byte("x")}}
		writes := 0
		where := func() map[string]any {
			return map[string]any{"type": "s3Compatible", "s3Compatible": map[string]any{"bucket": "safe", "endpoint": server.URL}}
		}
		all := []client.Object{bucket, key, ofStackGres(w.db, sgObjectStorageGVK, where())}
		if w.cluster != nil && beginningOf(w.cluster) != "" && !w.noBackup {
			began, storage := ofStackGres(w.db, sgBackupGVK, map[string]any{"sgCluster": "bank-pay.pay-main", "managedLifecycle": false}), where()
			maps.Copy(storage["s3Compatible"].(map[string]any), w.storage)
			began.SetName(beginningOf(w.cluster))
			began.Object["status"] = map[string]any{"internalName": "base_000000010000000000000005", "backupPath": strings.TrimPrefix(unbornFrom, "s3://safe/"),
				"process": map[string]any{"status": "Completed"}, "sgBackupConfig": map[string]any{"storage": storage}}
			all = append(all, began)
		}
		if gave := w.db.Annotations[givesUpAnnotation]; gave != "" && !strings.Contains(gave, beginsMark) { // It was for the spec as it is here.
			w.db.Annotations[givesUpAnnotation] += " " + beginsMark + howBegins(w.db)
		}
		for _, o := range append([]client.Object{w.app, w.namespace, w.db, w.cluster, w.claim, w.volume, w.leader, w.config, w.pod}, w.more...) {
			if !reflect.ValueOf(o).IsNil() {
				o = o.DeepCopyObject().(client.Object)
				o.SetResourceVersion("")
				all = append(all, o)
			}
		}
		return withStackGres(&writes, all...)
	}
	wants := func(from string, time *metav1.Time) promotionContent {
		_, db := databaseAtWork()
		db.Spec.RestoreFrom, db.Spec.RestoreTime = from, time
		return promotionContent{{kindDatabase, db}}
	}
	// asks returns what a request says is given up, what else it warns of, and why it fails.
	asks := func(c client.Client, content promotionContent) (string, []string, string) {
		GinkgoHelper()
		production := promotionContent{{kindDatabase, w.db}}
		gives, err := content.givesUp(ctx, c, "bank-pay", production)
		Expect(err).NotTo(HaveOccurred())
		_, warns, err := content.restorePoints(ctx, c, "bank-pay", production)
		Expect(err).NotTo(HaveOccurred())
		problem, err := content.cantRestore(ctx, c, "bank-pay", production)
		Expect(err).NotTo(HaveOccurred())
		return gives["main"].says, warns, problem
	}
	// approves copies content into production, with what the approvers saw.
	approves := func(c client.Client, content promotionContent, saw ...string) {
		GinkgoHelper()
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-2"}}
		pr.Status.Content = &choristerv1alpha1.PromotionContent{Warnings: saw}
		Expect(content.copyTo(ctx, c, "bank-pay", pr, func() error { return nil })).To(Succeed())
	}
	log := audit.NewMemoryLogger()
	round := func(c client.Client) error {
		GinkgoHelper()
		db := &choristerv1alpha1.ChoDatabase{}
		Expect(c.Get(ctx, client.ObjectKeyFromObject(w.db), db)).To(Succeed())
		app := &choristerv1alpha1.ChoApplication{}
		Expect(c.Get(ctx, client.ObjectKeyFromObject(w.app), app)).To(Succeed())
		r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}
		plan := &backupPlan{app: app, storage: "pay-main"}
		all := &choristerv1alpha1.ChoClusterList{}
		Expect(c.List(ctx, all)).To(Succeed())
		plan.bucket = all.Items[0].Spec.DatabaseBackups
		Expect(plan.readKey(ctx, c)).To(Succeed())
		return r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", plan)
	}
	claims := func(c client.Client) (names []string) {
		GinkgoHelper()
		list := &corev1.PersistentVolumeClaimList{}
		Expect(c.List(ctx, list)).To(Succeed())
		for _, one := range list.Items {
			names = append(names, one.Name)
		}
		return names
	}
	// begins returns the UID of the SGCluster and the SGBackup that it begins with.
	begins := func(c client.Client) (string, string) {
		GinkgoHelper()
		cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"})
		Expect(err).NotTo(HaveOccurred())
		if cluster == nil {
			return "", ""
		}
		name, _, _ := unstructured.NestedString(cluster.(*unstructured.Unstructured).Object, "spec", "initialData", "restore", "fromBackup", "name")
		return string(cluster.GetUID()), name
	}
	refresh := func(c client.Client) {
		GinkgoHelper()
		db := &choristerv1alpha1.ChoDatabase{}
		Expect(c.Get(ctx, client.ObjectKeyFromObject(w.db), db)).To(Succeed())
		w.db = db
	}
	BeforeEach(func() { log = audit.NewMemoryLogger() })

	DescribeTable("gives its place to an approved promotion", func(from string, says, name string, details map[string]string) {
		c := starts()
		content := wants(from, nil)
		gives, warns, problem := asks(c, content)
		Expect(problem).To(BeEmpty())
		Expect(warns).To(BeEmpty())
		Expect(gives).To(HavePrefix("ChoDatabase main begins again " + says + ". "))
		Expect(gives).To(And(ContainSubstring("never began"), ContainSubstring("SGCluster pay-main"), ContainSubstring("volume claim data-0"), ContainSubstring("volume pv-0"),
			ContainSubstring("pay-main-from-2026-12-25-04-24-21-at-2026-12-26-09-00-00")))

		By("and never without one")
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))

		approves(c, content, gives)
		Expect(c.Create(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}})).To(Succeed())
		Expect(round(c)).To(MatchError(ContainSubstring("as soon as what is left of it is deleted")))
		uid, _ := begins(c)
		Expect(uid).To(BeEmpty())
		refresh(c)
		Expect(deletesItself(w.db, "SGCluster/bank-pay/pay-main")).To(BeTrue())
		Expect(deletesItself(w.db, "PersistentVolumeClaim/bank-pay/data-0")).To(BeTrue())
		Expect(deletesItself(w.db, "PersistentVolumeClaim/bank-pay/data-1")).To(BeFalse())
		Expect(claims(c)).To(ConsistOf("data-0"), "its StatefulSet would make a new one")
		Expect(c.Delete(ctx, &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}})).To(Succeed())
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		Expect(claims(c)).To(BeEmpty())
		Expect(round(c)).To(Succeed())
		uid, with := begins(c)
		Expect(uid).NotTo(Equal("c1"))
		Expect(with).To(Equal(name))
		want := And(HaveKeyWithValue("request", "pay-2"), HaveKeyWithValue("givenUp",
			And(ContainSubstring("never began"), ContainSubstring("SGCluster pay-main"), ContainSubstring("volume claim data-0"), ContainSubstring("volume pv-0"))))
		for key, value := range details {
			want = And(want, HaveKeyWithValue(key, value))
		}
		Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseBeginsAgain"), HaveField("Domain", "pay"), HaveField("Details", want))))

		By("and what it has then stays")
		next := w.claim.DeepCopy()
		next.Name, next.UID, next.ResourceVersion = "data-next", "u9", ""
		Expect(c.Create(ctx, next)).To(Succeed())
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-next"))
		Expect(log.GetEvents()).To(HaveLen(1))
	},
		Entry("without the time", unbornFrom, "with the backup "+unbornFrom, "pay-main-from-2026-12-25-04-24-21", map[string]string{"backup": unbornFrom}),
		Entry("with another path", unbornOther, "with the backup "+unbornOther, "pay-main-from-2026-12-24-04-24-21", map[string]string{"backup": unbornOther}),
		Entry("without a backup", "", "empty, without a backup", "", map[string]string{"begins": "empty"}),
	)

	It("gives its place after a wrong path too, while it tries once more", func() {
		w.db.Spec.RestoreTime = nil
		Expect(unstructured.SetNestedField(w.cluster.Object, restoredName(w.db), "spec", "initialData", "restore", "fromBackup", "name")).To(Succeed())
		w.config.Annotations["initialize"] = "" // Patroni holds the place with that while it tries.
		w.pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at("10:06:00")}}
		gives, _, problem := asks(starts(), wants(unbornOther, nil))
		Expect(problem).To(BeEmpty())
		Expect(gives).To(ContainSubstring("never began"))
	})

	// Each is one sign that it ran, or that nobody can tell. All others say that it never began.
	doubts := func(entry func(what, why string, change func())) {
		entry("chorister saw it run", "has data in production", func() {
			w.db.Status.Restored = &choristerv1alpha1.RestoredBackup{Path: unbornFrom, Time: w.db.Spec.RestoreTime.DeepCopy(), At: at("10:03:00")}
		})
		entry("it has a backup of its own", "it has a backup of its own", func() {
			w.db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{Path: "s3://safe/" + unbornFolder, StartedAt: at("10:03:00")}
		})
		entry("it had a backup of its own", "it has a backup of its own", func() {
			w.db.Status.LostBackup = &choristerv1alpha1.DatabaseBackup{Path: "s3://safe/" + unbornFolder, StartedAt: at("10:03:00")}
		})
		entry("changes of it are in the bucket", "it has a backup of its own", func() {
			w.db.Status.Changes = &choristerv1alpha1.SavedChanges{Until: at("10:03:00")}
		})
		entry("another domain can log in", "another domain could log in", func() {
			w.db.Status.Consumers = []choristerv1alpha1.DatabaseConsumer{{User: "shop.web", Admitted: true}}
		})
		entry("the application has it on record as one that ran", "ran since", func() {
			since := at("10:03:00")
			w.app.Status.Databases = map[string]choristerv1alpha1.DatabaseState{"pay/main": {UID: "d", PrimarySince: &since}}
		})
		entry("Patroni wrote down which system it is", "Patroni has it as one that ran", func() { w.config.Annotations["initialize"] = "7588437711498739716" })
		entry("an instance took over once", "Patroni has it as one that ran", func() { w.config.Annotations["history"] = `[[1,83886240,"no recovery target specified"]]` })
		for _, sign := range []string{"leader", "acquireTime", "renewTime", "transitions", "optime"} {
			entry("Patroni noted "+sign+" of a primary instance", "Patroni has it as one that ran", func() { w.leader.Annotations = map[string]string{sign: "0"} })
		}
		entry("Patroni's note is gone", "Patroni's note", func() { w.config = nil })
		entry("Patroni's note was made again after the last try", "hasn't tried to start it since", func() { w.config.CreationTimestamp = at("10:05:01") })
		entry("it begins for the first time", "hasn't tried to start it since", func() {
			w.pod.Status.ContainerStatuses[0] = corev1.ContainerStatus{Name: "patroni", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at("10:02:00")}}}
		})
		entry("only another container ended", "hasn't tried to start it since", func() { w.pod.Status.ContainerStatuses[0].Name = "envoy" })
		entry("it has no pod", "hasn't tried to start it since", func() { w.pod = nil })
		entry("its pod is ready", "is ready", func() { w.pod.Status.ContainerStatuses[0].Ready = true })
		entry("StackGres ran a script in it", "StackGres ran a script in it", func() {
			Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"id": int64(1), "scripts": []any{map[string]any{"id": int64(0), "version": int64(0)}}}},
				"status", "managedSql", "scripts")).To(Succeed())
		})
		entry("its volume claim is older than it", "volume claim data-0 is older", func() { w.claim.CreationTimestamp = at("10:01:14") })
		entry("one of two volume claims is older", "volume claim data-1 is older", func() {
			old := w.claim.DeepCopy()
			old.Name, old.UID, old.CreationTimestamp = "data-1", "u2", at("09:00:00")
			w.more = append(w.more, old)
		})
		entry("its volume was there before the claim", "volume pv-0 was there before", func() { w.volume.CreationTimestamp = at("10:01:19") })
		entry("nobody made its volume for the claim", "volume pv-0 wasn't made for claim data-0", func() { w.volume.Annotations = nil })
		entry("nobody knows its volume", "volume of claim data-0", func() { w.volume = nil })
		entry("its claim has no volume yet", "volume of claim data-0", func() { w.claim.Spec.VolumeName = "" })
		entry("it sent changes to the bucket", "files in the bucket", func() { w.files = []string{unbornFolder + "/wal_005/00000002.history.lz4"} })
		entry("nobody knows its folder in the bucket", "which folder", func() { unstructured.RemoveNestedField(w.cluster.Object, "status", "backupPaths") })
		entry("it has had more than one folder in the bucket", "which folder", func() {
			Expect(unstructured.SetNestedStringSlice(w.cluster.Object, []string{unbornFolder, "sgbackups.stackgres.io/bank-pay/pay-main/2026-12-26-11-00-00/17"}, "status", "backupPaths")).To(Succeed())
		})
		entry("the ChoCluster names another bucket now", "the ChoCluster names another bucket now", func() { w.storage = map[string]any{"bucket": "old"} })
		entry("the ChoCluster names another place of the bucket now", "the ChoCluster names another bucket now", func() { w.storage = map[string]any{"endpoint": "https://old.example.com"} })
		entry("nobody knows its bucket", "nobody knows which bucket", func() { w.noBackup = true })
		entry("the bucket doesn't answer", "can't look into the bucket", func() { w.away = true })
		entry("it didn't begin with a backup", "has data in production", func() { unstructured.RemoveNestedField(w.cluster.Object, "spec", "initialData") })
	}

	Describe("keeps its place when chorister can't be sure:", func() {
		doubts(func(what, why string, change func()) {
			It(what, func() {
				change()
				c := starts()
				for _, from := range []string{unbornFrom, unbornOther} {
					gives, _, problem := asks(c, wants(from, nil))
					Expect(gives).To(BeEmpty())
					Expect(problem).To(ContainSubstring(why))
				}
				gives, warns, problem := asks(c, wants("", nil))
				Expect([]string{gives, problem}).To(HaveEach(BeEmpty()), "it goes on as it is")
				if why == "has data in production" {
					Expect(warns).To(BeEmpty())
				} else {
					Expect(warns).To(ConsistOf(And(ContainSubstring("goes on"), ContainSubstring(why))))
				}
			})
		})
	})

	Describe("isn't deleted if that comes up after the approval:", func() {
		doubts(func(what, _ string, change func()) {
			It(what, func() {
				for _, from := range []string{unbornOther, ""} {
					w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = from, nil
					w.db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1"}
					if from == unbornOther {
						change()
					}
					c := starts()
					before := claims(c)
					Expect(round(c)).To(Succeed())
					Expect(claims(c)).To(Equal(before))
					uid, _ := begins(c)
					Expect(uid).To(Equal("c1"))
					Expect(log.GetEvents()).To(BeEmpty())
				}
			})
		})
	})

	It("isn't deleted when it isn't what the approvers gave up", func() {
		for _, gave := range []string{"pay-2 u1", "pay-2 c1", "pay-2 u2 c2"} {
			w.db.Annotations = map[string]string{givesUpAnnotation: gave}
			w.db.Spec.RestoreTime = nil
			c := starts()
			Expect(round(c)).To(Succeed())
			Expect(claims(c)).To(ConsistOf("data-0"))
			Expect(log.GetEvents()).To(BeEmpty())
			db := &choristerv1alpha1.ChoDatabase{}
			Expect(c.Get(ctx, client.ObjectKeyFromObject(w.db), db)).To(Succeed())
			Expect(db.Annotations).To(BeEmpty(), "what comes later needs another approval")
		}
	})

	It("keeps its volume if somebody else deletes its SGCluster after the approval, because nobody can look then", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1"}
		w.db.Spec.RestoreTime, w.cluster = nil, nil
		c := starts()
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))
	})

	It("keeps its volume if its last try succeeded after all while chorister deleted it, and waits while the bucket can't say so", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1"}
		w.db.Spec.RestoreTime = nil
		c := starts()
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		w.away = true
		Expect(round(c)).To(MatchError(HavePrefix("It hasn't begun again yet, and waits until chorister can be sure that it never began: chorister can't look into the bucket")))
		Expect(claims(c)).To(ConsistOf("data-0"))
		w.away, w.files = false, []string{unbornFolder + "/wal_005/00000002.history.lz4"}
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))
		_, with := begins(c)
		Expect(with).To(BeEmpty(), "it goes on with what is on its volume")
	})

	It("keeps its volume if the ChoCluster names another bucket while chorister deletes it, because that has nothing of it", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1"}
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		c := starts()
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		all := &choristerv1alpha1.ChoClusterList{}
		Expect(c.List(ctx, all)).To(Succeed())
		all.Items[0].Spec.DatabaseBackups.Bucket = "new"
		Expect(c.Update(ctx, &all.Items[0])).To(Succeed())
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))
	})

	It("keeps its place while the bucket is away after the approval, and gives it when that is back", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1"}
		w.db.Spec.RestoreTime, w.away = nil, true
		c := starts()
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))
		Expect(c.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
		ready := metav1.Condition{Status: metav1.ConditionFalse, Message: "Doesn't run"}
		Expect((&ChoDatabaseReconciler{Client: c}).sayRestored(ctx, w.db, &backupPlan{app: w.app}, false, &ready)).To(Succeed())
		Expect(ready.Message).To(And(ContainSubstring("can't look into the bucket"), ContainSubstring("chorister looks again")))
		w.away = false
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
	})

	It("loses the approval with a later promotion whose approvers don't see it", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreTime = nil
		c := starts()
		approves(c, wants("", nil))
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))
		uid, _ := begins(c)
		Expect(uid).To(Equal("c1"))
	})

	// tries has a promotion copy content into production, and returns why it doesn't.
	tries := func(c client.Client, content promotionContent, saw ...string) error {
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-2"}}
		pr.Status.Content = &choristerv1alpha1.PromotionContent{Warnings: saw}
		return content.copyTo(ctx, c, "bank-pay", pr, func() error { return nil })
	}
	beWaiting := func(why string) types.GomegaMatcher {
		return And(WithTransform(func(err error) bool { why := (*notAsRead)(nil); return errors.As(err, &why) && why.waits }, BeTrue()), MatchError(ContainSubstring(why)))
	}
	const replaced = "ChoDatabase main in production is being replaced: it was approved in request pay-1 that it begins again with the backup " + unbornFrom

	It("begins with the approved backup when another promotion wants none while chorister replaces it", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreTime = nil
		c := starts()
		work := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}}
		Expect(c.Create(ctx, work)).To(Succeed())
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError(""))) // The SGCluster goes.
		waits := func(when string) {
			GinkgoHelper()
			refresh(c)
			gives, warns, problem := asks(c, wants("", nil))
			Expect([]string{gives, problem}).To(HaveEach(BeEmpty()), when)
			Expect(warns).To(ConsistOf(replaced+". This promotion waits until that is done. Without spec.restoreFrom, the database then keeps what it began with"), when)
			for _, from := range []string{"", unbornOther} {
				Expect(tries(c, wants(from, nil))).To(beWaiting(replaced), when)
			}
			before := w.db.DeepCopy()
			refresh(c)
			Expect(w.db.ResourceVersion).To(Equal(before.ResourceVersion), when)
		}
		waits("while its volume is there")
		Expect(c.Delete(ctx, work)).To(Succeed())
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		Expect(claims(c)).To(BeEmpty())
		waits("before the next SGCluster is there")
		Expect(round(c)).To(Succeed())
		_, with := begins(c)
		Expect(with).To(Equal("pay-main-from-2026-12-25-04-24-21"))

		By("and then the other promotion goes on")
		waits("until chorister has seen the next SGCluster")
		Expect(round(c)).To(Succeed())
		Expect(tries(c, wants("", nil))).To(Succeed())
		Expect(round(c)).To(Succeed())
		_, with = begins(c)
		Expect(with).To(Equal("pay-main-from-2026-12-25-04-24-21"))
	})

	It("begins empty as approved when another promotion wants a backup while chorister replaces it", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		c := starts()
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		Expect(claims(c)).To(BeEmpty())
		Expect(tries(c, wants(unbornFrom, nil))).To(beWaiting("it was approved in request pay-1 that it begins again empty"))
		Expect(round(c)).To(Succeed())
		uid, with := begins(c)
		Expect(uid).NotTo(Equal("c1"))
		Expect(with).To(BeEmpty())
	})

	It("waits for the approved beginning too when chorister stopped before it deleted anything", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreTime = nil
		c, stops := starts(), true
		one := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			if stops {
				return errors.New("chorister was stopped here")
			}
			return c.Delete(ctx, o, opts...)
		}})
		Expect(round(one)).To(MatchError(ContainSubstring("stopped here")))
		stops, w.away = false, true
		refresh(c)
		Expect(tries(c, wants("", nil))).To(beWaiting(replaced))
		Expect(round(c)).To(Succeed())
		w.away = false
		for range 4 {
			_ = round(c)
		}
		_, with := begins(c)
		Expect(with).To(Equal("pay-main-from-2026-12-25-04-24-21"))
		Expect(log.GetEvents()).To(HaveEach(HaveField("ID", log.GetEvents()[0].ID)), "it's one replacement")
	})

	It("deletes nothing on the approval of something else than its spec says", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1 " + beginsMark + unbornFrom}
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		c := starts()
		Expect(round(c)).To(Succeed())
		uid, _ := begins(c)
		Expect(uid).To(Equal("c1"))
		Expect(claims(c)).To(ConsistOf("data-0"))

		By("also when the spec changed after chorister read it")
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1 " + beginsMark + unbornFrom}
		w.db.Spec.RestoreFrom = unbornFrom
		c = starts()
		late := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, o client.Object, p client.Patch, opts ...client.PatchOption) error {
			if o.GetName() == w.db.Name {
				approves(c, wants("", nil))
			}
			return c.Patch(ctx, o, p, opts...)
		}})
		Expect(apierrors.IsConflict(round(late))).To(BeTrue())
		uid, _ = begins(c)
		Expect(uid).To(Equal("c1"))
		Expect(log.GetEvents()).To(BeEmpty())

		By("and another promotion copies nothing over an approval on which chorister began to delete just now")
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1 " + beginsMark + unbornFrom}
		c = starts()
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-2"}, Status: choristerv1alpha1.ChoPromotionRequestStatus{Content: &choristerv1alpha1.PromotionContent{}}}
		Expect(apierrors.IsConflict(wants("", nil).copyTo(ctx, c, "bank-pay", pr, func() error {
			refresh(c)
			w.db.Annotations[givesUpAnnotation] += " " + begunMark + unbornFolder
			return c.Update(ctx, w.db)
		}))).To(BeTrue())
		refresh(c)
		Expect(w.db.Spec.RestoreFrom).To(Equal(unbornFrom))

		By("and makes nothing either once its volume is gone")
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1 " + beginsMark + unbornFrom + " " + begunMark + unbornFolder}
		w.db.Spec.RestoreFrom, w.cluster, w.claim = "", nil, nil
		c = starts()
		Expect(round(c)).To(MatchError(ContainSubstring("Its spec says something else by now")))
		uid, _ = begins(c)
		Expect(uid).To(BeEmpty())
	})

	It("is replaced as the approvers read, or the promotion waits for the bucket or is over", func() {
		c := starts()
		saw, _, _ := asks(c, wants("", nil))
		Expect(saw).To(HavePrefix("ChoDatabase main begins again empty"))
		w.away = true
		Expect(tries(c, wants("", nil), saw)).To(beWaiting("can't look into the bucket"))
		w.away, w.files = false, []string{unbornFolder + "/wal_005/00000002.history.lz4"}
		Expect(tries(c, wants("", nil), saw)).To(And(Not(beWaiting("")), MatchError(ContainSubstring("it has files in the bucket"))))
		refresh(c)
		Expect(w.db.Spec.RestoreFrom).To(Equal(unbornFrom))

		By("and copying once more doesn't take the approval away")
		w.files = nil
		Expect(tries(c, wants("", nil), saw)).To(Succeed())
		w.away = true
		Expect(tries(c, wants("", nil), saw)).To(Succeed())
		w.away = false
		for range 5 {
			_ = round(c)
		}
		uid, _ := begins(c)
		Expect(uid).NotTo(Equal("c1"))
		Expect(tries(c, wants("", nil), saw)).To(Succeed(), "it's done")
	})

	// sandbox makes dora's sandbox with a database main that begins with the backup from, in the cluster of these tests. ask makes a request to promote
	// it to production in c, and next has chorister work on that, and returns its phase.
	sandbox := func(c client.Client, from string) (wanted *choristerv1alpha1.ChoDatabase, ask func(name string) *choristerv1alpha1.ChoPromotionRequest, next func(*choristerv1alpha1.ChoPromotionRequest) string) {
		GinkgoHelper()
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "bank"}, Spec: choristerv1alpha1.ChoApplicationSpec{
			Owners: []string{"owner@example.com"}, Domains: []choristerv1alpha1.DomainSpec{{Name: "pay"}},
			Policy: choristerv1alpha1.ApplicationPolicy{Compliance: "essential", Promotion: choristerv1alpha1.PromotionPolicy{RequiredApprovers: 1, AllowedRoles: []string{"developer"}}}}}
		namespace := SandboxNamespace("bank", "pay", "dora")
		wanted = wants(from, nil)[0].object.(*choristerv1alpha1.ChoDatabase)
		wanted.Namespace = namespace
		puts := func(o client.Object) {
			GinkgoHelper()
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, o))).To(Succeed()) })
		}
		// A namespace never goes from this API server, so the next test finds it.
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Annotations: madeByChorister(namespace)}}))).To(Succeed())
		puts(app)
		puts(wanted)
		putOnRecord(app)
		r := &ChoPromotionRequestReconciler{Client: k8sClient, Scheme: scheme.Scheme, AuditLogger: &switchLogger{without: "SandboxComponent"}, ClusterClients: oneCluster{c: c}}
		r.RolloutLimit = time.Nanosecond // What waits for more than its rollout has to wait longer.
		return wanted, func(name string) *choristerv1alpha1.ChoPromotionRequest {
				GinkgoHelper()
				pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name},
					Spec: choristerv1alpha1.ChoPromotionRequestSpec{Application: "bank", Domain: "pay", Sandbox: "dora", RequestedBy: "dora@example.com"}}
				puts(pr)
				return pr
			}, func(pr *choristerv1alpha1.ChoPromotionRequest) string {
				GinkgoHelper()
				for range 4 {
					_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(pr)})
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pr), pr)).To(Succeed())
				return pr.Status.Phase
			}
	}

	It("has a request made again if its approvers didn't read that the database begins again", func() {
		w.namespace.Annotations, w.app.Namespace = madeByChorister("bank-pay"), "default"
		w.pod.Status.ContainerStatuses[0] = corev1.ContainerStatus{Name: "patroni", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at("10:02:00")}}}
		c := starts()
		_, ask, next := sandbox(c, "")
		pr := ask("began-later")
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending), "%+v", pr.Status.Conditions)
		Expect(pr.Status.Content.Warnings).To(ContainElement(ContainSubstring("goes on to begin with SGBackup")))

		By("the first try fails only now")
		pod := w.pod.DeepCopy()
		pod.Status.ContainerStatuses[0] = corev1.ContainerStatus{Name: "patroni", LastTerminationState: corev1.ContainerState{Terminated: ended("10:02:00", "10:40:00")}}
		Expect(c.Status().Update(ctx, pod)).To(Succeed())
		pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "ben@example.com", Role: "developer", ApprovedAt: metav1.Now()}}
		Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionFailed))
		Expect(pr.Status.Conditions).To(ContainElement(And(HaveField("Reason", "DataLost"), HaveField("Message", ContainSubstring("ChoDatabase main begins again empty")))))
		refresh(c)
		Expect(w.db.Spec.RestoreFrom).To(Equal(unbornFrom))
		Expect(w.db.Annotations).NotTo(HaveKey(givesUpAnnotation))
	})

	It("is still replaced when another promotion that wants the same comes in between", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreTime = nil
		c := starts()
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError(""))) // The SGCluster goes.
		approves(c, wants(unbornFrom, nil))
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
		Expect(claims(c)).To(BeEmpty(), "else it goes on with a volume on which it never began")
		Expect(round(c)).To(Succeed())
		_, with := begins(c)
		Expect(with).To(Equal("pay-main-from-2026-12-25-04-24-21"))
	})

	It("isn't deleted after the approval if it tries what is approved already", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-2 u1 c1"}
		w.db.Spec.RestoreTime = nil // With one, the look for a backup of that time would keep it too.
		Expect(unstructured.SetNestedField(w.cluster.Object, restoredName(w.db), "spec", "initialData", "restore", "fromBackup", "name")).To(Succeed())
		c := starts()
		Expect(round(c)).To(Succeed())
		uid, _ := begins(c)
		Expect(uid).To(Equal("c1"))
		Expect(claims(c)).To(ConsistOf("data-0"))
		Expect(log.GetEvents()).To(BeEmpty())
	})

	It("gives its place too if the application has another database of its name on record", func() {
		since := at("10:03:00")
		w.app.Status.Databases = map[string]choristerv1alpha1.DatabaseState{"pay/main": {UID: "before", PrimarySince: &since}}
		gives, _, _ := asks(starts(), wants("", nil))
		Expect(gives).To(ContainSubstring("never began"))
	})

	It("has a request wait while the bucket is away at the approval, changes nothing before, and goes on by itself", func() {
		w.namespace.Annotations = madeByChorister("bank-pay")
		w.app.Namespace = "default"
		c := starts()
		wanted, ask, next := sandbox(c, unbornOther)
		pr := ask("never-began")
		waits := func() string {
			if one := meta.FindStatusCondition(pr.Status.Conditions, conditionDatabasesSettled); one != nil {
				return one.Message
			}
			return ""
		}
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending), "%+v", pr.Status.Conditions)
		Expect(pr.Status.Content.Warnings).To(ContainElement(HavePrefix("ChoDatabase main begins again with the backup " + unbornOther)))
		w.away = true
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending), "with a backup too")
		Expect(waits()).To(ContainSubstring("can't look into the bucket"))
		w.away = false
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending))
		Expect(waits()).To(BeEmpty())

		By("and without a backup")
		wanted.Spec.RestoreFrom = ""
		Expect(k8sClient.Update(ctx, wanted)).To(Succeed())
		pr = ask("never-began-empty")
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending), "%+v", pr.Status.Conditions)
		Expect(pr.Status.Content.Warnings).To(ContainElement(HavePrefix("ChoDatabase main begins again empty")))
		w.away = true
		pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "ben@example.com", Role: "developer", ApprovedAt: metav1.Now()}}
		Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending))
		Expect(waits()).To(And(ContainSubstring("can't look into the bucket"), ContainSubstring("changes nothing before")))
		Expect(query.PromotionState(pr)).To(ContainSubstring("can't look into the bucket"))
		refresh(c)
		Expect(w.db.Spec.RestoreFrom).To(Equal(unbornFrom))
		w.away = false
		Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionExecuting))
		Expect(waits()).To(BeEmpty())
		refresh(c)
		Expect(w.db.Spec.RestoreFrom).To(BeEmpty())
		for range 3 {
			_ = round(c)
		}
		cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"})
		Expect(err).NotTo(HaveOccurred())
		Expect(cluster).NotTo(Or(BeNil(), HaveField("GetUID()", BeEquivalentTo("c1"))))
		Expect(beginningOf(cluster)).To(BeEmpty())
	})

	It("doesn't begin empty on an approval to begin again with a backup, when its machine is gone", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		w.volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain
		w.volume.Spec.NodeAffinity = &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"m2"}}}}}}}
		w.config.Annotations["initialize"] = "7588437711498739716"
		w.more = []client.Object{&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "m1", Labels: map[string]string{corev1.LabelHostname: "m1"}}}}
		c := starts()
		Expect(round(c)).To(Succeed())
		Expect(claims(c)).To(ConsistOf("data-0"))
	})

	It("is one that never began too if it ran before its data was lost", func() {
		w.db.Status.Restored = &choristerv1alpha1.RestoredBackup{Path: unbornOther}
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u0 c0"}
		w.cluster, w.claim, w.volume, w.db.Spec.RestoreTime = nil, nil, nil, nil
		before := at("09:00:00")
		w.app.Status.Databases = map[string]choristerv1alpha1.DatabaseState{"pay/main": {UID: "d", PrimarySince: &before}}
		c := starts()
		Expect(round(c)).To(Succeed())
		Expect(c.Get(ctx, client.ObjectKeyFromObject(w.db), w.db)).To(Succeed())
		Expect(w.db.Status.Restored).To(BeNil(), "that was the one before")
		uid, _ := begins(c)
		Expect(uid).NotTo(Equal("c1"))
	})

	It("needs nothing when a promotion wants what it tries already", func() {
		time := w.db.Spec.RestoreTime.DeepCopy()
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		gives, warns, problem := asks(starts(), wants(unbornFrom, time))
		Expect(gives).To(BeEmpty())
		Expect(warns).To(BeEmpty())
		Expect(problem).To(BeEmpty())
	})

	It("still tries with the one before when chorister wasn't sure after the approval, and says so", func() {
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = unbornOther, nil
		c := starts()
		ready := metav1.Condition{Status: metav1.ConditionFalse, Message: "Doesn't run"}
		Expect((&ChoDatabaseReconciler{Client: c}).sayRestored(ctx, w.db, &backupPlan{app: w.app}, false, &ready)).To(Succeed())
		Expect(ready.Message).To(And(ContainSubstring("goes on to begin with SGBackup pay-main-from-2026-12-25"), ContainSubstring("ask for the promotion again")))
		gives, _, problem := asks(c, wants(unbornOther, nil))
		Expect(problem).To(BeEmpty())
		Expect(gives).To(ContainSubstring("never began"))
	})

	It("says how to get out of it", func() {
		c := starts()
		ready := metav1.Condition{Status: metav1.ConditionFalse, Message: "Doesn't run"}
		Expect((&ChoDatabaseReconciler{Client: c}).sayRestored(ctx, w.db, &backupPlan{app: w.app}, false, &ready)).To(Succeed())
		Expect(ready.Message).To(And(ContainSubstring("kubectl logs"), ContainSubstring("--previous"), ContainSubstring("promote it with another spec.restoreFrom or spec.restoreTime, or without")))
		Expect(ready.Message).NotTo(ContainSubstring("archived"))
		w.db.Spec.RestoreTime = nil
		Expect(unstructured.SetNestedField(w.cluster.Object, restoredName(w.db), "spec", "initialData", "restore", "fromBackup", "name")).To(Succeed())
		c, ready.Message = starts(), ""
		Expect((&ChoDatabaseReconciler{Client: c}).sayRestored(ctx, w.db, &backupPlan{app: w.app}, false, &ready)).To(Succeed())
		Expect(ready.Message).To(ContainSubstring("promote it with another spec.restoreFrom or spec.restoreTime, or without"))
	})

	// runs makes w one that began with its backup and has been running since, but that chorister hasn't noted as restored. Another promotion took
	// spec.restoreFrom out while the backup was still being read.
	const own = "s3://safe/" + unbornFolder
	runs := func() {
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		Expect(unstructured.SetNestedField(w.cluster.Object, "2026-12-26T09:00:00Z", "spec", "initialData", "restore", "fromBackup", "pointInTimeRecovery", "restoreToTimestamp")).To(Succeed())
		w.config.Annotations["initialize"] = "7588437711498739716"
		w.leader.Annotations = map[string]string{"leader": "pay-main-0", "ttl": "30", "acquireTime": "2026-12-26T10:03:00Z", "renewTime": time.Now().UTC().Format(time.RFC3339)}
		w.pod.Status.ContainerStatuses[0] = corev1.ContainerStatus{Name: "patroni", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at("10:02:00")}}}
		w.db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{Path: own, StartedAt: at("10:20:00")}
	}
	// notes has chorister look at w once, and returns what it says.
	notes := func(c client.Client, status metav1.ConditionStatus) metav1.Condition {
		GinkgoHelper()
		ready := metav1.Condition{Status: status, Message: "Runs"}
		w.app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{
			{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}, Request: "pay-2"}}}}
		Expect((&ChoDatabaseReconciler{Client: c, AuditLogger: log}).sayRestored(ctx, w.db, &backupPlan{app: w.app}, false, &ready)).To(Succeed())
		return ready
	}

	It("is noted as restored once it runs, by what it began with, when a promotion took spec.restoreFrom out in between", func() {
		runs()
		c := starts()
		Expect(notes(c, metav1.ConditionFalse).Message).To(Equal("Runs"))
		Expect(w.db.Status.Restored).To(BeNil(), "it doesn't run yet")
		for range 2 {
			Expect(notes(c, metav1.ConditionTrue)).To(And(HaveField("Status", metav1.ConditionTrue), HaveField("Message", "Runs")))
		}
		Expect(w.db.Status.Restored).To(And(HaveField("Path", unbornFrom), HaveField("Time.Time", BeTemporally("==", at("09:00:00").Time)), HaveField("Backup", "base_000000010000000000000005")))
		Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseRestored"), HaveField("Details", Equal(map[string]string{ // not pay-2, which brought no backup
			"database": "pay/main", "backup": unbornFrom, "asItWasAt": "2026-12-26T09:00:00Z", "tookBackup": "base_000000010000000000000005"})))))
		_, warns, _ := asks(c, wants("", nil))
		Expect(warns).To(BeEmpty(), "it runs, and doesn't begin any more")
	})

	It("is noted as restored with what it began with, and not with another backup in its spec", func() {
		runs()
		w.db.Spec.RestoreFrom = unbornOther
		c := starts()
		ready := notes(c, metav1.ConditionTrue)
		Expect([]any{ready.Status, ready.Reason}).To(Equal([]any{metav1.ConditionFalse, "NotRestored"}))
		Expect(ready.Message).To(And(ContainSubstring("had data already"), Not(ContainSubstring("goes on to begin"))))
		Expect(w.db.Status.Restored).To(HaveField("Path", unbornFrom))
		Expect(log.GetEvents()).To(ConsistOf(HaveField("Details", And(HaveKeyWithValue("backup", unbornFrom), Not(HaveKey("request"))))))
	})

	It("is noted as restored under the request that brought the backup, also if later ones want the same or something else before it runs", func() {
		later := func(c client.Client, name string, content promotionContent) {
			GinkgoHelper()
			pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: choristerv1alpha1.ChoPromotionRequestStatus{Content: &choristerv1alpha1.PromotionContent{}}}
			Expect(content.copyTo(ctx, c, "bank-pay", pr, func() error { return nil })).To(Succeed())
		}
		c := starts()
		saw, _, _ := asks(c, wants(unbornOther, nil))
		approves(c, wants(unbornOther, nil), saw)                   // pay-2
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError(""))) // From now on a later one can't take the approval away.
		later(c, "pay-3", wants(unbornOther, nil))
		for range 4 {
			_ = round(c)
		}
		_, with := begins(c)
		Expect(with).To(Equal("pay-main-from-2026-12-24-04-24-21"))
		later(c, "pay-4", wants(unbornOther, nil))
		refresh(c)
		Expect(w.db.Annotations).To(HaveKeyWithValue(broughtByAnnotation, "pay-2"))
		later(c, "pay-5", wants("", nil))
		refresh(c)
		Expect(w.db.Annotations).NotTo(HaveKey(broughtByAnnotation))
		log = audit.NewMemoryLogger()
		notes(c, metav1.ConditionTrue)
		Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseRestored"),
			HaveField("Details", Equal(map[string]string{"database": "pay/main", "backup": unbornOther, "request": "pay-2"})))))

		By("and one that wants another backup while it can't be made brings that")
		later(c, "pay-6", wants(unbornFrom, nil))
		later(c, "pay-7", wants(unbornFrom, &metav1.Time{Time: at("09:00:00").Time}))
		refresh(c)
		Expect(w.db.Annotations).To(HaveKeyWithValue(broughtByAnnotation, "pay-7"))
	})

	It("is noted as restored too if it is archived before the backup was read to its end", func() {
		w.app.Spec.Domains, w.app.Status.DomainNamespaces = []choristerv1alpha1.DomainSpec{{Name: "pay"}}, map[string]string{"pay": "bank-pay"}
		w.app.Status.Promoted = map[string]choristerv1alpha1.LastPromotion{"pay": {Resources: []choristerv1alpha1.PromotedComponent{
			{PromotedResource: choristerv1alpha1.PromotedResource{Kind: kindDatabase, Name: "main"}, UID: "d", Request: "pay-2"}}}}
		w.db.Status.Lifecycle, w.db.Status.DeletableAfter = lifecycleArchived, &metav1.Time{Time: time.Now().Add(100 * time.Hour)}
		look := func(c client.Client) time.Duration {
			GinkgoHelper()
			r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme, AuditLogger: log}
			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.db)})
			Expect(err).NotTo(HaveOccurred())
			refresh(c)
			return result.RequeueAfter
		}
		restored := func() []audit.Event {
			return slices.DeleteFunc(log.GetEvents(), func(e audit.Event) bool { return e.Action != "DatabaseRestored" })
		}
		Expect(unstructured.SetNestedField(w.cluster.Object, "pay-main", "spec", "configurations", "sgPostgresConfig")).To(Succeed()) // as StackGres fills it in
		c := starts()
		Expect(look(c)).To(Equal(restoredCheck), "nothing wakes chorister once it runs")
		Expect(w.db.Status.Restored).To(BeNil())
		Expect(restored()).To(BeEmpty())

		By("once it runs")
		runs()
		workload := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}}
		workload.Status.ReadyReplicas = 1
		script := ofStackGres(w.db, sgScriptGVK, map[string]any{"scripts": []any{map[string]any{"id": int64(0), "version": int64(0), "name": "login"}}})
		w.more = append(w.more, workload, script)
		ran := []any{map[string]any{"id": int64(1), "scripts": []any{map[string]any{"id": int64(0), "version": int64(0)}}}}
		Expect(unstructured.SetNestedSlice(w.cluster.Object, []any{map[string]any{"id": int64(1), "sgScript": "pay-main"}}, "spec", "managedSql", "scripts")).To(Succeed())
		Expect(unstructured.SetNestedSlice(w.cluster.Object, ran, "status", "managedSql", "scripts")).To(Succeed())
		c = starts()
		for range 2 {
			Expect(look(c)).To(Equal(uneditedInterval), "only for what it runs, which is still compared")
			Expect(w.db.Status.Restored).To(And(HaveField("Path", unbornFrom), HaveField("Backup", "base_000000010000000000000005")))
			Expect(w.db.Status.Lifecycle).To(Equal(lifecycleArchived))
		}
		Expect(restored()).To(ConsistOf(HaveField("Details", And(HaveKeyWithValue("database", "pay/main"), HaveKeyWithValue("backup", unbornFrom)))))

		By("and when its time in the archive is over already, before somebody deletes it")
		w.db.Status.Restored, w.db.Status.Lifecycle = nil, lifecycleDeletable
		c = starts()
		look(c)
		Expect(w.db.Status.Restored).To(HaveField("Path", unbornFrom))
	})

	It("isn't noted as restored if nobody can say with what, and that is no error", func() {
		runs()
		w.noBackup = true
		c := starts()
		Expect(notes(c, metav1.ConditionTrue).Message).To(Equal("Runs"))
		Expect(w.db.Status.Restored).To(BeNil())
		Expect(log.GetEvents()).To(BeEmpty())
	})

	// loses takes the machine of w away.
	loses := func() {
		w.leader.Annotations["renewTime"], w.pod = "2026-12-26T11:00:00Z", nil
		w.volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain
		w.volume.Spec.NodeAffinity = &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"m2"}}}}}}}
		w.more = append(w.more, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "m1", Labels: map[string]string{corev1.LabelHostname: "m1"}}})
	}
	DescribeTable("that ran after all begins again with its last backup when its machine is lost", func(noted bool) {
		runs()
		if noted {
			w.db.Status.Restored = &choristerv1alpha1.RestoredBackup{Path: unbornFrom, At: at("10:03:00")}
		}
		By("not while it runs")
		gives, _, problem := asks(starts(), wants(own, nil))
		Expect(gives).To(BeEmpty())
		Expect(problem).NotTo(BeEmpty())

		By("not with another backup than its last one")
		loses()
		gives, _, problem = asks(starts(), wants(unbornOther, nil))
		Expect(gives).To(BeEmpty())
		Expect(problem).To(And(ContainSubstring("its last backup is another one"), ContainSubstring(own)))

		By("not if Kubernetes would delete its data when the machine comes back")
		w.volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimDelete
		gives, _, problem = asks(starts(), wants(own, nil))
		Expect(gives).To(BeEmpty())
		Expect(problem).To(ContainSubstring("First keep it"))

		By("but with that one")
		w.volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain
		c := starts()
		gives, _, problem = asks(c, wants(own, nil))
		Expect(problem).To(BeEmpty())
		Expect(gives).To(And(ContainSubstring("which isn't in the cluster any more"), Not(ContainSubstring("never began"))))
		approves(c, wants(own, nil), gives)
		for range 3 {
			_ = round(c)
		}
		uid, with := begins(c)
		Expect(uid).NotTo(Equal("c1"))
		Expect(with).To(Equal("pay-main-from-2026-12-26-10-01-17"))
		Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseBeginsAgain"), HaveField("Details", And(HaveKeyWithValue("backup", own), HaveKeyWithValue("request", "pay-2"))))))
	},
		Entry("noted as restored", true),
		Entry("not noted as restored", false),
	)

	Describe("with an SGBackup from before that has the same name", func() {
		folder := strings.TrimPrefix(unbornFrom, "s3://safe/")
		var c client.Client
		took := func() (backup, in, path string) {
			GinkgoHelper()
			one := &unstructured.Unstructured{}
			one.SetGroupVersionKind(sgBackupGVK)
			_, with := begins(c)
			Expect(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: with}, one)).To(Succeed())
			backup, _, _ = unstructured.NestedString(one.Object, "status", "internalName")
			in, _, path = placeOf(one)
			return backup, in, path
		}
		It("begins with the backup that the approvers read", func() {
			// The first try took ...05. Somebody deleted its note in the bucket, and the same time is approved again.
			w.db.Spec.RestoreTime = &metav1.Time{Time: at("10:30:00").Time}
			w.files = []string{folder + "/basebackups_005/base_000000010000000000000002/tar_partitions/1", folder + "/basebackups_005/base_000000010000000000000002" + backupNote,
				folder + "/wal_005/000000010000000000000002.lz4", folder + "/wal_005/000000010000000000000003.lz4"}
			before := ofStackGres(w.db, sgBackupGVK, map[string]any{"sgCluster": "bank-pay.pay-main", "managedLifecycle": false})
			before.SetName(restoredName(w.db))
			before.Object["status"] = map[string]any{"internalName": "base_000000010000000000000005", "backupPath": folder}
			w.more = []client.Object{before}
			w.cluster, w.claim, w.volume, w.pod, w.leader, w.config = nil, nil, nil, nil, nil, nil
			c = starts()
			points, warns, err := wants(unbornFrom, w.db.Spec.RestoreTime).restorePoints(ctx, c, "bank-pay", nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(warns).To(BeEmpty())
			Expect(points).To(ConsistOf(HaveField("Backup", "base_000000010000000000000002")), "what the approvers read")
			Expect(round(c)).To(Succeed())
			backup, in, path := took()
			Expect([]string{backup, in, path}).To(Equal([]string{"base_000000010000000000000002", "safe", folder}), "what StackGres gets")

			By("and nothing changes it once an SGCluster is made with it")
			w.files = append(w.files, folder+"/basebackups_005/base_000000010000000000000003/tar_partitions/1", folder+"/basebackups_005/base_000000010000000000000003"+backupNote)
			Expect(round(c)).To(Succeed())
			backup, _, _ = took()
			Expect(backup).To(Equal("base_000000010000000000000002"))
		})

		It("takes the bucket that its spec names", func() {
			w.db.Spec.RestoreTime = nil
			w.storage = map[string]any{"bucket": "lost"}
			Expect(unstructured.SetNestedField(w.cluster.Object, restoredName(w.db), "spec", "initialData", "restore", "fromBackup", "name")).To(Succeed())
			c = starts()
			Expect(c.Delete(ctx, w.cluster.DeepCopy())).To(Succeed())
			Expect(c.Delete(ctx, w.claim.DeepCopy())).To(Succeed())
			Expect(round(c)).To(Succeed())
			_, in, _ := took()
			Expect(in).To(Equal("safe"))
		})
	})

	It("doesn't count the same folder in another bucket as what it tries already", func() {
		// The first bucket is lost. Somebody copied its files, and the ChoCluster names the copy.
		w.storage, w.db.Spec.RestoreTime = map[string]any{"bucket": "lost"}, nil
		w.db.Spec.RestoreFrom = strings.Replace(unbornFrom, "safe", "lost", 1)
		Expect(unstructured.SetNestedField(w.cluster.Object, restoredName(w.db), "spec", "initialData", "restore", "fromBackup", "name")).To(Succeed())
		c := starts()
		gives, _, problem := asks(c, wants(unbornFrom, nil))
		Expect(gives).To(BeEmpty())
		Expect(problem).To(And(ContainSubstring("and it isn't: the ChoCluster names another bucket now")), "else the request says nothing, and the database goes on trying the lost one")

		By("and says so if it was promoted all the same")
		w.db.Spec.RestoreFrom = unbornFrom
		Expect(notes(c, metav1.ConditionFalse)).To(And(HaveField("Reason", "NotRestored"), HaveField("Message", ContainSubstring("goes on to begin with SGBackup"))))
		Expect(notes(c, metav1.ConditionTrue).Reason).To(Equal("NotRestored"))
		Expect(w.db.Status.Restored).To(HaveField("Path", ContainSubstring("s3://lost/")))
		Expect(log.GetEvents()).To(ConsistOf(HaveField("Details", And(HaveKeyWithValue("backup", ContainSubstring("s3://lost/")), Not(HaveKey("request"))))))
	})

	It("isn't archived while it is being replaced: the promotion waits, and its approvers read so", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1"}
		w.db.Spec.RestoreTime = nil
		c := starts()
		pr := &choristerv1alpha1.ChoPromotionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pay-2"}}
		pr.Status.Content = &choristerv1alpha1.PromotionContent{Archives: []choristerv1alpha1.ArchivedResource{{Kind: kindDatabase, Name: "main"}}}
		goOn := func() error { return nil }
		none := promotionContent{}
		Expect(none.copyTo(ctx, c, "bank-pay", pr, goOn)).To(Succeed(), "nothing is deleted yet")
		Expect(round(c)).To(BeAssignableToTypeOf(restoreError(""))) // The SGCluster goes.
		refresh(c)
		_, warns, err := none.restorePoints(ctx, c, "bank-pay", promotionContent{{kindDatabase, w.db}})
		Expect(err).NotTo(HaveOccurred())
		Expect(warns).To(ConsistOf(replaced + ". This promotion archives it, so it waits until that is done"))
		Expect(none.copyTo(ctx, c, "bank-pay", pr, goOn)).To(beWaiting(replaced))

		By("also if chorister began to delete after the promotion looked")
		Expect(apierrors.IsConflict(none.archiveOrphans(ctx, c, "bank-pay", pr, w.app, goOn))).To(BeTrue())
		refresh(c)
		Expect(w.db.Status.Lifecycle).NotTo(Equal(lifecycleArchived))

		By("and not if it archives another one")
		pr.Status.Content.Archives[0].Name = "ledger"
		Expect(none.copyTo(ctx, c, "bank-pay", pr, goOn)).To(Succeed())

		By("and goes on when that is done")
		pr.Status.Content.Archives[0].Name = w.db.Name
		for range 3 {
			_ = round(c)
		}
		Expect(none.copyTo(ctx, c, "bank-pay", pr, goOn)).To(Succeed())
		Expect(none.archiveOrphans(ctx, c, "bank-pay", pr, w.app, goOn)).To(Succeed())
		refresh(c)
		Expect(w.db.Status.Lifecycle).To(Equal(lifecycleArchived))
	})

	It("isn't noted as one that stays while its SGCluster goes and its volumes are gone already", func() {
		runs()
		loses()
		w.db.Spec.RestoreFrom, w.claim = own, nil
		w.cluster.SetDeletionTimestamp(&metav1.Time{Time: time.Now()})
		w.cluster.SetFinalizers([]string{"example.com/keep"})
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1", begunForAnnotation: "pay-1/x"}
		c := starts()
		_ = round(c)
		refresh(c)
		Expect(w.db.Annotations).NotTo(HaveKey(notReplacedAnnotation))
	})

	It("says why it stays, also when it is a machine that came back, and not to a later promotion", func() {
		runs()
		w.db.Spec.RestoreFrom = own
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1 c1", begunForAnnotation: "pay-1/x"}
		c := starts()
		Expect(round(c)).To(Succeed())
		refresh(c)
		Expect(w.db.Annotations).To(HaveKeyWithValue(notReplacedAnnotation, "pay-1/x pay-main-0 takes writes"))
		Expect(claims(c)).To(ConsistOf("data-0"))
		approves(c, wants("", nil))
		refresh(c)
		Expect(w.db.Annotations).NotTo(Or(HaveKey(notReplacedAnnotation), HaveKey(begunForAnnotation)))
	})

	It("says that it stays because it is another one than its approvers gave up", func() {
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u7 c1", begunForAnnotation: "pay-1/x"}
		w.db.Spec.RestoreFrom, w.db.Spec.RestoreTime = "", nil
		c := starts()
		Expect(round(c)).To(Succeed())
		refresh(c)
		Expect(w.db.Annotations).To(HaveKeyWithValue(notReplacedAnnotation, "pay-1/x what production has of it now isn't what they gave up"))
	})

	It("is in the audit log as one that begins again, once, also if its SGCluster was gone before", func() {
		runs()
		loses()
		w.db.Spec.RestoreFrom, w.cluster = own, nil
		w.db.Annotations = map[string]string{givesUpAnnotation: "pay-1 u1"}
		c := starts()
		stops := true
		one := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			if stops {
				return errors.New("chorister was stopped here")
			}
			return c.Delete(ctx, o, opts...)
		}})
		Expect(round(one)).To(MatchError(ContainSubstring("stopped here")))
		refresh(c)
		Expect(deletesItself(w.db, "SGCluster/bank-pay/pay-main")).To(BeFalse(), "somebody else did")
		Expect(deletesItself(w.db, "PersistentVolumeClaim/bank-pay/data-0")).To(BeTrue())
		stops = false
		for range 3 {
			_ = round(one)
		}
		_, with := begins(c)
		Expect(with).To(Equal("pay-main-from-2026-12-26-10-01-17"))
		Expect(log.GetEvents()).To(ConsistOf(And(HaveField("Action", "DatabaseBeginsAgain"), HaveField("Details", And(HaveKeyWithValue("request", "pay-1"),
			HaveKeyWithValue("backup", own), HaveKeyWithValue("givenUp", ContainSubstring("claim data-0 is on the disk of the machine m2")))))))
	})

	Describe("after its replacement was approved and copied", func() {
		var c client.Client
		var pr *choristerv1alpha1.ChoPromotionRequest
		var next func(*choristerv1alpha1.ChoPromotionRequest) string
		tries := 0
		BeforeEach(func() {
			w.namespace.Annotations, w.app.Namespace = madeByChorister("bank-pay"), "default"
			c = starts()
			_, ask, goesOn := sandbox(c, "")
			tries++ // Only the garbage collector deletes requests at the end, and it doesn't run here.
			pr, next = ask(fmt.Sprintf("began-copied-%d", tries)), goesOn
			Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionPending), "%+v", pr.Status.Conditions)
			Expect(pr.Status.Content.Warnings).To(ContainElement(HavePrefix("ChoDatabase main begins again empty")))
			pr.Status.Approvals = []choristerv1alpha1.PromotionApproval{{Approver: "ben@example.com", Role: "developer", ApprovedAt: metav1.Now()}}
			Expect(k8sClient.Status().Update(ctx, decided(pr))).To(Succeed())
			Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionExecuting))
			Expect(isCopied(pr)).To(BeTrue())
		})

		It("has the request fail at once if it stays, because its last try succeeded after all", func() {
			w.files = []string{unbornFolder + "/wal_005/00000002.history.lz4"}
			Expect(round(c)).To(Succeed())
			Expect(claims(c)).To(ConsistOf("data-0"))
			Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionFailed), "it isn't as the approvers read")
			Expect(pr.Status.Conditions).To(ContainElement(And(HaveField("Type", choristerv1alpha1.PromotionFailed), HaveField("Reason", "NotReplaced"),
				HaveField("Message", And(ContainSubstring("ChoDatabase main"), ContainSubstring("it has files in the bucket"))))))
		})

		It("has the same failure if that comes up when its SGCluster is gone already", func() {
			Expect(round(c)).To(BeAssignableToTypeOf(restoreError("")))
			w.files = []string{unbornFolder + "/wal_005/00000002.history.lz4"}
			Expect(round(c)).To(Succeed())
			Expect(claims(c)).To(ConsistOf("data-0"))
			Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionFailed))
			Expect(pr.Status.Conditions).To(ContainElement(HaveField("Reason", "NotReplaced")))
		})

		It("has the request wait as long as chorister can't replace it, and both say so", func() {
			w.away = true
			Expect(round(c)).To(Succeed())
			Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionExecuting), "it is replaced later, so it hasn't failed")
			Expect(query.PromotionState(pr)).To(ContainSubstring("ChoDatabase/main hasn't begun again yet"))
			refresh(c)
			said := notes(c, metav1.ConditionFalse).Message
			Expect(said).To(And(ContainSubstring("begins again empty"), ContainSubstring("can't look into the bucket")))

			By("until it is done")
			w.away = false
			for range 4 {
				_ = round(c)
			}
			refresh(c)
			Expect(w.db.Annotations).NotTo(HaveKey(givesUpAnnotation))
			setCondition(&w.db.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Runs", ObservedGeneration: w.db.Generation})
			Expect(c.Status().Update(ctx, w.db)).To(Succeed())
			Expect(next(pr)).To(Equal(choristerv1alpha1.PromotionCompleted))
		})
	})
})
