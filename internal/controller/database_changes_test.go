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
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

var _ = Describe("The changes of a database since its last backup", func() {
	const folder = "sgbackups.stackgres.io/bank-pay/pay-main/2026-12-25-22-13-37/16"
	var (
		names  []string // in the bucket
		away   bool
		r      *ChoDatabaseReconciler
		log    *switchLogger
		db     *choristerv1alpha1.ChoDatabase
		plan   *backupPlan
		begins string
		ends   *corev1.Endpoints //nolint:staticcheck // Patroni writes its notes there.
	)
	ago := func(d time.Duration) metav1.Time { return metav1.NewTime(time.Now().Add(-d).Truncate(time.Second)) }
	BeforeEach(func() {
		names, away, begins = nil, false, "000000010000000000000002"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if away {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			said := strings.Builder{}
			for _, name := range slices.Sorted(slices.Values(names)) {
				if key := folder + "/wal_005/" + name; key > q.URL.Query().Get("start-after") {
					_, _ = fmt.Fprintf(&said, "<Contents><Key>%s</Key></Contents>", key)
				}
			}
			_, _ = fmt.Fprintf(w, "<ListBucketResult>%s</ListBucketResult>", said.String())
		}))
		DeferCleanup(server.Close)
		_, db = databaseAtWork()
		db.Status.LastBackup = &choristerv1alpha1.DatabaseBackup{StartedAt: ago(time.Hour), Path: "s3://safe/" + folder}
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Namespace: "cho-system", Name: "bank"}}
		plan = &backupPlan{app: app, bucket: &choristerv1alpha1.DatabaseBackupsSpec{Bucket: "safe", Endpoint: server.URL},
			key: map[string][]byte{backupAccessKey: []byte("id"), backupSecretKey: []byte("secret")}}
		ends = &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}} //nolint:staticcheck // see above
		writes := 0
		log = &switchLogger{}
		r = &ChoDatabaseReconciler{Client: withStackGres(&writes, db, app, ends), Scheme: scheme.Scheme, AuditLogger: log}
	})
	// look is one look at a database that wrote so far into the file with this number, so long ago.
	look := func(file, bytes int64, noted time.Duration) *metav1.Condition {
		GinkgoHelper()
		ends.Annotations = map[string]string{"optime": strconv.FormatInt(file*segmentSize+bytes, 10), "renewTime": ago(noted).Format(time.RFC3339)}
		Expect(r.Update(ctx, ends)).To(Succeed())
		if db.Status.Changes != nil {
			db.Status.Changes.CheckedAt = ago(time.Minute)
			if db.Status.Changes.MissingSince != nil {
				db.Status.Changes.MissingSince.Time = db.Status.Changes.CheckedAt.Time
			}
		}
		Expect(r.saveChanges(ctx, db, plan, begins)).To(Succeed())
		return meta.FindStatusCondition(db.Status.Conditions, conditionChangesSaved)
	}
	// passes lets time pass since chorister noted what it waits for.
	passes := func(d time.Duration) {
		db.Status.Changes.Waits.Since.Time = db.Status.Changes.Waits.Since.Add(-d)
	}
	until := func() time.Duration { return time.Since(db.Status.Changes.Until.Time).Round(10 * time.Second) }
	events := func() (all []string) {
		for _, e := range log.GetEvents() {
			all = append(all, e.Action)
		}
		return all
	}

	It("are there up to when the file that was written then has arrived", func() {
		names = append(names, "000000010000000000000002.lz4", "000000010000000000000002.00000028.backup.lz4")
		Expect(look(3, 300_000, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(until()).To(Equal(time.Hour), "only the backup is certain")
		passes(2 * time.Minute)
		names = append(names, "000000010000000000000003.lz4")
		Expect(look(4, 300_000, 0).Message).To(HavePrefix("All changes up to "))
		Expect(until()).To(Equal(2*time.Minute + patroniLoop))
		Expect(db.Status.Changes.File).To(Equal(folder + "/wal_005/000000010000000000000003"))

		By("another instance that goes on with a new timeline, after file 255")
		db.Status.Changes.File, db.Status.Changes.Waits.Segment = folder+"/wal_005/0000000100000000000000FE", 256
		names = append(names, "0000000100000000000000FF.partial.lz4", "00000002.history.lz4", "0000000200000000000000FF.lz4", "000000020000000100000000.lz4")
		look(257, 300_000, 0)
		Expect(until()).To(Equal(patroniLoop))
		Expect(events()).To(BeEmpty())
	})

	It("are all there while nobody changes anything", func() {
		names = []string{"000000010000000000000002.lz4"}
		Expect(look(3, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(until()).To(Equal(archiveTimeout + patroniLoop))
	})

	It("are missing when the bucket is away, which goes on record once", func() {
		names = []string{"000000010000000000000002.lz4"}
		look(3, 600, 0)
		db.Status.Changes.Waits.Segment = 7
		away = true
		passes(4 * time.Minute)
		Expect(look(7, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		passes(6 * time.Minute)
		said := look(9, 600, 0)
		Expect(said.Status).To(Equal(metav1.ConditionFalse))
		Expect(said.Message).To(And(HavePrefix("Only the changes up to "), ContainSubstring("can't look into it: it answered 503")))
		look(9, 600, 0)
		Expect(events()).To(Equal([]string{"DatabaseChangesNotSaved"}))
		Expect(log.GetEvents()[0]).To(And(HaveField("Result", auditResultFailure), HaveField("Details", HaveKeyWithValue("database", "pay/main"))))

		Expect(said.Message).To(HaveSuffix("A full one stops the database"))

		By("and nothing arrives when it is back")
		away = false
		Expect(look(9, 600, 0).Message).To(ContainSubstring("File 3 hasn't arrived"))

		By("until everything does")
		for file := 3; file < 9; file++ {
			names = append(names, fmt.Sprintf("0000000100000000%08X.lz4", file))
			if file == 7 {
				Expect(look(9, 300_000, 0)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("Files 8 to 8 are still on their way"))))
			}
		}
		Expect(look(9, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(events()).To(Equal([]string{"DatabaseChangesNotSaved", "DatabaseChangesSavedAgain"}))
	})

	It("end before a file that is missing for good, which goes on record and needs a backup", func() {
		names = []string{"000000010000000000000002.lz4", "000000010000000000000004.lz4", "000000010000000000000005.lz4"}
		Expect(look(6, 600, 0).Status).To(Equal(metav1.ConditionTrue), "several are sent at once, so it can still come")
		Expect(plan.gap).To(BeFalse())
		said := look(6, 600, 0)
		Expect(said).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "FileMissing"),
			HaveField("Message", ContainSubstring("File 3 isn't there, although later ones are"))))
		Expect(plan.gap).To(BeTrue())
		Expect(until()).To(Equal(time.Hour))

		By("and while the bucket is away, a backup would fail")
		plan.gap, away = false, true
		Expect(look(6, 600, 0).Reason).To(Equal("FileMissing"))
		Expect(plan.gap).To(BeFalse())
		away = false

		By("until that backup is complete")
		begins, db.Status.LastBackup.StartedAt = "000000010000000000000007", ago(3*time.Minute)
		names = append(names, "000000010000000000000007.lz4")
		Expect(look(9, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(plan.gap).To(BeFalse())
		Expect(events()).To(Equal([]string{"DatabaseChangesNotSaved", "DatabaseChangesSavedAgain"}))
	})

	It("don't need a backup when the file comes a minute later", func() {
		names = []string{"000000010000000000000002.lz4", "000000010000000000000004.lz4"}
		look(6, 600, 0)
		names = []string{"000000010000000000000002.lz4", "000000010000000000000003.lz4", "000000010000000000000004.lz4", "000000010000000000000006.lz4"}
		look(7, 600, 0)
		Expect(plan.gap).To(BeFalse(), "another one is on its way now")
		names = slices.Insert(names, 3, "000000010000000000000005.lz4")
		Expect(look(7, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(events()).To(BeEmpty())
	})

	It("don't go on while no instance takes writes", func() {
		names = []string{"000000010000000000000002.lz4"}
		look(3, 300_000, 20*time.Minute)
		Expect(look(3, 300_000, 20*time.Minute).Status).To(Equal(metav1.ConditionTrue))
		Expect(events()).To(BeEmpty())
	})

	It("aren't there for certain while nobody knows how far the database is", func() {
		names = []string{"000000010000000000000002.lz4"}
		look(3, 300_000, 0)
		db.Status.Changes = nil
		ends.Annotations = map[string]string{"renewTime": ago(0).Format(time.RFC3339)}
		Expect(r.Update(ctx, ends)).To(Succeed())
		Expect(r.saveChanges(ctx, db, plan, begins)).To(Succeed())
		look(3, 300_000, 0)
		Expect(until()).To(Equal(time.Hour))
	})

	It("count from the beginning in another folder", func() {
		names = []string{"000000010000000000000002.lz4"}
		look(3, 600, 0)
		db.Status.Changes.File = "of/another/time/16/wal_005/000000010000000000000009"
		look(3, 600, 0)
		Expect(db.Status.Changes.File).To(Equal(folder + "/wal_005/000000010000000000000002"))
	})

	It("say nothing without a backup", func() {
		db.Status.LastBackup = nil
		Expect(look(3, 600, 0).Status).To(Equal(metav1.ConditionUnknown))
		Expect(db.Status.Changes).To(BeNil())
	})
})

var _ = Describe("The configuration of PostgreSQL", func() {
	It("sends changes after a minute once a database has a bucket, and nobody else changes it unnoticed", func() {
		namespace, db := databaseAtWork()
		writes := 0
		c := withStackGres(&writes, namespace, db)
		r := &ChoDatabaseReconciler{Client: c, Scheme: scheme.Scheme}
		ensure := func(plan *backupPlan) *unstructured.Unstructured {
			GinkgoHelper()
			for range 2 {
				Expect(r.ensureSGCluster(ctx, db, "pay-main", "pay-main", 1, "", plan)).To(Succeed())
			}
			config := &unstructured.Unstructured{}
			config.SetGroupVersionKind(sgPostgresConfigGVK)
			Expect(client.IgnoreNotFound(c.Get(ctx, client.ObjectKey{Namespace: "bank-pay", Name: "pay-main"}, config))).To(Succeed())
			return config
		}
		Expect(ensure(&backupPlan{}).Object).NotTo(HaveKey("spec"))
		Expect(archiveTimeoutOf(db)).To(Equal("1min"))
		By("less often after an hour in which none arrived, because each file takes 16 MB of the volume")
		waits := func(since time.Duration, size string) string {
			db := db.DeepCopy()
			db.Spec.Size = size
			db.Status.Changes = &choristerv1alpha1.SavedChanges{Waits: &choristerv1alpha1.AwaitedChanges{Since: metav1.NewTime(time.Now().Add(-since))}}
			return archiveTimeoutOf(db)
		}
		Expect([]string{waits(time.Hour, "small"), waits(65*time.Minute, "small"), waits(5*time.Hour, "medium"), waits(6*time.Hour, "medium")}).
			To(Equal([]string{"1min", "1h", "1min", "1h"}))

		with := &backupPlan{app: &choristerv1alpha1.ChoApplication{}, storage: "pay-main"}
		config := ensure(with)
		Expect(config.Object["spec"]).To(HaveKeyWithValue("postgresql.conf", map[string]any{"archive_timeout": "1min"}))
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(sgClusterGVK)
		Expect(c.Get(ctx, client.ObjectKeyFromObject(config), cluster)).To(Succeed())
		name, _, _ := unstructured.NestedString(cluster.Object, "spec", "configurations", "sgPostgresConfig")
		Expect(name).To(Equal("pay-main"))
		Expect(db.Status.Altered).To(BeEmpty(), "chorister changed it itself")

		set := func(name, value string) {
			Expect(unstructured.SetNestedField(config.Object, value, "spec", "postgresql.conf", name)).To(Succeed())
			Expect(c.Update(ctx, config)).To(Succeed())
		}
		By("without a bucket too, once it was there")
		set("archive_timeout", "0")
		config = ensure(&backupPlan{})
		Expect(config.Object["spec"]).To(HaveKeyWithValue("postgresql.conf", map[string]any{"archive_timeout": "1min"}))
		Expect(db.Status.Altered).To(ConsistOf(And(HaveField("Kind", "SGPostgresConfig"), HaveField("PutBack", true))))

		By("what StackGres filled in, which stays as somebody changed it")
		set("log_connections", "off")
		ensure(with)
		Expect(db.Status.Altered).To(ContainElement(And(HaveField("Kind", "SGPostgresConfig"), HaveField("Kept", true), HaveField("PutBack", false))))
	})
})
