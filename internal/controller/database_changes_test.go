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
		config *corev1.Endpoints //nolint:staticcheck // and there where each timeline ended.
		signs  int               // of the primary instance
		dead   string            // its last sign, when it gives none any more
		since  string            // when it became that
	)
	// known is how old what chorister knows is: as old as the look before, and the position a bit more.
	const known = time.Minute + patroniLoop
	ago := func(d time.Duration) metav1.Time { return metav1.NewTime(time.Now().Add(-d).Truncate(time.Second)) }
	BeforeEach(func() {
		names, away, begins, signs, since, dead = nil, false, "000000010000000000000002", 0, "one", ""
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
		ends = &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main"}}          //nolint:staticcheck // see above
		config = &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "bank-pay", Name: "pay-main-config"}} //nolint:staticcheck // see above
		writes := 0
		log = &switchLogger{}
		r = &ChoDatabaseReconciler{Client: withStackGres(&writes, db, app, ends, config), Scheme: scheme.Scheme, AuditLogger: log}
	})
	// glance is one look, a minute after the one before, at a database that wrote so far into the file with this number, and look is
	// the same after a first one. behind is how far the clock of its machine is.
	glance := func(file, bytes int64, behind time.Duration) *metav1.Condition {
		GinkgoHelper()
		signs++
		ends.Annotations = map[string]string{"optime": strconv.FormatInt(file*segmentSize+bytes, 10), "acquireTime": since,
			"renewTime": ago(behind).Add(time.Duration(signs) * time.Microsecond).Format(time.RFC3339Nano)}
		if dead != "" {
			ends.Annotations["renewTime"] = dead
		}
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
	look := func(file, bytes int64, behind time.Duration) *metav1.Condition {
		GinkgoHelper()
		if db.Status.Changes == nil && db.Status.LastBackup != nil {
			Expect(glance(file, bytes, behind).Status).To(Equal(metav1.ConditionTrue))
			Expect(db.Status.Changes.Until.Time).To(BeTemporally("==", db.Status.LastBackup.StartedAt.Time), "nobody knows how old the note is")
		}
		return glance(file, bytes, behind)
	}
	// takesOver has an instance take over, with a timeline that begins in this file.
	takesOver := func(timeline, file int64) {
		since += " and another"
		config.Annotations = map[string]string{"history": fmt.Sprintf(`[[%d,%d,"no recovery target specified","2026-12-26T00:14:56+00:00","pay-main-1"]]`, timeline-1, file*segmentSize+600)}
		Expect(r.Update(ctx, config)).To(Succeed())
	}
	// passes lets time pass since chorister noted what it waits for.
	passes := func(d time.Duration) {
		db.Status.Changes.Waits.Since.Time = db.Status.Changes.Waits.Since.Add(-d)
		db.Status.Changes.Until.Time = db.Status.Changes.Until.Add(-d)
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
		Expect(until()).To(Equal(2*time.Minute + known))
		Expect(db.Status.Changes.File).To(Equal(folder + "/wal_005/000000010000000000000003"))

		By("another instance that goes on with a new timeline, after file 255")
		begins = "0000000100000000000000FE"
		names = append(names, "0000000100000000000000FE.lz4", "0000000100000000000000FF.partial.lz4")
		look(255, 300_000, 0)
		takesOver(2, 255)
		Expect(look(255, 400_000, 0).Status).To(Equal(metav1.ConditionTrue))
		names = append(names, "00000002.history.lz4", "0000000200000000000000FF.lz4", "000000020000000100000000.lz4")
		look(257, 300_000, 0)
		Expect(until()).To(Equal(known))
		Expect(events()).To(BeEmpty())
	})

	It("aren't there while the new timeline isn't, although the old instance had sent its file with this number", func() {
		names = []string{"000000010000000000000002.lz4", "000000010000000000000003.lz4", "000000010000000000000004.lz4", "000000010000000000000005.lz4"}
		look(6, 300_000, 0)
		passes(time.Minute)
		names = slices.Concat(names, []string{"000000010000000000000006.lz4"})
		look(7, 300_000, 0)
		Expect(until()).To(Equal(time.Minute + known))
		takesOver(2, 4)
		look(5, 300_000, 0)
		Expect(db.Status.Changes.File).To(HaveSuffix("/000000010000000000000003"))
		Expect(until()).To(Equal(time.Minute+known), "what was there is there")
		Expect(db.Status.Changes.MissingSince).To(BeNil(), "none is missing, so it needs no backup")

		By("nor when the bucket lacks the history of the new timeline, without which nobody gets there")
		names = slices.Concat(names, []string{"000000020000000000000004.lz4", "000000020000000000000005.lz4"})
		passes(6 * time.Minute)
		Expect(look(6, 300_000, 0)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("File 4 hasn't arrived"))))
		names = slices.Concat(names, []string{"00000002.history.lz4"})
		Expect(look(6, 600, 0).Status).To(Equal(metav1.ConditionTrue))
	})

	It("are only what was there before an instance took over, until Patroni notes where it began", func() {
		names = []string{"000000010000000000000002.lz4", "000000010000000000000003.lz4"}
		look(4, 600, 0)
		before := db.Status.Changes.Until
		since = "of another"
		names = slices.Concat(names, []string{"000000010000000000000004.lz4"}) // of the instance before
		Expect(look(5, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(db.Status.Changes.Until).To(Equal(before))
		look(5, 600, 0)
		Expect(until()).To(Equal(archiveTimeout + known))
	})

	It("aren't there any more when somebody took files out of the bucket, and need a backup", func() {
		all := []string{"000000010000000000000002.lz4", "000000010000000000000003.lz4", "000000010000000000000004.lz4", "000000010000000000000005.lz4"}
		for _, left := range [][]string{{all[0], all[3]}, {all[0]}} { // later ones are there, or none
			db.Status.Changes, db.Status.Conditions, names, plan.gap = nil, nil, all, false
			look(6, 600, 0)
			Expect(until()).To(Equal(archiveTimeout + known))
			names = left
			look(6, 600, 0)
			Expect(until()).To(Equal(time.Hour))
			said := look(6, 600, 0)
			Expect(said).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "FileMissing")))
			Expect(plan.gap).To(BeTrue())
			look(6, 600, 0)
			Expect(plan.gap).To(BeTrue(), "until there is one")
		}
	})

	It("don't go by the clock of the database's machine", func() {
		names = []string{"000000010000000000000002.lz4"}
		for _, behind := range []time.Duration{-time.Hour, time.Hour} {
			db.Status.Changes, db.Status.Conditions = nil, nil
			Expect(look(3, 600, behind).Status).To(Equal(metav1.ConditionTrue))
			Expect(until()).To(Equal(archiveTimeout + known))
			passes(6 * time.Minute)
			Expect(look(3, 300_000, behind).Status).To(Equal(metav1.ConditionFalse))
		}
	})

	It("don't go by the clock of the backup's machine either", func() {
		db.Status.LastBackup.Name, db.Status.LastBackup.StartedAt = "pay-1", ago(-time.Hour)
		asked := ofStackGres(db, sgBackupGVK, map[string]any{})
		asked.SetName("pay-1")
		asked.SetCreationTimestamp(ago(30 * time.Minute))
		Expect(r.Create(ctx, asked)).To(Succeed())
		glance(3, 300_000, 0)
		Expect(until()).To(Equal(30 * time.Minute))
	})

	It("can wait for an hour in a file that isn't full, just after the bucket was away for long", func() {
		names = []string{"000000010000000000000002.lz4"}
		look(3, 300_000, 0)
		db.Status.LastBackup.StartedAt, db.Status.Changes.Until = ago(3*time.Hour), ago(3*time.Hour)
		passes(2 * time.Hour)
		Expect(archiveTimeoutOf(db)).To(Equal(archiveTimeoutAway))
		names = slices.Concat(names, []string{"000000010000000000000003.lz4"})
		look(4, 600, 0)
		look(4, 600, 0)
		Expect(until()).To(Equal(time.Hour + known))
		db.Status.Changes.Slow.Time = db.Status.Changes.Slow.Add(-slowFor)
		look(4, 600, 0)
		Expect(until()).To(Equal(archiveTimeout + known))
	})

	It("are all there while nobody changes anything", func() {
		names = []string{"000000010000000000000002.lz4"}
		Expect(look(3, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(until()).To(Equal(archiveTimeout + known))
	})

	It("are looked for also after somebody wrote a time that is still to come", func() {
		for name, forge := range map[string]func(is *choristerv1alpha1.SavedChanges, at metav1.Time){
			"CheckedAt":    func(is *choristerv1alpha1.SavedChanges, at metav1.Time) { is.CheckedAt = at },
			"Until":        func(is *choristerv1alpha1.SavedChanges, at metav1.Time) { is.Until = at },
			"AsOf":         func(is *choristerv1alpha1.SavedChanges, at metav1.Time) { is.AsOf = &at },
			"Waits":        func(is *choristerv1alpha1.SavedChanges, at metav1.Time) { is.Waits.Since = at },
			"Slow":         func(is *choristerv1alpha1.SavedChanges, at metav1.Time) { is.Slow = &at },
			"MissingSince": func(is *choristerv1alpha1.SavedChanges, at metav1.Time) { is.MissingSince = &at },
		} {
			By(name)
			db.Status.Changes, names = nil, []string{"000000010000000000000002.lz4"}
			look(3, 600, 0)
			forge(db.Status.Changes, ago(-1000*time.Hour))
			Expect(looksAgain(db.Status.Changes)).To(BeTrue())
			Expect(r.saveChanges(ctx, db, plan, begins)).To(Succeed())
			Expect(isForged(db.Status.Changes)).To(BeFalse())
			Expect(db.Status.Changes.Until.Time).To(BeTemporally("==", db.Status.LastBackup.StartedAt.Time), "that is certain, and the next look says more")
			look(3, 600, 0)
			Expect(until()).To(Equal(archiveTimeout + known))
		}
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
		Expect(glance(6, 600, 0).Status).To(Equal(metav1.ConditionTrue), "several are sent at once, so it can still come")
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

	It("aren't called saved because chorister doesn't look any more, or looks for the first time again", func() {
		some := []string{"000000010000000000000002.lz4", "000000010000000000000004.lz4", "000000010000000000000005.lz4"}
		names = some
		glance(6, 600, 0)
		Expect(look(6, 600, 0).Reason).To(Equal("FileMissing"))
		notSaved := make([]string, 1, 5)
		notSaved[0] = "DatabaseChangesNotSaved"

		By("somebody taking the bucket out of the ChoCluster")
		bucket := plan.bucket
		plan.bucket = nil
		for range 2 {
			Expect(glance(6, 600, 0)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "NoBackups"),
				HaveField("Message", And(HavePrefix("It has no backups: "), HaveSuffix("not all changes were in the bucket")))))
		}
		notSaved = append(notSaved, "DatabaseChangesNotSaved")
		Expect(events()).To(Equal(notSaved))

		By("the bucket being there again, still without that file")
		plan.bucket = bucket
		said := glance(6, 600, 0)
		Expect(said).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("looks in a minute"))))
		Expect(said.Message).NotTo(ContainSubstring("PostgreSQL keeps"), "it has sent the file that is missing")
		notSaved = append(notSaved, "DatabaseChangesNotSaved")
		Expect(events()).To(Equal(notSaved))
		Expect(glance(6, 600, 0).Reason).To(Equal("FileMissing"))
		notSaved = append(notSaved, "DatabaseChangesNotSaved")

		By("somebody archiving the database")
		archived := db.Status.Lifecycle
		db.Status.Lifecycle = "Archived"
		for range 2 {
			Expect(glance(6, 600, 0)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "Archived"), HaveField("Message", HavePrefix("It is archived"))))
		}
		db.Status.Lifecycle = archived
		notSaved = append(notSaved, "DatabaseChangesNotSaved")
		Expect(events()).To(Equal(notSaved))

		By("until all of them are there")
		names = append(slices.Clone(some), "000000010000000000000003.lz4")
		Expect(glance(6, 600, 0).Status).To(Equal(metav1.ConditionFalse))
		Expect(glance(6, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(events()[len(events())-1]).To(Equal("DatabaseChangesSavedAgain"))
		Expect(slices.Index(events(), "DatabaseChangesSavedAgain")).To(Equal(len(events()) - 1))
	})

	It("aren't called saved because chorister begins to look anew, or because one of the files that were missing came", func() {
		some := []string{"000000010000000000000002.lz4", "000000010000000000000004.lz4", "000000010000000000000006.lz4"}
		names = some
		glance(7, 600, 0)
		Expect(look(7, 600, 0).Reason).To(Equal("FileMissing"))
		for name, happens := range map[string]func(){
			"a time that is still to come": func() { db.Status.Changes.CheckedAt = ago(-1000 * time.Hour) },
			"nothing on record":            func() { db.Status.Changes = nil },
			"and the bucket is away":       func() { db.Status.Changes, away = nil, true },
		} {
			By(name)
			happens()
			Expect(r.saveChanges(ctx, db, plan, begins)).To(Succeed())
			Expect(*meta.FindStatusCondition(db.Status.Conditions, conditionChangesSaved)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("would lack the later ones"))))
			away = false
			Expect(glance(7, 600, 0).Status).To(Equal(metav1.ConditionFalse))
			Expect(glance(7, 600, 0).Reason).To(Equal("FileMissing"))
		}
		By("file 3, while file 5 is still missing")
		names = append(slices.Clone(some), "000000010000000000000003.lz4")
		for range 2 {
			Expect(glance(7, 600, 0)).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Message", ContainSubstring("File 5 isn't there"))))
		}
		Expect(events()).NotTo(ContainElement("DatabaseChangesSavedAgain"))
		names = append(names, "000000010000000000000005.lz4")
		glance(7, 600, 0)
		Expect(glance(7, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(events()[len(events())-1]).To(Equal("DatabaseChangesSavedAgain"))
	})

	It("are saved again once only new ones are on their way, as one always is of a database that writes a lot", func() {
		file := func(n int64) string { return fmt.Sprintf("0000000100000000%08X.lz4", n) }
		names = []string{file(2), file(4)}
		glance(5, 600, 0)
		Expect(look(5, 600, 0).Reason).To(Equal(reasonFileMissing))
		db.Status.LastBackup.StartedAt, begins = ago(0), "00000001000000000000000A"
		names = append(names, file(10), file(12))
		Expect(glance(13, 600, 0).Status).To(Equal(metav1.ConditionFalse), "file 11 isn't there, though 12 is")
		names = append(names, file(11))
		for n := int64(13); n < 20; n++ {
			names = append(names, file(n))
			Expect(glance(n+2, 600, 0)).To(HaveField("Status", metav1.ConditionTrue), "only file %d is on its way", n+1)
		}
		Expect(events()[len(events())-1]).To(Equal("DatabaseChangesSavedAgain"))

		By("after a long time in which none came")
		Expect(glance(22, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		passes(2 * changesPatience)
		db.Status.LastBackup.StartedAt = ago(2 * changesPatience)
		Expect(glance(40, 600, 0).Status).To(Equal(metav1.ConditionFalse))
		for n := int64(20); n < 30; n++ { // Those from then, and not all that came since.
			names = append(names, file(n))
		}
		Expect(glance(41, 600, 0).Status).To(Equal(metav1.ConditionFalse))
		for n := int64(30); n < 42; n++ {
			names = append(names, file(n))
		}
		Expect(glance(43, 600, 0).Status).To(Equal(metav1.ConditionTrue))
	})

	It("don't need a backup when the file comes a minute later", func() {
		names = []string{"000000010000000000000002.lz4", "000000010000000000000004.lz4"}
		glance(6, 600, 0)
		names = []string{"000000010000000000000002.lz4", "000000010000000000000003.lz4", "000000010000000000000004.lz4", "000000010000000000000006.lz4"}
		look(7, 600, 0)
		Expect(plan.gap).To(BeFalse(), "another one is on its way now")
		names = slices.Insert(names, 3, "000000010000000000000005.lz4")
		Expect(look(7, 600, 0).Status).To(Equal(metav1.ConditionTrue))
		Expect(events()).To(BeEmpty())
	})

	It("don't go on while no instance takes writes", func() {
		names = []string{"000000010000000000000002.lz4"}
		look(3, 300_000, 0)
		passes(changesPatience - time.Minute)
		dead = ends.Annotations["renewTime"]
		db.Status.Changes.AsOf.Time = db.Status.Changes.AsOf.Add(-time.Minute)
		known := db.Status.Changes.AsOf.DeepCopy()
		for range 3 {
			Expect(glance(3, 300_000, 0).Status).To(Equal(metav1.ConditionTrue))
			Expect(db.Status.Changes.AsOf).To(Equal(known))
		}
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

		passes(6 * time.Minute)
		ends.Annotations, db.Status.Changes.CheckedAt = nil, ago(time.Minute)
		Expect(r.Update(ctx, ends)).To(Succeed())
		db.Status.Changes.Sign = " " // as at the look before
		db.Status.Changes.AsOf.Time = db.Status.Changes.Waits.Since.Time
		Expect(r.saveChanges(ctx, db, plan, begins)).To(Succeed())
		Expect(meta.FindStatusCondition(db.Status.Conditions, conditionChangesSaved)).To(And(HaveField("Status", metav1.ConditionFalse),
			HaveField("Message", ContainSubstring("Patroni doesn't note how much"))))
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
