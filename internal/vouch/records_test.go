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

package vouch_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	v1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// records says of everything that chorister notes on its own objects how it knows that nobody else wrote it. While the
// webhooks are off, whoever may write an object can put anything there. A record has to have a seal if chorister reads
// there who did something or what was approved, and somebody gains by another name or by none.
//
// Something new needs a line here, or TestEveryRecordSaysWhetherItIsSealed fails. "seal:" is followed by who makes the
// seal and what it is for, "none:" by why it needs none, and "open:" by what somebody can do because it has none.
var records = map[string]string{
	// Annotations and labels on chorister's own objects.
	"chorister.dev/edits":                 "seal: package edits. One for each note, over all of it and the kind, UID, namespace and name of its object. The generation in it goes by what is there",
	"chorister.dev/since-approval":        "seal: package opening. What is approved, and who changed the application since",
	"chorister.dev/written-by":            "seal: package approval. Who wrote a membership",
	"chorister.dev/asked-by":              "seal: package approval. Who asked for a promotion, and so who can't approve it",
	"chorister.dev/put-back":              "seal: unsaved.go. That chorister put a rule back, and it isn't on record yet",
	"chorister.dev/key-made":              "seal: vouch.go. Since when chorister has the key of the seals, on the Secret that it put back. It only decides what a sentence says",
	"chorister.dev/key-in-place-of":       "seal: vouch.go. What was there instead of a key before chorister deleted that Secret. It only decides what a sentence says",
	"chorister.dev/delete-without-backup": "none: a wish of people. Who had it is in the edits, and without that it doesn't count",
	"chorister.dev/new-password":          "none: a wish of people. Who had it is in the edits, and without that it doesn't count",
	"chorister.dev/isolate-":              "none: a wish of people. Who had it is in the edits",
	"chorister.dev/scan-request":          "none: which wish for a scan was the last one",
	"chorister.dev/scan-request-":         "none: a wish of people",
	"chorister.dev/promotion":             "seal: promotion_content.go. Which promotion last changed a ChoNetwork in production, and who asked for and approved it",
	"chorister.dev/password-asked-by":     "seal: database_login.go. On a Secret in production, who asked for the password. status.passwordNotes of the ChoDatabase says if it is the one that chorister wrote",
	"chorister.dev/password-changed":      "none: a time. status.passwordNotes of the ChoDatabase is what counts, and the programs start again with another one",
	"chorister.dev/password-works":        "none: a time, as for password-changed",
	"chorister.dev/passwords":             "none: times",
	"chorister.dev/written":               "none: whoever changes the object can change it too. status.written of the component is what counts, and this only without that",
	"chorister.dev/config-hash":           "none: a hash, compared with what is there",
	"chorister.dev/pod-hash":              "none: a hash, compared with what is there",
	"chorister.dev/begins-again-for":      "none: for which promotion a database was replaced. With a wrong one, a promotion isn't compared with what its approvers read. It deletes nothing more: gives-up decides that",
	"chorister.dev/not-replaced":          "none: why a database wasn't replaced. Without it, or with a wrong one, a request ends otherwise, and the database is the same",
	"chorister.dev/backup-brought-by":     "none: which promotion brought the backup that a database begins with. With a wrong one, DatabaseRestored names another request. It allows nothing",
	"chorister.dev/gives-up":              "none: which data chorister lets go. The promotion that says so is approved",
	"chorister.dev/expired":               "none: that a time is over, which is compared with the status",
	"chorister.dev/unwatched-since":       "none: on a Lease in chorister's namespace, since when nobody looks",
	"chorister.dev/owner":                 "none: compared with the UID in the status of the owner",
	"chorister.dev/audit-retention":       "none: a wish of people, and the log has each. status.monitoring of the ChoCluster is what counts",
	"chorister.dev/login-of":              "none: whose login a Secret has",
	"chorister.dev/job-run":               "none: which run. status.written of the ChoCompute is what counts, and this only without that",
	"chorister.dev/rev":                   "none: which version",
	"chorister.dev/application":           "none: a label to find things",
	"chorister.dev/domain":                "none: a label to find things",
	"chorister.dev/dashboard":             "none: a label to find the dashboards of people in chorister's namespace, where only administrators write",
	"chorister.dev/sandbox":               "none: a label to find things",
	"chorister.dev/component":             "none: a label to find things",
	"chorister.dev/managed-by":            "none: a label to find things",
	"chorister.dev/database-uid":          "none: a label to find things",
	"chorister.dev/membership":            "none: a label to find things",
	"chorister.dev/membership-namespace":  "none: a label to find things",
	"chorister.dev/membership-uid":        "none: a label to find things",
	"chorister.dev/netpol-type":           "none: a label to find things",

	// Finalizers. Without one, the end of something has no event of its own; what was on record says that it is gone.
	"chorister.dev/application-cleanup": "none: a finalizer",
	"chorister.dev/cluster-audit":       "none: a finalizer",
	"chorister.dev/membership-access":   "none: a finalizer",
	"chorister.dev/sandbox-cleanup":     "none: a finalizer",
	"chorister.dev/network-audit":       "none: a finalizer",
	"chorister.dev/promotion-audit":     "none: a finalizer",
	"chorister.dev/opening-audit":       "none: a finalizer",
	"chorister.dev/report-audit":        "none: a finalizer",
	"chorister.dev/database-archive":    "none: a finalizer",
	"chorister.dev/queue-archive":       "none: a finalizer",
	"chorister.dev/cache-archive":       "none: a finalizer",
	"chorister.dev/storage-archive":     "none: a finalizer",

	// The status of an application.
	"ChoApplication.status.inForce":           "seal: package opening. What is approved, and by whom",
	"ChoApplication.status.inForceOfLater":    "seal: its own, by a later version of chorister. This one doesn't go by it",
	"ChoApplication.status.deletions":         "seal: package edits. Each says who deleted what in production",
	"ChoApplication.status.audited":           "open: see AuditedState",
	"ChoApplication.status.promoted":          "open: which promotion brought what there. With another UID in it, something that no promotion brought looks as if one had",
	"ChoApplication.status.missing":           "open: what is gone and has its event. Whoever writes there hides that something is gone",
	"ChoApplication.status.volumes":           "open: which volumes there were. Whoever writes there hides that data is gone",
	"ChoApplication.status.goneDatabases":     "none: which backups are left, with times",
	"ChoApplication.status.databases":         "none: what chorister saw of the databases",
	"ChoApplication.status.completeAt":        "none: a time",
	"ChoApplication.status.namespaceUIDs":     "open: which namespaces there were. Whoever writes there hides that one was made again",
	"ChoApplication.status.deletedNamespaces": "open: which namespaces chorister deleted. Whoever writes there hides that somebody changed a network rule, as in rules",
	"ChoApplication.status.namespaceSeals":    "seal: taken_off.go in internal/controller. Which namespaces get their owner back when somebody takes it off",
	"ChoApplication.status.domainNamespaces":  "none: names, checked by the owner on the namespace",
	"ChoApplication.status.rules":             "open: which network rules chorister wrote. Whoever writes there hides that somebody changed one",
	"ChoApplication.status.access":            "none: what chorister saw",
	"ChoApplication.status.egressHealth":      "none: what chorister saw",
	"ChoApplication.status.sandboxSummary":    "none: what chorister saw",

	"ChoSandbox.status.editors":              "seal: sandbox_editors.go, in editorsSeal. Who can't approve a promotion",
	"ChoSandbox.status.components":           "seal: sandbox_editors.go, in editorsSeal. Up to which edit the editors are known",
	"ChoSandbox.status.editorsSeal":          "seal: this is it",
	"ChoSandbox.status.deletions":            "seal: package edits. Each says who deleted a component, and who had changed it",
	"ChoSandbox.status.audited":              "open: see AuditedState",
	"ChoSandbox.status.rules":                "open: as for an application",
	"ChoSandbox.status.namespace":            "none: a name, checked by the owner on the namespace",
	"ChoSandbox.status.namespaceUID":         "open: as for an application",
	"ChoSandbox.status.lastApplyTime":        "none: a time, for when nobody uses the sandbox any more",
	"ChoSandbox.status.estimatedMonthlyCost": "none: what chorister saw",
	"ChoSandbox.status.cluster":              "none: where it is",

	"ChoPromotionRequest.status.content":              "seal: package approval, in contentSeal. What is to be approved, and who can't",
	"ChoPromotionRequest.status.contentSeal":          "seal: this is it",
	"ChoPromotionRequest.status.approvals":            "seal: package approval. Each is for the request, its content and who approved",
	"ChoPromotionRequest.status.rejection":            "seal: package approval",
	"ChoPromotionRequest.status.audited":              "open: see AuditedState",
	"ChoPromotionRequest.status.removals":             "open: what chorister deletes in production. Whoever writes there, or takes it out as if an earlier version had begun, hides that somebody else deleted that. So does whoever writes in status.promoted of the application",
	"ChoPromotionRequest.status.compiledWithRevision": "none: which version",
	"ChoPromotionRequest.status.targetCluster":        "none: compared with where production is before anything is copied",

	"ChoOpeningRequest.status.waitsFor":  "none: for people. The webhook judges by the application itself",
	"ChoOpeningRequest.status.closed":    "none: for people. What is open is in status.inForce of the application",
	"ChoOpeningRequest.status.writtenBy": "none: for people. The webhook judges by chorister.dev/since-approval of the application",
	"ChoOpeningRequest.status.remarks":   "none: for people. The webhook judges by the application itself",
	"ChoOpeningRequest.status.approvals": "seal: package approval",
	"ChoOpeningRequest.status.rejection": "seal: package approval",
	"ChoOpeningRequest.status.recorded":  "none: how many decisions are in the log",

	"ChoCluster.status.audited":                 "seal: package audit, in seal",
	"ChoCluster.status.auditLogSince":           "seal: package audit, in seal",
	"ChoCluster.status.written":                 "seal: package audit, in seal",
	"ChoCluster.status.altered":                 "seal: package audit, in seal",
	"ChoCluster.status.monitoring":              "seal: package audit, in seal",
	"ChoCluster.status.seal":                    "seal: this is it",
	"ChoCluster.status.cilium":                  "seal: package access",
	"ChoCluster.status.rules":                   "open: as for an application",
	"ChoCluster.status.requirements":            "none: what chorister saw",
	"ChoCluster.status.cisBenchmark":            "none: what chorister saw",
	"ChoCluster.status.observabilityReady":      "none: what chorister saw",
	"ChoCluster.status.clusterConnectivity":     "none: what chorister saw",
	"ChoDomainMembership.status.audited":        "open: see AuditedState",
	"ChoDomainMembership.status.roleBindingRef": "none: a name",
	"ChoNetwork.status.audited":                 "open: see AuditedState. For a sandbox, status.components of the ChoSandbox says the same, sealed",
	"ChoNetwork.status.rules":                   "open: as for an application",
	"ChoNetwork.status.ready":                   "none: what chorister saw",
	"ChoNetwork.status.compiledWithRevision":    "none: which version",

	// What components say about the objects that chorister made for them.
	"ChoCompute.status.written":        "open: what chorister wrote last. Whoever writes there hides that somebody changed it, or has them accused of what chorister wrote",
	"ChoCache.status.written":          "open: as for a ChoCompute",
	"ChoQueue.status.written":          "open: as for a ChoCompute",
	"ChoStorage.status.written":        "open: as for a ChoCompute",
	"ChoCompute.status.altered":        "open: what somebody changed, until the application has it in the log. Whoever writes there in between hides that",
	"ChoCache.status.altered":          "open: as for a ChoCompute",
	"ChoQueue.status.altered":          "open: as for a ChoCompute",
	"ChoStorage.status.altered":        "open: as for a ChoCompute",
	"ChoDatabase.status.altered":       "open: as for a ChoCompute",
	"ChoDatabase.status.passwordNotes": "open: what chorister wrote on a login. Whoever writes there hides that somebody changed that. Who asked for the password has its own seal in it",
	"ChoDatabase.status.owners":        "open: the owners that chorister saw while they were there. Whoever writes there hides that they forged one",

	// What the log has about an object already. On a ChoCluster all of it is under a seal.
	"AuditedState.revision":     "none: which version of the record",
	"AuditedState.generation":   "open: whoever writes there hides an edit from the log. Who can approve doesn't go by it",
	"AuditedState.edits":        "open: as for generation",
	"AuditedState.facts":        "seal: audit_actor.go, for askedBy, who asked for an access. The others are open, as for generation",
	"AuditedState.objects":      "open: as for generation. Whoever writes there hides that somebody changed one, and chorister puts it right all the same",
	"AuditedState.specParts":    "open: as for generation",
	"AuditedState.specKind":     "none: which way the parts are made",
	"AuditedState.unedited":     "open: as for generation",
	"AuditedState.written":      "open: as for generation",
	"AuditedState.repeated":     "seal: repeated.go. An event that waits",
	"AuditedState.pending":      "seal: audit_events.go, in pendingSeals. Events that wait",
	"AuditedState.pendingSeals": "seal: this is it",
}

func TestEveryRecordSaysWhetherItIsSealed(t *testing.T) {
	there := map[string]bool{}
	for _, obj := range []any{v1.ChoApplicationStatus{}, v1.ChoSandboxStatus{}, v1.ChoPromotionRequestStatus{}, v1.ChoOpeningRequestStatus{},
		v1.ChoClusterStatus{}, v1.ChoDomainMembershipStatus{}, v1.ChoNetworkStatus{}, v1.AuditedState{},
		v1.ChoComputeStatus{}, v1.ChoCacheStatus{}, v1.ChoQueueStatus{}, v1.ChoStorageStatus{}, v1.ChoDatabaseStatus{}} {
		of := reflect.TypeOf(obj)
		prefix := of.Name() + "."
		if kind, ok := strings.CutSuffix(of.Name(), "Status"); ok {
			prefix = kind + ".status."
		}
		for i := range of.NumField() {
			name, _, _ := strings.Cut(of.Field(i).Tag.Get("json"), ",")
			if kind, _, _ := strings.Cut(of.Name(), "Status"); slices.Contains([]string{"ChoCompute", "ChoCache", "ChoQueue", "ChoStorage", "ChoDatabase"}, kind) && name != "written" && name != "altered" && name != "owners" && name != "passwordNotes" {
				continue // The rest says how it is now.
			}
			if name != "conditions" && name != "phase" { // Those say how it is now, and chorister works it out again.
				there[prefix+name] = true
			}
		}
	}
	names := regexp.MustCompile(`"(chorister\.dev/[a-z-]+)"`)
	for _, dir := range []string{"api", "internal"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path) // #nosec G304 -- the source of chorister
			for _, found := range names.FindAllStringSubmatch(string(data), -1) {
				there[found[1]] = true
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name := range there {
		if how, _, _ := strings.Cut(records[name], ":"); how != "seal" && how != "none" && how != "open" {
			t.Errorf("%s isn't in records: say there whether it has a seal, or why it needs none", name)
		}
	}
	for name := range records {
		if !there[name] {
			t.Errorf("%s is in records, but there is no such thing any more", name)
		}
	}
}
