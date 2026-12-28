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
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// What a database is and does follows from objects of StackGres. The admission rules let only
// chorister and operators write them, but whoever takes the rules away can: a stream copies every
// change elsewhere, and another bucket gets the backups. So it goes on record:
//   - An object that neither chorister nor StackGres makes: foreignDatabaseParts.
//   - A change of one that chorister makes. It puts that right at once, see ensureMade.
//   - A change of what StackGres filled in or made. chorister compares that with what it was at
//     first, in status.stackGres of the database, and can't put it right: it has only a hash.

var (
	sgPoolingConfigGVK  = schema.GroupVersionKind{Group: sgClusterGVK.Group, Version: "v1", Kind: "SGPoolingConfig"}
	sgPostgresConfigGVK = schema.GroupVersionKind{Group: sgClusterGVK.Group, Version: "v1", Kind: "SGPostgresConfig"}

	// madeForDatabases are the kinds that chorister makes, one of each for a database.
	madeForDatabases = []schema.GroupVersionKind{sgClusterGVK, sgInstanceProfileGVK, sgScriptGVK, sgObjectStorageGVK, sgPostgresConfigGVK}
	// stackGresKinds are all kinds of StackGres that can be in a domain.
	stackGresKinds = append([]schema.GroupVersionKind{sgPoolingConfigGVK, sgBackupGVK,
		{Group: sgClusterGVK.Group, Version: "v1", Kind: "SGDbOps"},
		{Group: sgClusterGVK.Group, Version: "v1", Kind: "SGDistributedLogs"},
		{Group: sgClusterGVK.Group, Version: "v1alpha1", Kind: "SGStream"},
		{Group: sgClusterGVK.Group, Version: "v1alpha1", Kind: "SGShardedCluster"},
		{Group: sgClusterGVK.Group, Version: "v1", Kind: "SGShardedBackup"},
		{Group: sgClusterGVK.Group, Version: "v1", Kind: "SGShardedDbOps"},
	}, madeForDatabases...)
)

// onlyOurDatabases is about objects of StackGres that nobody promoted.
var onlyOurDatabases = foreignKind{
	detail: "databaseObject", found: "ForeignDatabaseObjectFound", gone: "ForeignDatabaseObjectGone",
	condition: "DatabasesFromChorister", reason: "OtherDatabaseObjects",
	ok: "Every object of StackGres in production is there for a database that chorister runs",
	wrong: "Neither chorister nor StackGres made these. They can copy a database elsewhere, restart it or change it. Look at what " +
		"they did, and delete them: ",
	elsewhere: "chorister doesn't look for objects of StackGres in another cluster: ",
}

// stackGresDefault returns the SGCluster that an object is the default configuration of, by its name
// and owner, or nothing.
func stackGresDefault(o *unstructured.Unstructured) *metav1.OwnerReference {
	owner := metav1.GetControllerOf(o)
	if owner == nil || len(o.GetOwnerReferences()) > 1 || owner.Kind != sgClusterGVK.Kind || owner.APIVersion != sgClusterGVK.GroupVersion().String() {
		return nil
	}
	want := owner.Name + "-default"
	switch o.GetKind() {
	case sgPostgresConfigGVK.Kind:
		want = defaultPostgresConfig(owner.Name)
	case sgPoolingConfigGVK.Kind, sgScriptGVK.Kind:
	default:
		return nil
	}
	if o.GetName() != want {
		return nil
	}
	return owner
}

// foreignDatabaseParts returns the objects of StackGres in the namespaces that aren't there for a
// ChoDatabase. That a ChoDatabase itself comes from a promotion is for onlyPromoted.
func (k *ruleKeeper) foreignDatabaseParts(ctx context.Context, namespaces []string) ([]*unstructured.Unstructured, error) {
	if _, err := k.target.RESTMapper().RESTMapping(sgClusterGVK.GroupKind(), sgClusterGVK.Version); meta.IsNoMatchError(err) {
		return nil, nil // Each kind would be another question to the API server.
	}
	var found []*unstructured.Unstructured
	for _, namespace := range namespaces {
		databases := &choristerv1alpha1.ChoDatabaseList{}
		if err := k.target.List(ctx, databases, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		names, clusters, going := map[string]bool{}, map[string]bool{}, map[string]*unstructured.Unstructured{}
		for i := range databases.Items {
			names[sgClusterName(&databases.Items[i])] = true
		}
		var all []unstructured.Unstructured
		for _, kind := range stackGresKinds { // The SGClusters come after their configurations: one that goes meanwhile takes them along.
			items, err := k.list(ctx, kind, namespace)
			if err != nil {
				return nil, fmt.Errorf("list %ss: %w", kind.Kind, err)
			}
			all = append(all, items...)
		}
		for i := range all {
			if all[i].GetKind() == sgClusterGVK.Kind {
				clusters[string(all[i].GetUID())] = true
				if app, _ := k.obj.(*choristerv1alpha1.ChoApplication); goesWithDatabase(app, &all[i]) {
					going[string(all[i].GetUID())] = &all[i]
				}
			}
		}
		for i := range all {
			o := &all[i]
			owner := stackGresDefault(o)
			switch {
			case names[o.GetName()] && slices.ContainsFunc(madeForDatabases, func(kind schema.GroupVersionKind) bool { return kind.Kind == o.GetKind() }):
			case owner != nil && (names[owner.Name] || !clusters[string(owner.UID)]): // Without its owner, Kubernetes deletes it.
			case owner != nil && going[string(owner.UID)] != nil && madeBefore(o, going[string(owner.UID)]), going[string(o.GetUID())] != nil:
			case o.GetKind() == sgBackupGVK.Kind && o.GetLabels()[labelManagedBy] == databaseManager:
			case o.GetDeletionTimestamp() != nil && isRecent(o.GetDeletionTimestamp().Time, leftOverTime) && o.GetLabels()[labelManagedBy] == databaseManager && k.rules().Foreign[ruleKey(o)] == "":
				// The ChoDatabase is gone already. If this doesn't go, somebody keeps it, or only says that it is from chorister.
			default:
				found = append(found, o)
			}
		}
	}
	return found, nil
}

// ensureMade makes or corrects one of madeForDatabases like ensureOwnFields does. If it says something
// else than chorister wrote last, or is gone, somebody else did that. This is saved before it is put
// right: afterwards nothing shows it.
func (r *ChoDatabaseReconciler) ensureMade(ctx context.Context, db *choristerv1alpha1.ChoDatabase, own *unstructured.Unstructured, keep func(there, own *unstructured.Unstructured)) error {
	kind, key := own.GetKind(), own.GetKind()+"/"+own.GetName()
	declared := runtime.DeepCopyJSON(map[string]any{"spec": own.Object["spec"]})
	hash, wrote := wholeHash(kind, declared), db.Status.StackGres[key]
	isUnknown := wrote == "" || isOtherKey(wrote) // Then nobody can tell whether chorister declared the same before.
	there, err := r.writeOwnFields(ctx, own, keep, func(before, after *unstructured.Unstructured) error {
		// If chorister can't save what it writes now, the next look must not take that for something that somebody else wrote.
		_, wasLeft := db.Status.StackGres[key+leftKey]
		isOwn := ownChanges(db, key, before)
		delete(db.Status.StackGres, key+leftKey)
		_, isMine := db.Status.StackGres[key+goesKey]
		one := choristerv1alpha1.AlteredObject{Kind: kind, Name: own.GetName(), Written: metav1.Now()}
		switch {
		case before == nil && wrote != "" && !isMine && kind != sgClusterGVK.Kind: // An SGCluster that is gone has an event of its own.
			one.Fields, one.By = []string{allDeleted}, nameless
		case before != nil && (isUnknown || isHashOf(wrote, declared)): // If chorister doesn't know what it wrote, only what has a writer counts.
			var changed []changedField
			compareValues("spec", after.Object["spec"], before.Object["spec"], func(field string, was, is any) {
				changed = append(changed, changedField{path: field, was: was, is: is})
			})
			all := len(changed)
			changed = slices.DeleteFunc(changed, isOwn)
			if all == 0 && !equality.Semantic.DeepEqual(spelledAs("spec", after.Object["spec"], before.Object["spec"]), before.Object["spec"]) {
				changed = []changedField{{path: "spec", was: after.Object["spec"], is: before.Object["spec"]}}
			}
			for _, name := range slices.Sorted(maps.Keys(after.GetLabels())) {
				if was, is := after.GetLabels()[name], before.GetLabels()[name]; was != is {
					changed = append(changed, changedField{path: labelsPath + itemName(name), was: was, is: is})
				}
			}
			changed = inOrder(changed)
			one.Fields, one.Values = namesOf(changed), valuesOf(changed)
			if one.By = whoWrote(before, changed); isUnknown && one.By == nameless {
				one.Fields, one.Values = nil, nil
			}
		}
		if len(one.Fields) == 0 {
			if !wasLeft {
				return nil
			}
			return r.Status().Update(ctx, db)
		}
		noteAltered(ctx, r.Client, db, one)
		return r.Status().Update(ctx, db)
	})
	if err != nil {
		return err
	}
	settleAltered(ctx, r.Client, db, kind, own.GetName())
	setStackGres(db, key, hash)
	delete(db.Status.StackGres, key+goesKey)
	delete(db.Status.StackGres, key+unknownKey)
	if there != nil {
		setLeft(db, key, there)
		setLabels(db, key, own.GetLabels())
		notePause(ctx, r.Client, db, there)
	}
	if (kind == sgClusterGVK.Kind || kind == sgPostgresConfigGVK.Kind) && there != nil {
		r.compareMade(ctx, db, there, there.GetName()+filledInKey, there.GetAnnotations()[versionAnnotation], filledIn(there, declared), declared)
	}
	return nil
}

// ownChanges returns a function that says of a field in which before differs from what chorister declares whether chorister left it so itself. It took the
// bucket out of the SGCluster of an archived database, for example, and now there is a bucket again.
func ownChanges(db *choristerv1alpha1.ChoDatabase, key string, before *unstructured.Unstructured) func(changedField) bool {
	hashes := db.Status.StackGresFields[key+leftKey]
	if _, known := db.Status.StackGres[key+leftKey]; !known || hashes == nil || before == nil {
		return func(changedField) bool { return false }
	}
	others := changedSince(hashes, map[string]any{"spec": before.Object["spec"]})
	return func(field changedField) bool {
		return !slices.ContainsFunc(others, func(other changedField) bool {
			return isPartOf(field.path, other.path) || isPartOf(other.path, field.path)
		})
	}
}

const (
	// pauseAnnotation, if it says true, has StackGres leave alone what it made for an object, see notePause.
	pauseAnnotation = "stackgres.io/reconciliation-pause"
	// pausedKey is what notePause adds to the name of the object: whatever else somebody changes there has a finding of its own, and is put right.
	pausedKey = " (whether StackGres looks after it)"
)

// notePause notes that somebody told StackGres to leave a database alone. chorister never does that. It doesn't take the annotation off either: the
// runbook of StackGres for a volume that has to be repaired begins with it, and if StackGres went on in the middle of that, it could start the
// database on this volume. So it only says it, for as long as it is so. StackGres looks for it only on what it goes through itself.
func notePause(ctx context.Context, c client.Reader, db *choristerv1alpha1.ChoDatabase, there *unstructured.Unstructured) {
	kind, name := there.GetKind(), there.GetName()+pausedKey
	if kind != sgClusterGVK.Kind && kind != sgScriptGVK.Kind {
		return
	}
	if !strings.EqualFold(there.GetAnnotations()[pauseAnnotation], "true") {
		settleAltered(ctx, c, db, kind, name)
		return
	}
	field := "metadata.annotations" + itemName(pauseAnnotation)
	one := choristerv1alpha1.AlteredObject{Kind: kind, Name: name, Fields: []string{field}, Values: []choristerv1alpha1.AlteredValue{{Field: field, Is: `"true"`}}, Kept: true, Written: metav1.Now(),
		By: cmp.Or(lastWriterOf(there, "metadata/annotations", pauseAnnotation, nil), nameless)}
	if last := alteredEntry(db, kind, name); last != nil && !last.PutBack {
		who, _, _ := strings.Cut(one.By, ", at ")
		if before, _, _ := strings.Cut(last.By, ", at "); before == who { // Its time is a later one if this program writes another annotation.
			return
		}
	}
	noteAltered(ctx, c, db, one)
}

// noteAltered keeps in the status of db that somebody else changed something of StackGres.
func noteAltered(ctx context.Context, c client.Reader, db *choristerv1alpha1.ChoDatabase, one choristerv1alpha1.AlteredObject) {
	one.Since, one.By = metav1.Now(), cutTo(one.By, maxBy)
	for i, last := range db.Status.Altered {
		if last.Kind != one.Kind || last.Name != one.Name {
			continue
		}
		keepShown(&last, &one)
		if one.Kept && !last.PutBack && last.By == one.By && slices.Equal(last.Fields, one.Fields) && slices.Equal(last.Values, one.Values) {
			return // Nothing new.
		}
		// A Secret has both already, see addSecretChange.
		if one.Kind != kindSecret && isOwnerFinding(last) && !isOwnerFinding(one) && time.Since(last.Written.Time) < uneditedInterval { // Perhaps nobody has read that yet.
			if last.By != one.By {
				one.By = redact.Sprintf("%s (%s); %s", last.By, ownersPath, one.By)
			}
			one.Fields, one.Values = append(slices.Clone(last.Fields), one.Fields...), append(slices.Clone(last.Values), one.Values...)
		}
		keepEarlier(ctx, c, db, &last, &one)
		if one.Version == "" && isOwnerFinding(one) {
			one.Content, one.Version = contentOfLast(&last)
		}
		db.Status.Altered[i] = one
		return
	}
	db.Status.Altered = append(db.Status.Altered, one)
}

// settleAltered says that something is right again. It stays in the status for a while, in case it comes back.
func settleAltered(ctx context.Context, c client.Reader, db *choristerv1alpha1.ChoDatabase, kind, name string) {
	for i := range db.Status.Altered {
		switch last := &db.Status.Altered[i]; {
		case last.Kind != kind || last.Name != name:
			continue
		case !last.PutBack:
			last.PutBack, last.Written = true, metav1.Now()
		case !staysThere(ctx, c, db, *last):
			db.Status.Altered = slices.Delete(db.Status.Altered, i, i+1)
		}
		return
	}
}

// defaultPostgresConfig is the name of the SGPostgresConfig that StackGres makes for an SGCluster without one.
func defaultPostgresConfig(cluster string) string {
	return cluster + "-" + compiler.PostgresVersion + "-default"
}

// filledIn is what an SGCluster or SGPostgresConfig says besides what chorister declares. Which scripts it runs is part
// of that, because StackGres adds one.
func filledIn(cluster *unstructured.Unstructured, declared map[string]any) map[string]any {
	rest := runtime.DeepCopyJSON(map[string]any{"spec": cluster.Object["spec"]})
	if cluster.GetKind() != sgClusterGVK.Kind {
		removeFields(rest, declared)
		return rest
	}
	scripts, _, _ := unstructured.NestedSlice(rest, "spec", "managedSql", "scripts")
	removeFields(rest, declared)
	unstructured.RemoveNestedField(rest, "spec", "configurations", "backups")
	if config, _, _ := unstructured.NestedString(cluster.Object, "spec", "configurations", "sgPostgresConfig"); config == cluster.GetName() {
		// chorister's own, which a database gets with its bucket, instead of the one that StackGres filled in before.
		_ = unstructured.SetNestedField(rest, defaultPostgresConfig(cluster.GetName()), "spec", "configurations", "sgPostgresConfig")
	}
	unstructured.RemoveNestedField(rest, "spec", "initialData") // It counts only while the volume is empty.
	_ = unstructured.SetNestedSlice(rest, scripts, "spec", "managedSql", "scripts")
	return rest
}

// removeFields removes from object the fields that own has, and what holds nothing else: otherwise the first field that a new version
// of chorister declares there would leave something empty that wasn't there before, as if somebody had written that.
func removeFields(object, own map[string]any) {
	for key, value := range own {
		inner, isMap := value.(map[string]any)
		if there, ok := object[key].(map[string]any); ok && isMap {
			if removeFields(there, inner); len(there) == 0 {
				delete(object, key)
			}
			continue
		}
		delete(object, key)
	}
}

// compareDefaults compares the configurations that StackGres made for a database with what they
// were at first.
func (r *ChoDatabaseReconciler) compareDefaults(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	name := sgClusterName(db)
	for _, kind := range []schema.GroupVersionKind{sgPoolingConfigGVK, sgPostgresConfigGVK, sgScriptGVK} {
		one := &unstructured.Unstructured{}
		one.SetGroupVersionKind(kind)
		key := client.ObjectKey{Namespace: db.Namespace, Name: name + "-default"}
		if kind == sgPostgresConfigGVK {
			key.Name = defaultPostgresConfig(name)
		}
		if err := r.Get(ctx, key, one); errors.IsNotFound(err) || isNoMatchError(err) {
			continue
		} else if err != nil {
			return err
		}
		r.compareMade(ctx, db, one, one.GetName(), one.GetAnnotations()[versionAnnotation], map[string]any{"spec": one.Object["spec"]}, nil)
	}
	return r.compareRoles(ctx, db)
}

// compareRoles does the same for what the pods of a database may do: the rules of each Role that a RoleBinding of its
// SGCluster names. foreignRights takes such a RoleBinding for right by its owner, and it stays as it is when somebody
// gives its Role more. The one of an SGBackup isn't compared: each backup has its own, only for as long as it is there.
func (r *ChoDatabaseReconciler) compareRoles(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(sgClusterGVK)
	if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}, cluster); err != nil {
		if isNoMatchError(err) {
			return nil
		}
		return client.IgnoreNotFound(err)
	}
	bindings := &unstructured.UnstructuredList{} // see readRule
	bindings.SetGroupVersionKind(roleBindingKind)
	if err := r.List(ctx, bindings, client.InNamespace(db.Namespace)); err != nil {
		return fmt.Errorf("list the RoleBindings of a database: %w", err)
	}
	named := map[string]bool{}
	for i := range bindings.Items {
		kind, _, _ := unstructured.NestedString(bindings.Items[i].Object, "roleRef", "kind")
		name, _, _ := unstructured.NestedString(bindings.Items[i].Object, "roleRef", "name")
		if !metav1.IsControlledBy(&bindings.Items[i], cluster) || kind != roleKind.Kind || named[name] {
			continue
		}
		role := &unstructured.Unstructured{}
		role.SetGroupVersionKind(roleKind)
		if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: name}, role); errors.IsNotFound(err) {
			continue // It gives nothing.
		} else if err != nil {
			return err
		}
		named[name] = true
		r.compareMade(ctx, db, role, name, cluster.GetAnnotations()[versionAnnotation], map[string]any{rulesField: role.Object[rulesField]}, nil)
	}
	for _, one := range slices.Clone(db.Status.Altered) {
		if one.Kind == roleKind.Kind && !named[one.Name] { // Nobody has it any more.
			settleAltered(ctx, r.Client, db, one.Kind, one.Name)
		}
	}
	return nil
}

// compareMade notes that something isn't as StackGres made it. A new version of StackGres may change
// that: this goes on record too, and from then on the new content counts. version is the one of StackGres that wrote it.
func (r *ChoDatabaseReconciler) compareMade(ctx context.Context, db *choristerv1alpha1.ChoDatabase, one *unstructured.Unstructured, name, version string, content, declared map[string]any) {
	key := one.GetKind() + "/" + name
	hash := wholeHash(one.GetKind(), content)
	was, wasVersion, known := strings.Cut(db.Status.StackGres[key], " ")
	open := staysOpen(db, key, one.GetKind(), name)
	if !known || isHashOfAll(was, db.Status.StackGresFields[key], content) {
		if !open {
			settleAltered(ctx, r.Client, db, one.GetKind(), name)
		}
		if !known {
			delete(db.Status.StackGresFields, key+lostKey)
		}
		noteLost(db, key)
		setMade(db, key, hash+" "+version, content)
		return
	}
	altered := choristerv1alpha1.AlteredObject{Kind: one.GetKind(), Name: name, Kept: true, Written: metav1.Now()}
	changed := changedSince(db.Status.StackGresFields[key], content)
	others := slices.DeleteFunc(slices.Clone(changed), func(field changedField) bool { return field.is == nil && declares(declared, field.path) })
	if len(changed) > 0 && len(others) == 0 { // It is chorister that says these now, since an update of its own.
		noteLost(db, key)
		setMade(db, key, hash+" "+version, content)
		settleAltered(ctx, r.Client, db, one.GetKind(), name)
		return
	}
	changed = others
	if len(changed) == 0 { // chorister doesn't know what the fields said.
		for _, w := range writersOf(one) {
			changed = append(changed, w.fields...)
		}
		if len(changed) == 0 {
			changed = []changedField{{path: "spec", is: one.Object["spec"], wasUnknown: true}}
		}
	}
	changed = inOrder(changed)
	altered.Fields, altered.Values, altered.By = namesOf(changed), valuesOf(changed), whoWrote(one, changed)
	doubt := open || slices.ContainsFunc(changed, func(field changedField) bool {
		return slices.ContainsFunc(slices.Collect(maps.Keys(db.Status.StackGresFields[key+lostKey])), func(lost string) bool { return isPartOf(field.path, lost) })
	})
	if version != wasVersion {
		altered.By += ". It may have been StackGres, which has version " + version + " since and had " + wasVersion
		delete(db.Status.StackGresFields, key+lostKey) // From now on, right is what this version made.
		noteLost(db, key)
		setMade(db, key, hash+" "+version, content)
	}
	if doubt { // As lookAtMade does.
		altered.By = cutTo(altered.By, maxBy-len(perhapsRight)) + perhapsRight
	}
	noteAltered(ctx, r.Client, db, altered)
}

// lostKey is the key of status.stackGresFields for the fields of which nobody knows whether they are as StackGres made them: chorister got another key
// before it compared them, and took what they said then. A field says notSaid there until recordTakenOver has put that on record.
const (
	lostKey = " (taken over with another key)"
	notSaid = "not on record yet"
)

// noteLost has to come before setMade, which gives these fields hashes with the key of now.
func noteLost(db *choristerv1alpha1.ChoDatabase, key string) {
	noted := db.Status.StackGresFields[key]
	if hash, _, _ := strings.Cut(db.Status.StackGres[key], " "); noted == nil && hasLost(hash) {
		noted = map[string]string{"spec": hash} // They needed too much room.
	}
	for field, hash := range noted {
		if !hasLost(hash) {
			continue
		}
		if db.Status.StackGresFields == nil {
			db.Status.StackGresFields = map[string]map[string]string{}
		}
		if db.Status.StackGresFields[key+lostKey] == nil {
			db.Status.StackGresFields[key+lostKey] = map[string]string{}
		}
		db.Status.StackGresFields[key+lostKey][field] = notSaid
	}
}

// hasTakenOver says whether recordTakenOver has something to write.
func hasTakenOver(db *choristerv1alpha1.ChoDatabase) bool {
	for key, fields := range db.Status.StackGresFields {
		if strings.HasSuffix(key, lostKey) && slices.Contains(slices.Collect(maps.Values(fields)), notSaid) {
			return true
		}
	}
	return false
}

// recordTakenOver writes to the audit log which fields that StackGres filled in chorister took over without comparing them. Somebody can have changed
// them just before chorister got another key, and nothing else would ever show that. The caller saves the status.
func (r *ChoDatabaseReconciler) recordTakenOver(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase) error {
	var objects []string
	id := []string{string(db.UID), lostKey}
	for _, key := range slices.Sorted(maps.Keys(db.Status.StackGresFields)) {
		of, is := strings.CutSuffix(key, lostKey)
		if !is {
			continue
		}
		var fields []changedField
		for field, state := range db.Status.StackGresFields[key] {
			if state == notSaid {
				fields = append(fields, changedField{path: field})
				db.Status.StackGresFields[key][field] = ""
			}
		}
		if len(fields) == 0 || app == nil {
			continue
		}
		fields = inOrder(fields)
		one, err := r.readMade(ctx, db, of)
		if client.IgnoreNotFound(err) != nil {
			return err
		}
		says := []string{of + ": " + redact.Join(namesOf(fields), " ")}
		if err == nil {
			says = append(says, "last written by "+whoWrote(one, fields))
		}
		objects, id = append(objects, redact.Join(says, ", ")), append(id, of, db.Status.StackGres[of])
	}
	if len(objects) == 0 {
		return nil
	}
	domain := strings.TrimPrefix(db.Namespace, app.Name+"-")
	details := map[string]string{databaseDetail: domain + "/" + db.Name, "objects": redact.Join(objects, "; "),
		"state": "chorister got another key for its hashes before it compared these fields, so it can't tell whether somebody changed them since its last look. " +
			"Look at what they say: that counts as what StackGres made from now on, and only later changes are found"}
	event := newAuditEvent(app, "DatabaseNotCompared", auditActorController, auditResultSuccess, details, id...)
	event.Domain = domain
	return writeAudit(ctx, r.Client, r.AuditLogger, app, event)
}

// readMade reads the object that a key of status.stackGres is about.
func (r *ChoDatabaseReconciler) readMade(ctx context.Context, db *choristerv1alpha1.ChoDatabase, key string) (*unstructured.Unstructured, error) {
	kind, name, _ := strings.Cut(key, "/")
	one := &unstructured.Unstructured{}
	one.SetGroupVersionKind(roleKind)
	if at := slices.IndexFunc(stackGresKinds, func(k schema.GroupVersionKind) bool { return k.Kind == kind }); at >= 0 {
		one.SetGroupVersionKind(stackGresKinds[at])
	}
	object, _, _ := strings.Cut(name, " ")
	return one, r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: object}, one)
}

// readPastCache reads a ChoDatabase from the API server itself. When a kind gets new fields, a watch
// from before that goes on for about a second and leaves them out. An object that is written in this second
// stays in the cache without them until its next change. Without status.stackGres, that change
// would become what counts.
func (r *ChoDatabaseReconciler) readPastCache(ctx context.Context, key client.ObjectKey, db *choristerv1alpha1.ChoDatabase) error {
	if r.APIReader == nil {
		return r.Get(ctx, key, db)
	}
	return r.APIReader.Get(ctx, key, db)
}

// recordFirstLook writes to the audit log what StackGres made for a database in production and
// chorister has just seen for the first time. known is status.stackGres of before. From now on this
// is what counts, so a change that somebody made earlier is found only by whoever reads this.
func (r *ChoDatabaseReconciler) recordFirstLook(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, known map[string]string) error {
	var first []string
	id := []string{string(db.UID)}
	for _, key := range slices.Sorted(maps.Keys(db.Status.StackGres)) {
		value := db.Status.StackGres[key]
		if _, there := known[key]; there || !strings.Contains(value, " ") {
			continue
		}
		one, err := r.readMade(ctx, db, key)
		if err != nil {
			return err
		}
		says := []string{key, "made at " + one.GetCreationTimestamp().UTC().Format(time.RFC3339)}
		writers := writersOf(one)
		for _, w := range writers[max(len(writers)-maxWriters, 0):] {
			says = append(says, redact.Join(namesOf(inOrder(w.fields)), " ")+" last written by somebody "+redact.Item(w.by))
		}
		first, id = append(first, redact.Join(says, ", ")), append(id, key, value)
	}
	if len(first) == 0 || app == nil {
		return nil
	}
	domain := strings.TrimPrefix(db.Namespace, app.Name+"-")
	details := map[string]string{databaseDetail: domain + "/" + db.Name, "objects": redact.Join(first, "; "),
		"state": "chorister saw these for the first time. What they say now counts as what StackGres made, and only later changes are found"}
	event := newAuditEvent(app, "DatabaseFirstSeen", auditActorController, auditResultSuccess, details, id...)
	event.Domain = domain
	return writeAudit(ctx, r.Client, r.AuditLogger, app, event)
}

func setStackGres(db *choristerv1alpha1.ChoDatabase, key, value string) {
	if db.Status.StackGres == nil {
		db.Status.StackGres = map[string]string{}
	}
	db.Status.StackGres[key] = value
}

// maxFieldHashes is how many bytes the hashes of the fields of one object take in the status, see maxNames.
const maxFieldHashes = 16 << 10

// setMade notes what StackGres made: from now on that counts.
func setMade(db *choristerv1alpha1.ChoDatabase, key, value string, content map[string]any) {
	setStackGres(db, key, value)
	hashes, size := map[string]string{}, 0
	kind, _, _ := strings.Cut(key, "/")
	for field, value := range endsOf("", content) {
		hashes[field] = fieldHash(kind, field, value)
		size += len(field) + len(hashes[field])
	}
	if size > maxFieldHashes {
		delete(db.Status.StackGresFields, key)
		return
	}
	if db.Status.StackGresFields == nil {
		db.Status.StackGresFields = map[string]map[string]string{}
	}
	db.Status.StackGresFields[key] = hashes
}

// endsOf returns the fields of an object that have no fields of their own, by their path.
func endsOf(path string, object map[string]any) map[string]any {
	ends := map[string]any{}
	for name, value := range object {
		child := strings.TrimPrefix(path+"."+name, ".")
		if inner, _ := value.(map[string]any); len(inner) > 0 {
			maps.Copy(ends, endsOf(child, inner))
			continue
		}
		ends[child] = value
	}
	return ends
}

// declares says whether declared has the field with this path (see endsOf), or a field in it.
func declares(declared map[string]any, path string) bool {
	for field := range endsOf("", declared) {
		if field == path || strings.HasPrefix(field, path+".") {
			return true
		}
	}
	return false
}

// changedSince returns the fields of content that differ from what they said when their hashes were noted, or
// are gone since.
func changedSince(hashes map[string]string, content map[string]any) (changed []changedField) {
	if hashes == nil {
		return nil
	}
	ends := endsOf("", content)
	for field, value := range ends {
		if was, known := hashes[field]; !isHashOf(was, value) {
			changed = append(changed, changedField{path: field, is: value, wasUnknown: known})
		}
	}
	for field, was := range hashes {
		if _, there := ends[field]; !there && !isOneOf(was, "") {
			changed = append(changed, changedField{path: field, wasUnknown: true})
		}
	}
	return changed
}

const (
	nameless   = "somebody who left no name"
	rulesField = "rules" // of a Role
	// versionAnnotation is where StackGres writes its version. Its Roles don't have it, so there the one of the SGCluster counts.
	versionAnnotation = "stackgres.io/operatorVersion"
	labelsPath        = "metadata.labels"
	// maxWriters is how many of those who wrote an object are named. Anybody can make up more.
	maxWriters = 10
	// maxWritten is how many bytes the names of the fields of each take.
	maxWritten = 1000
)

// writer is somebody else than chorister who wrote fields that an object still has.
type writer struct {
	by     string
	at     time.Time
	fields []changedField
}

// writersOf names who wrote the spec and the labels of an object, the last one at the end, and which fields. It is
// only a claim: everybody chooses the name themselves. A field that was taken away has no writer.
func writersOf(one *unstructured.Unstructured) (writers []writer) {
	for _, entry := range one.GetManagedFields() {
		if entry.Subresource != "" || entry.Time == nil || entry.FieldsV1 == nil || entry.Manager == filepath.Base(os.Args[0]) {
			continue
		}
		var content map[string]any
		if json.Unmarshal(entry.FieldsV1.Raw, &content) != nil {
			continue
		}
		w := writer{at: entry.Time.Time, by: writerOf(one, entry, nil).String()}
		if spec, ok := content["f:spec"].(map[string]any); ok {
			w.fields = writtenFields("spec", spec, one.Object["spec"])
		}
		if _, ok := content["f:"+rulesField]; ok && one.GetKind() == roleKind.Kind {
			w.fields = append(w.fields, changedField{path: rulesField, is: one.Object[rulesField], wasUnknown: true})
		}
		labels, _, _ := unstructured.NestedMap(content, "f:metadata", "f:labels")
		for name := range labels {
			if label, ok := strings.CutPrefix(name, "f:"); ok {
				w.fields = append(w.fields, changedField{path: labelsPath + itemName(label), is: one.GetLabels()[label], wasUnknown: true})
			}
		}
		if len(w.fields) > 0 {
			writers = append(writers, w)
		}
	}
	slices.SortStableFunc(writers, func(a, b writer) int { return a.at.Compare(b.at) })
	return writers
}

// whoWrote names who wrote these fields of an object. If that isn't one alone, it says who wrote which. Whoever writes
// something else later isn't meant, and takes nobody's place.
func whoWrote(one *unstructured.Unstructured, changed []changedField) string {
	type part struct {
		by     string
		fields []changedField
	}
	var parts []part
	left := slices.Clone(changed)
	for _, w := range writersOf(one) {
		wrote := func(field changedField) bool {
			return slices.ContainsFunc(w.fields, func(f changedField) bool { return isPartOf(field.path, f.path) || isPartOf(f.path, field.path) })
		}
		if fields := slices.DeleteFunc(slices.Clone(changed), func(f changedField) bool { return !wrote(f) }); len(fields) > 0 {
			parts = append(parts, part{w.by, fields})
			left = slices.DeleteFunc(left, wrote)
		}
	}
	var texts []string
	if more := len(parts) - maxWriters; more > 0 {
		texts, parts = append(texts, fmt.Sprintf("%d who wrote before these", more)), parts[more:]
	}
	if len(left) > 0 || len(parts) == 0 {
		parts = append(parts, part{nameless, left})
	}
	if len(parts) == 1 {
		return parts[0].by
	}
	for _, p := range parts {
		texts = append(texts, redact.Sprintf("%s (%s)", p.by, cutTo(redact.Join(shorten(namesOf(p.fields), "in fields"), ", "), maxWritten)))
	}
	return redact.Join(texts, "; ")
}

var listEntry = regexp.MustCompile(`\[[kvi]:.*`)

// isPartOf tells whether a field is another one or in it. For an entry of a list, managedFields and
// compareValues have other names, so the whole list counts.
func isPartOf(field, of string) bool {
	field, of = listEntry.ReplaceAllString(field, ""), listEntry.ReplaceAllString(of, "")
	rest, ok := strings.CutPrefix(field, of)
	return ok && (rest == "" || rest[0] == '.' || rest[0] == '[')
}

// writtenFields lists the ends of a set of fields as Kubernetes keeps it, with what they say in object.
func writtenFields(path string, set map[string]any, object any) (fields []changedField) {
	entries := map[string]int{} // how many entries of a list are shown with this name
	for _, name := range slices.Sorted(maps.Keys(set)) {
		inner, _ := set[name].(map[string]any)
		child, isField := strings.CutPrefix(name, "f:")
		if name == "." {
			continue
		}
		under, says := path+"."+child, writtenIn(object, name)
		if !isField { // an entry of a list
			under = path + "[" + name + "]"
		}
		if !isField || len(inner) == 0 || len(inner) == 1 && inner["."] != nil {
			one := changedField{path: under, is: says, wasUnknown: true}
			if !isField {
				one.shown = path + "[" + entryName(path, name) + "]"
				if entries[one.shown]++; entries[one.shown] > 1 { // They differ only in what isn't shown.
					one.shown += fmt.Sprintf(" (%d)", entries[one.shown])
				}
			}
			fields = append(fields, one)
			continue
		}
		fields = append(fields, writtenFields(under, inner, says)...)
	}
	return fields
}

// entryName returns the name of an entry of the list in path, such as v:VALUE, without what may be a secret: the
// value is in there, or fields of it.
func entryName(path, name string) string {
	how, rest, _ := strings.Cut(name, ":")
	var is any
	if how != "k" && how != "v" || json.Unmarshal([]byte(rest), &is) != nil {
		return name
	}
	same, err := json.Marshal(is)
	if shown, ok := loggedValue(path, is); !ok || err != nil {
		return how + ":" + redact.Hidden
	} else if shown != string(same) {
		return how + ":" + shown
	}
	return name
}

// writtenIn returns what a set of fields calls name in object: a field f:NAME, or the entry of a list
// k:KEYS, v:VALUE or i:NUMBER. It is nil if there is no such thing.
func writtenIn(object any, name string) any {
	how, rest, _ := strings.Cut(name, ":")
	list, _ := object.([]any)
	switch how {
	case "f":
		fields, _ := object.(map[string]any)
		return fields[rest]
	case "i":
		if at, err := strconv.Atoi(rest); err == nil && at >= 0 && at < len(list) {
			return list[at]
		}
	case "k", "v":
		var want any
		if json.Unmarshal([]byte(rest), &want) != nil {
			return nil
		}
		keys, _ := want.(map[string]any)
		for _, item := range list {
			fields, _ := item.(map[string]any)
			same := how == "v" && fmt.Sprint(item) == fmt.Sprint(want) || how == "k" && len(keys) > 0
			for key, value := range keys {
				same = same && fmt.Sprint(fields[key]) == fmt.Sprint(value)
			}
			if same {
				return item
			}
		}
	}
	return nil
}
