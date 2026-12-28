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

// Package lastbackup finds the databases in production whose data would be gone for good with a
// deletion: those with data and without a complete backup that began after somebody asked for the
// deletion, unless an administrator has named them in an annotation of their application.
package lastbackup

import (
	"context"
	stderrors "errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
)

const (
	clusterLabel = "stackgres.io/cluster-name"

	// LabelDatabaseUID is on an SGBackup of chorister, with the UID of the ChoDatabase that it is of. StackGres only
	// knows the name, and the next database with that has other data.
	LabelDatabaseUID = "chorister.dev/database-uid"
)

// Name is what a database is called in the annotation and in messages: domain/name.
// cluster is the name of its SGCluster.
func Name(domain, cluster string) string {
	return domain + "/" + strings.TrimPrefix(cluster, domain+"-")
}

// Database is one with data in production.
type Database struct {
	Name string
	// Backup is its last complete one, however old, or nil.
	Backup *choristerv1alpha1.DatabaseBackup
	// Saved says that Backup began after somebody asked for the deletion.
	Saved bool
	// UID is that of the ChoDatabase. If that is gone, it is that of its SGCluster, and after that of a volume claim.
	UID types.UID
}

// found is what there is of a database.
type found struct {
	backedUp bool // Its SGCluster has a bucket.
	db       *choristerv1alpha1.ChoDatabase
	uids     []string // of its SGCluster and its volume claims, in this order
	// backup is the last complete one of a database whose ChoDatabase is gone, with the status that would have it.
	backup *choristerv1alpha1.DatabaseBackup
	// byHand is the last one that says it is complete and that chorister didn't make, or nil. It saves nothing for sure: anybody could have written that.
	byHand    *choristerv1alpha1.DatabaseBackup
	namespace string
}

// all returns the UIDs of everything there is of it, with that of Database.UID as the first.
func (f *found) all() []string {
	if f.db == nil {
		return f.uids
	}
	return append([]string{string(f.db.UID)}, f.uids...)
}

// WithData returns the names of the SGClusters that have data in a namespace, see look.
func WithData(ctx context.Context, reader client.Reader, namespace string) ([]string, error) {
	there, err := look(ctx, reader, namespace)
	return slices.Sorted(maps.Keys(there)), err
}

// look finds the SGClusters that have data in a namespace: they are there, or a
// volume claim of theirs is. It goes by those and not by the ChoDatabase, because the data can
// outlive that. A sandbox has no production data, and a namespace that is being deleted
// can't save any more.
func look(ctx context.Context, reader client.Reader, namespace string) (map[string]*found, error) {
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if _, sandbox := ns.Labels[ownership.LabelSandbox]; sandbox || !ns.DeletionTimestamp.IsZero() {
		return nil, nil
	}
	there := map[string]*found{}
	clusters := &unstructured.UnstructuredList{}
	clusters.SetGroupVersionKind(schema.GroupVersionKind{Group: "stackgres.io", Version: "v1", Kind: "SGClusterList"})
	if err := reader.List(ctx, clusters, client.InNamespace(namespace)); err != nil && !meta.IsNoMatchError(err) && !errors.IsNotFound(err) {
		return nil, fmt.Errorf("look for databases in %s: %w", namespace, err)
	}
	for i := range clusters.Items {
		cluster := &clusters.Items[i]
		there[cluster.GetName()] = &found{backedUp: CantBackUp(cluster) == "", uids: []string{string(cluster.GetUID())}}
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := reader.List(ctx, claims, client.InNamespace(namespace), client.HasLabels{clusterLabel}); err != nil {
		return nil, fmt.Errorf("look for volumes of databases in %s: %w", namespace, err)
	}
	for i := range claims.Items {
		name := claims.Items[i].Labels[clusterLabel]
		if there[name] == nil {
			there[name] = &found{}
		}
		there[name].uids = append(there[name].uids, string(claims.Items[i].UID))
	}
	if len(there) == 0 {
		return there, nil
	}
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := reader.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("read the backups of the databases in %s: %w", namespace, err)
	}
	for i := range list.Items {
		if one := there[compiler.StackGresName(&list.Items[i])]; one != nil && !MadeNothing(ns, &list.Items[i]) {
			one.db = &list.Items[i]
		}
	}
	for name, one := range there {
		var err error
		one.namespace = namespace
		if one.byHand, err = lastOf(ctx, reader, namespace, name, func(uid string) bool { return uid == "" }); err != nil {
			return nil, err
		}
	}
	return there, nil
}

// MadeNothing says that chorister made nothing for db, because it always named another domain than its namespace ns is for, or nobody can tell what that
// is for. What has the names that this gives is another's: "c" of the domain "a-b" would get the SGCluster of "b-c" of the domain "a". The application
// isn't in these names, so a wrong one says nothing about that.
func MadeNothing(ns *corev1.Namespace, db *choristerv1alpha1.ChoDatabase) bool {
	place, known := ownership.PlacesOf([]corev1.Namespace{*ns})[ns.Name]
	return (!known || place.Domain != db.Spec.Domain) && !IsOnRecord(db)
}

// IsOnRecord says whether the status of db says that chorister made what StackGres runs it from. Only these two count: the SGInstanceProfile is always the
// first that it makes, and it writes no other object under these names in the status. An earlier version could note the others of another database there.
func IsOnRecord(db *choristerv1alpha1.ChoDatabase) bool {
	for key := range db.Status.StackGres {
		if strings.HasPrefix(key, "SGInstanceProfile/") || strings.HasPrefix(key, "SGCluster/") {
			return true
		}
	}
	return false
}

// NoBucket is what CantBackUp says of an SGCluster that names no bucket.
const NoBucket = "its SGCluster names no bucket"

// CantBackUp says why StackGres can't make a backup of the database with this SGCluster, which is nil if there is none, or nothing if it can.
func CantBackUp(cluster *unstructured.Unstructured) string {
	if cluster == nil {
		return "it has no SGCluster"
	}
	if cluster.GetDeletionTimestamp() != nil {
		return "its SGCluster is being deleted"
	}
	if buckets, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "configurations", "backups"); len(buckets) == 0 {
		return NoBucket
	}
	return ""
}

// unknownSince is how old a last backup can be if nobody noted when a domain was taken out.
const unknownSince = time.Hour

// AskedAt returns when somebody asked for the deletion of a domain, by taking it out of app or by
// deleting that. It is zero if nobody did.
func AskedAt(app *choristerv1alpha1.ChoApplication, domain string) time.Time {
	if !app.DeletionTimestamp.IsZero() {
		return app.DeletionTimestamp.Time
	}
	if slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain }) {
		return time.Time{}
	}
	for _, e := range slices.Backward(edits.Of(app)) {
		if e.What == edits.RemovedDomain+domain {
			return e.At.Truncate(time.Second) // like the times in a status
		}
	}
	return time.Now().Add(-unknownSince)
}

// orphaned returns the last complete backup that chorister made of a database whose ChoDatabase somebody deleted, or nil. It goes by the UID that
// app has on record for that one: a database with the same name before it had other data. The one that a promotion put there is the last with
// that name, and if there is none any more, the one that went last.
func orphaned(ctx context.Context, reader client.Reader, app *choristerv1alpha1.ChoApplication, domain, cluster string) (*choristerv1alpha1.DatabaseBackup, error) {
	const kind = "ChoDatabase"
	name, namespace := strings.TrimPrefix(cluster, domain+"-"), app.Name+"-"+domain
	of := map[string]bool{}
	var went time.Time
	for _, gone := range app.Status.GoneDatabases {
		if gone.Database != kind+"/"+namespace+"/"+name || gone.At.Time.Before(went) {
			continue
		}
		went, of = gone.At.Time, map[string]bool{}
		for _, uid := range gone.UIDs {
			of[string(uid)] = true
		}
	}
	for _, component := range app.Status.Promoted[domain].Resources {
		if component.Kind == kind && component.Name == name {
			of = map[string]bool{component.UID: true}
		}
	}
	return lastOf(ctx, reader, namespace, cluster, func(uid string) bool { return of[uid] })
}

// lastOf returns the last complete backup of the database with this SGCluster, or nil. ofDatabase chooses by the label with the UID, which is empty without one.
func lastOf(ctx context.Context, reader client.Reader, namespace, cluster string, ofDatabase func(uid string) bool) (*choristerv1alpha1.DatabaseBackup, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(schema.GroupVersionKind{Group: "stackgres.io", Version: "v1", Kind: "SGBackupList"})
	if err := reader.List(ctx, list, client.InNamespace(namespace)); err != nil && !meta.IsNoMatchError(err) && !errors.IsNotFound(err) {
		return nil, fmt.Errorf("read the backups in %s: %w", namespace, err)
	}
	var last *choristerv1alpha1.DatabaseBackup
	for i := range list.Items {
		one := &list.Items[i]
		text := func(path ...string) string {
			value, _, _ := unstructured.NestedString(one.Object, path...)
			return value
		}
		started, err := time.Parse(time.RFC3339, text("status", "process", "timing", "start"))
		if err != nil || !ofDatabase(one.GetLabels()[LabelDatabaseUID]) || text("spec", "sgCluster") != cluster || text("status", "process", "status") != "Completed" ||
			last != nil && !started.After(last.StartedAt.Time) {
			continue
		}
		last = &choristerv1alpha1.DatabaseBackup{Name: one.GetName(), StartedAt: metav1.NewTime(started),
			Path: "s3://" + text("status", "sgBackupConfig", "storage", "s3Compatible", "bucket") + "/" + strings.Trim(text("status", "backupPath"), "/")}
	}
	return last, nil
}

// Of returns the databases with data in these domains. If there are some whose data isn't saved, and
// nobody has allowed to delete them like that, then err is an *Error. A namespace that belongs to
// somebody else is left out.
func Of(ctx context.Context, reader client.Reader, app *choristerv1alpha1.ChoApplication, domains ...string) (all []Database, err error) {
	unsaved := &Error{Kind: "choapplication", Object: app}
	for _, domain := range domains {
		claim := ownership.ForDomain(app, domain)
		if err := claim.Verify(ctx, reader); ownership.IsRefused(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		there, err := look(ctx, reader, claim.Namespace)
		if err != nil {
			return nil, err
		}
		for _, cluster := range slices.Sorted(maps.Keys(there)) {
			if one := there[cluster]; one.db == nil {
				if one.backup, err = orphaned(ctx, reader, app, domain, cluster); err != nil {
					return nil, err
				}
			}
			all = append(all, unsaved.check(Name(domain, cluster), there[cluster], AskedAt(app, domain)))
		}
	}
	if len(unsaved.Unsaved)+len(unsaved.Waiting) > 0 {
		return all, unsaved
	}
	return all, nil
}

// OfDatabase returns an *Error if db has production data that isn't saved, and that nobody has
// allowed to delete like that. Without an application, that would be said on db itself.
func OfDatabase(ctx context.Context, reader client.Reader, db *choristerv1alpha1.ChoDatabase, cluster string) error {
	there, err := look(ctx, reader, db.Namespace)
	if err != nil || there[cluster] == nil {
		return err
	}
	ns := &corev1.Namespace{}
	if err := reader.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil {
		return err
	}
	if MadeNothing(ns, db) {
		return nil
	}
	unsaved, name := &Error{Kind: "chodatabase", Object: db}, Name(db.Spec.Domain, cluster)
	if owner := strings.Split(ns.Annotations[ownership.Annotation], "/"); len(owner) == 3 && owner[0] == "ChoApplication" {
		app := &choristerv1alpha1.ChoApplication{}
		if err := reader.Get(ctx, client.ObjectKey{Namespace: owner[1], Name: owner[2]}, app); err == nil {
			unsaved.Kind, unsaved.Object, name = "choapplication", app, Name(strings.TrimPrefix(ns.Name, app.Name+"-"), cluster)
		} else if !errors.IsNotFound(err) {
			return err
		}
	}
	var asked time.Time
	if !db.DeletionTimestamp.IsZero() {
		asked = db.DeletionTimestamp.Time
	}
	unsaved.check(name, there[cluster], asked)
	if len(unsaved.Unsaved)+len(unsaved.Waiting) > 0 {
		return unsaved
	}
	return nil
}

// check adds to e the database with this name, if its data would be gone.
func (e *Error) check(name string, there *found, asked time.Time) Database {
	d := Database{Name: name, UID: types.UID(there.all()[0])}
	if d.Backup = there.backup; there.db != nil {
		d.Backup = there.db.Status.LastBackup
	}
	// Without the ChoDatabase, chorister doesn't know what somebody wrote after the backup.
	d.Saved = d.Backup != nil && there.db != nil && !asked.IsZero() && !d.Backup.StartedAt.Time.Before(asked)
	switch {
	case d.Saved || Allowed(e.Object, name, d.UID):
	case there.db == nil || !there.backedUp:
		e.Unsaved = append(e.Unsaved, name)
		if one := there.byHand; one != nil && (d.Backup != nil && one.StartedAt.After(d.Backup.StartedAt.Time) ||
			d.Backup == nil && there.db != nil && !one.StartedAt.Before(&there.db.CreationTimestamp)) { // or it can be of an earlier database
			e.byHand = append(e.byHand, fmt.Sprintf("SGBackup %s/%s of %s", there.namespace, one.Name, one.StartedAt.UTC().Format(time.RFC3339)))
		}
		if d.Backup != nil {
			e.older = append(e.older, fmt.Sprintf("%s is of %s, in %s", name, d.Backup.StartedAt.UTC().Format(time.RFC3339), d.Backup.Path))
		}
	default:
		e.Waiting = append(e.Waiting, name)
		if c := meta.FindStatusCondition(there.db.Status.Conditions, "BackedUp"); c != nil && !asked.IsZero() {
			e.how = append(e.how, name+": "+c.Message)
		}
		domain, _, _ := strings.Cut(name, "/")
		if app, ok := e.Object.(*choristerv1alpha1.ChoApplication); ok && app.IsIsolated(domain) {
			e.how = append(e.how, redact.Sprintf("Domain %[1]s is isolated, which stops its databases, so there is no last backup until that ends: chorister admin unisolate --app %[2]s --domain %[1]s", domain, app.Name))
		}
	}
	return d
}

// Allowed tells whether somebody gave up the database with this name and UID, see Database.UID. A
// permission for one that had the name before doesn't count, and neither does one without a note about who gave it.
func Allowed(holder client.Object, name string, uid types.UID) bool {
	if _, itself := holder.(*choristerv1alpha1.ChoDatabase); itself {
		return slices.Contains(allowed(holder), name) // It goes with the database.
	}
	return permission(holder, name, uid) != nil
}

// permission returns the last note about who gave up this database, or nil.
func permission(holder client.Object, name string, uid types.UID) *edits.Edit {
	if !slices.Contains(allowed(holder), name) {
		return nil
	}
	for _, e := range slices.Backward(edits.Of(holder)) {
		if e.What == edits.WithoutBackup+name && slices.Contains(e.UIDs, string(uid)) {
			return &e
		}
	}
	return nil
}

// UIDs returns those of the database in production that app calls name, for a note that somebody gave it up.
func UIDs(ctx context.Context, reader client.Reader, app *choristerv1alpha1.ChoApplication, name string) ([]string, error) {
	domain, _, _ := strings.Cut(name, "/")
	claim := ownership.ForDomain(app, domain)
	if err := claim.Verify(ctx, reader); ownership.IsRefused(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	there, err := look(ctx, reader, claim.Namespace)
	if err != nil {
		return nil, err
	}
	for cluster, one := range there {
		if Name(domain, cluster) == name {
			return one.all(), nil
		}
	}
	return nil, nil
}

func allowed(holder client.Object) []string {
	return choristerv1alpha1.DatabaseNames(holder.GetAnnotations()[choristerv1alpha1.WithoutBackupAnnotation])
}

// Domains returns those that app has or had, as long as their namespaces may be there.
func Domains(app *choristerv1alpha1.ChoApplication) []string {
	names := slices.Collect(maps.Keys(app.Status.DomainNamespaces))
	for _, domain := range app.Spec.Domains {
		names = append(names, domain.Name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// Error says that databases stay, and what to do. Object is where an administrator can allow it.
type Error struct {
	Kind   string
	Object client.Object
	// Unsaved are those that get no last backup.
	Unsaved []string
	// Waiting are those that chorister makes a last backup of once somebody asks for the deletion.
	Waiting []string
	how     []string // the backups of those are
	older   []string // and when the last one that there is of the unsaved ones began
	byHand  []string // later ones of those, which chorister didn't make
}

// Refusal returns err unless that only says that chorister makes a last backup first. Then
// somebody can ask for the deletion, and it goes on when the backup is complete.
func Refusal(err error) error {
	if unsaved := (*Error)(nil); stderrors.As(err, &unsaved) && len(unsaved.Unsaved) == 0 {
		return nil
	}
	return err
}

func (e *Error) Error() string {
	names := slices.Concat(allowed(e.Object), e.Unsaved, e.Waiting)
	slices.Sort(names)
	var parts []string
	if len(e.Unsaved) > 0 {
		parts = append(parts, fmt.Sprintf("this would delete production data for good: there is no last backup of database %s. chorister can't make one, because it has no bucket for it "+
			"or the database isn't complete any more, so save the data yourself if somebody needs it", redact.Join(e.Unsaved, ", ")))
		if len(e.older) > 0 {
			parts = append(parts, "The last complete backup that chorister made of "+redact.Join(e.older, ", that of ")+". What somebody wrote after that is in none of these")
		}
		if len(e.byHand) > 0 {
			parts = append(parts, "There are later ones that chorister didn't make, so look yourself what is in them: "+redact.Join(e.byHand, ", "))
		}
	}
	if len(e.Waiting) > 0 {
		parts = append(parts, redact.Join(append([]string{fmt.Sprintf("the last backup of database %s has to be complete first, and chorister makes it", redact.Join(e.Waiting, ", "))}, e.how...), ". "))
	}
	return fmt.Sprintf("%s. To give it up, an administrator says so on record: kubectl annotate --overwrite %s %s -n %s %s=%s",
		redact.Join(parts, ". "), e.Kind, e.Object.GetName(), e.Object.GetNamespace(), choristerv1alpha1.WithoutBackupAnnotation, redact.Join(slices.Compact(names), ","))
}

// Note adds to the details of an event about a deletion where the last backups of these databases
// are, and which went without one, who allowed that, and when.
func Note(details map[string]string, app *choristerv1alpha1.ChoApplication, databases ...Database) {
	add := func(key, text string) { details[key] = strings.TrimPrefix(details[key]+"; "+text, "; ") }
	for _, d := range databases {
		if d.Backup != nil {
			add("lastBackup", fmt.Sprintf("%s of %s in %s", d.Name, d.Backup.StartedAt.UTC().Format(time.RFC3339), d.Backup.Path))
		}
		if !d.Saved {
			add("withoutBackup", allowedBy(app, d))
		}
	}
}

// allowedBy says who allowed to delete a database without a last backup, and when.
func allowedBy(app *choristerv1alpha1.ChoApplication, d Database) string {
	if e := permission(app, d.Name, d.UID); e != nil {
		if d.Backup != nil {
			return redact.Sprintf("%s: what changed after the backup in lastBackup is in none of chorister's, allowed by %s at %s", d.Name, e.User, e.At.UTC().Format(time.RFC3339))
		}
		return redact.Sprintf("%s, allowed by %s at %s", d.Name, e.User, e.At.UTC().Format(time.RFC3339))
	}
	return d.Name + ", and nobody had allowed it"
}
