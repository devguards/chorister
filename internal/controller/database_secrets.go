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
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

// The Secrets of a database: its login, those of consumers in other domains, and the key of the bucket for backups. What
// somebody else did to one is saved in status.altered of the ChoDatabase before chorister writes there, and gets into the log
// from there, like a change of an object of StackGres.
//
//   - Who wrote each entry last, and when, says whether it is as chorister wrote it, see secret_changes.go. Before chorister writes, it
//     saves that it is about to. So a new password or a new key of the bucket, which chorister wrote itself, accuses nobody, also if it
//     stops right after writing.
//   - Such a note can be rewritten afterwards, and has only seconds. So chorister also remembers what was in there, but only in
//     its memory: neither a password nor a hash of one belongs in a status.
//   - status.stackGres has which Secret it was, by its UID, and a hash of the names of what chorister wrote there. Only that
//     says that somebody deleted one, or took something out. It goes before chorister deletes one itself.
//   - Nobody but PostgreSQL knows an earlier password, and that only as something to check one with. So chorister can't put
//     it back: the password that somebody wrote counts from then on, and the log says so.
//   - In a sandbox, deleting the login or writing a password into it is how to get another one, so that isn't on record.

const (
	allDeleted = "all of it, it was deleted"
	// itCounts begins what is said of a password that somebody wrote and that opens the database now.
	itCounts = "***, which opens the database from now on"
)

// isTaken is what a password says that somebody wrote and that chorister takes over, and isReplaced one that it doesn't.
type isTaken struct{}

// secretName is the name of a Secret in status.altered and status.stackGres of db.
func secretName(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) string {
	return nameBeside(db, secret)
}

// nameBeside is the name of an object in the status of a component, which can be in another namespace.
func nameBeside(component, object client.Object) string {
	if object.GetNamespace() == component.GetNamespace() {
		return object.GetName()
	}
	return fmt.Sprintf("%s (in %s)", object.GetName(), object.GetNamespace())
}

func secretKey(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) string {
	return kindSecret + "/" + secretName(db, secret)
}

// notedSecret is what status.stackGres says about a Secret that chorister wrote.
func notedSecret(secret *corev1.Secret, declared *corev1.Secret) string {
	return string(secret.UID) + "." + namesInSecret(declared) + "." + claimedAt(secret)
}

// rememberedSecrets has the entries of each Secret as chorister saw them last, by secretID.
var rememberedSecrets sync.Map

func secretID(secret *corev1.Secret) string {
	return secret.Namespace + "/" + secret.Name + "/" + string(secret.UID)
}

func remember(secret *corev1.Secret) {
	entries := map[string][sha256.Size]byte{}
	for name, value := range secret.Data {
		entries[name] = sha256.Sum256(value)
	}
	rememberedSecrets.Store(secretID(secret), entries)
}

// remembered says whether an entry is as chorister saw it last, if it knows.
func remembered(secret *corev1.Secret, name string) (same, known bool) {
	entries, known := rememberedSecrets.Load(secretID(secret))
	return known && entries.(map[string][sha256.Size]byte)[name] == sha256.Sum256(secret.Data[name]), known
}

// aboutToWrite saves that chorister writes a Secret or makes one, which is as next then.
func (r *ChoDatabaseReconciler) aboutToWrite(ctx context.Context, db *choristerv1alpha1.ChoDatabase, declared, there, next *corev1.Secret) error {
	keepNotes(db, secretName(db, declared), trueNotes(keptNotes(db, there), there), notesOn(next))
	rememberedSecrets.Delete(secretID(there)) // Without an answer nobody knows whether it was written.
	setStackGres(db, secretKey(db, declared), string(there.UID)+"."+namesInSecret(declared)+"."+isWriting)
	return r.saveSecrets(ctx, db)
}

func namesInSecret(declared *corev1.Secret) string {
	return shortHash(slices.Sorted(maps.Keys(declared.Data)), slices.Sorted(maps.Keys(declared.Labels)), slices.Sorted(maps.Keys(declared.Annotations)))
}

// isSameSecret says whether this is the Secret that chorister wrote.
func isSameSecret(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) bool {
	uid, _, known := strings.Cut(db.Status.StackGres[secretKey(db, secret)], ".")
	return known && uid == string(secret.UID)
}

// recordOfSecret returns what notedSecret said about a Secret. An earlier version of chorister kept nothing about Secrets, so it is only known
// that chorister handed out this login. Without that, each update from there would say of each login that somebody wrote it. So it
// is like one that chorister was about to write: whoever else is noted for the password is still named.
func recordOfSecret(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) string {
	if noted, known := db.Status.StackGres[secretKey(db, secret)]; known {
		return noted
	}
	_, hasCluster := db.Status.StackGres[sgClusterGVK.Kind+"/"+sgClusterName(db)]
	if hasCluster && secret.Namespace == db.Namespace && secret.Name == loginSecret(db) || slices.ContainsFunc(db.Status.Consumers, func(one choristerv1alpha1.DatabaseConsumer) bool {
		return one.Secret == secret.Name && isLoginTo(db, secret) && secret.Labels[labelApplication] == one.Application && secret.Labels[labelDomain] == one.Domain
	}) {
		return string(secret.UID) + ".." + isWriting
	}
	return ""
}

// secretWrite is what chorister has on record of its last write to a Secret.
type secretWrite struct {
	isIts  bool   // It is the Secret that chorister made.
	writes bool   // chorister was about to write, and nobody knows whether it did.
	at     string // When it wrote.
}

// isFrom says whether chorister wrote this entry, label or annotation of a Secret last.
func (w secretWrite) isFrom(there *corev1.Secret, part, name string) bool {
	same, remembers := remembered(there, name)
	inData := part == configData
	switch {
	case inData && name == "password" && !w.isIts && !w.writes: // chorister saves that it makes one, so this isn't from it, or the record is lost.
		return false
	case inData && !w.writes && remembers && !same:
		return false
	case !inData && (isPasswordNote(name) || !strings.HasPrefix(name, labelPrefix)): // claimSecret leaves these.
		return isWrittenByUs(there, part, name)
	}
	return isClaimed(there, w.at, part, name)
}

// foreignInSecret returns what somebody else did to a Secret, by who wrote what is there, and by noted and kept if it isn't.
func foreignInSecret(declared, there *corev1.Secret, noted string, kept []choristerv1alpha1.PasswordNotes) (fields []changedField) {
	uid, rest, known := strings.Cut(noted, ".")
	names, at, _ := strings.Cut(rest, ".")
	last := secretWrite{isIts: known && uid == string(there.UID), writes: at == isWriting, at: at}
	known = last.isIts && names == namesInSecret(declared)
	if !last.isIts || last.writes {
		last.at = ""
	}
	add := func(part, path, name string, was, is any) {
		if is == nil && known || is != nil && !last.isFrom(there, part, name) && (known || strangerOf(there, part, name, nil) != "") {
			fields = append(fields, changedField{path: path + itemName(name), was: was, is: is})
		}
	}
	entries := slices.Concat(slices.Collect(maps.Keys(there.Data)), slices.Collect(maps.Keys(declared.Data)))
	slices.Sort(entries)
	for _, name := range slices.Compact(entries) {
		want, wanted := declared.Data[name]
		has, is := there.Data[name]
		switch {
		case !wanted:
			add("data", "data", name, nil, "")
		case !is:
			add("data", "data", name, "", nil)
		case string(want) != string(has):
			add("data", "data", name, "", "")
		case name == "password":
			if same, _ := remembered(there, name); same {
				add("data", "data", name, "", isChangedBack{})
				continue
			}
			add("data", "data", name, "", isTaken{})
		default:
			add("data", "data", name, "", isChangedBack{})
		}
	}
	for _, of := range []struct {
		part            string
		declared, there map[string]string
	}{{"labels", declared.Labels, there.Labels}, {"annotations", declared.Annotations, there.Annotations}} {
		for _, name := range slices.Sorted(maps.Keys(of.declared)) {
			if isPasswordNote(name) { // See below.
				continue
			}
			add("metadata/"+of.part, "metadata."+of.part, name, of.declared[name], valueOf(of.there, name))
		}
	}
	fields = append(fields, foreignNotes(kept, there)...)
	for _, name := range passwordNotes {
		if _, is := there.Annotations[name]; is && kept == nil {
			add("metadata/annotations", "metadata.annotations", name, "", "")
		}
	}
	if owner := metav1.GetControllerOf(declared); known && owner != nil && !isOwnedBy(there, owner) {
		fields = append(fields, changedOwner(declared, there))
	}
	if ptr.Deref(there.Immutable, false) {
		fields = append(fields, changedField{path: "immutable", is: true})
	}
	return inOrder(fields)
}

// alteredSecret says that for status.altered.
func alteredSecret(db *choristerv1alpha1.ChoDatabase, there *corev1.Secret, fields []changedField) choristerv1alpha1.AlteredObject {
	one := choristerv1alpha1.AlteredObject{Kind: kindSecret, Name: secretName(db, there), Written: metav1.Now(), Fields: namesOf(fields), Values: secretValues(fields, there, nil)}
	var by []string
	for _, field := range fields {
		who := ""
		if part, name, ok := partOf(field.path); ok {
			who = strangerOf(there, part, name, nil)
		} else if part, name, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(field.path, "metadata."), "]"), "["); ok {
			who = strangerOf(there, "metadata/"+part, name, nil)
		}
		if who != "" && !slices.Contains(by, who) {
			by = append(by, who)
		}
	}
	if one.By = redact.Join(by, "; "); len(by) == 0 {
		one.By = nameless
	}
	return one
}

// noteSecret saves what somebody did to a Secret, before chorister writes there.
func (r *ChoDatabaseReconciler) noteSecret(ctx context.Context, db *choristerv1alpha1.ChoDatabase, one choristerv1alpha1.AlteredObject) error {
	if last := alteredBefore(db, one.Name); last != nil {
		addSecretChange(&one, last)
	}
	noteAltered(ctx, r.Client, db, one)
	return r.saveSecrets(ctx, db)
}

func alteredBefore(db *choristerv1alpha1.ChoDatabase, name string) *choristerv1alpha1.AlteredObject {
	at := slices.IndexFunc(db.Status.Altered, func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == kindSecret && o.Name == name })
	if at < 0 {
		return nil
	}
	return db.Status.Altered[at].DeepCopy()
}

// saveSecrets saves the status of db as it is now. What the caller has of db stays where it is.
func (r *ChoDatabaseReconciler) saveSecrets(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	saved := db.DeepCopy()
	if err := r.Status().Update(ctx, saved); err != nil {
		return err
	}
	db.ResourceVersion = saved.ResourceVersion
	return nil
}

// putSecret writes a Secret of db, and puts on record what somebody else did to it. there is what the API server has, or has
// no version if there is none. It returns what is there then. inSandbox says that people may choose the password.
func (r *ChoDatabaseReconciler) putSecret(ctx context.Context, db *choristerv1alpha1.ChoDatabase, declared, there *corev1.Secret, inSandbox bool) (*corev1.Secret, error) {
	key, name := secretKey(db, declared), secretName(db, declared)
	if there.ResourceVersion == "" {
		if noted, known := db.Status.StackGres[key]; known {
			delete(db.Status.StackGres, key) // chorister is about to make another one.
			goes, err := isGoing(ctx, r.Client, declared.Namespace)
			if err != nil {
				return nil, err
			}
			if !goes && !inSandbox {
				gone := choristerv1alpha1.AlteredObject{Kind: kindSecret, Name: name, Written: metav1.Now(), By: r.whoDeletedSecret(ctx, db, declared, noted), Fields: []string{allDeleted},
					Values: []choristerv1alpha1.AlteredValue{{Field: "metadata.uid", Was: "another one", Is: notThere + redact.Sprintf(" (seen at %s)", time.Now().UTC().Format(time.RFC3339))}}}
				if err := r.noteSecret(ctx, db, gone); err != nil {
					return nil, err
				}
			} else if err := r.saveSecrets(ctx, db); err != nil {
				return nil, err
			}
		}
		delete(db.Status.PasswordNotes, name)
		if err := r.aboutToWrite(ctx, db, declared, there, declared); err != nil {
			return nil, err
		}
		made := declared.DeepCopy()
		if err := r.Create(ctx, made); err != nil {
			return nil, err
		}
		if err := claimSecret(ctx, r.Client, made); err != nil {
			return nil, err
		}
		return made, r.settleSecret(ctx, db, declared, made)
	}

	kept := keptNotes(db, there)
	fields := foreignInSecret(declared, there, recordOfSecret(db, there), kept)
	if inSandbox {
		fields = slices.DeleteFunc(fields, func(f changedField) bool { return f.path == "data[password]" })
	}
	last := alteredBefore(db, name)
	recent := last != nil && time.Since(last.Written.Time) < uneditedInterval
	samePassword := string(declared.Data["password"]) == string(there.Data["password"])
	if len(fields) > 0 {
		one := alteredSecret(db, there, fields)
		if recent {
			one.Written = last.Written
		}
		if uid, _, known := strings.Cut(db.Status.StackGres[key], "."); known && uid != string(there.UID) {
			one.By += ". Somebody had deleted the one that chorister made"
		}
		if err := r.noteSecret(ctx, db, one); err != nil {
			return nil, err
		}
	}
	next := there.DeepCopy()
	next.Data = maps.Clone(declared.Data)
	putNotes(next, trueNotes(kept, there))
	setMetadata(next, declared)
	if _, asked := declared.Annotations[passwordAskedByAnnotation]; !asked && declared.Annotations[passwordChangedAnnotation] != "" {
		delete(next.Annotations, passwordAskedByAnnotation) // Nobody asked for this one.
	}
	differs := !equality.Semantic.DeepEqual(there, next)
	if differs && recent && samePassword && (len(fields) == 0 || !onlyTaken(fields)) {
		// It came back, or something changes what chorister writes. Two programs that put each other right would do that without end.
		return there, nil
	}
	if ptr.Deref(there.Immutable, false) {
		delete(db.Status.StackGres, key)
		if err := r.saveSecrets(ctx, db); err != nil {
			return nil, err
		}
		if err := deleteAsSeen(ctx, r.Client, there); err != nil {
			return nil, err
		}
		if err := r.aboutToWrite(ctx, db, declared, &corev1.Secret{}, next); err != nil {
			return nil, err
		}
		next = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: next.Namespace, Name: next.Name, Labels: next.Labels, Annotations: next.Annotations,
			OwnerReferences: next.OwnerReferences}, Type: next.Type, Data: next.Data}
		if err := r.Create(ctx, next); err != nil {
			return nil, err
		}
	} else if differs || !isAllClaimed(there) {
		if err := r.aboutToWrite(ctx, db, declared, there, next); err != nil {
			return nil, err
		}
		if differs {
			if err := r.Update(ctx, next); err != nil {
				return nil, err
			}
		}
	}
	if err := claimSecret(ctx, r.Client, next); err != nil {
		return nil, err
	}
	return next, r.settleSecret(ctx, db, declared, next)
}

// onlyTaken says whether all that somebody changed is the password, which stays as it is.
func onlyTaken(fields []changedField) bool {
	return !slices.ContainsFunc(fields, func(f changedField) bool { _, taken := f.is.(isTaken); return !taken })
}

// settleSecret keeps which Secret chorister has written, and looks whether something changed it on its way.
func (r *ChoDatabaseReconciler) settleSecret(ctx context.Context, db *choristerv1alpha1.ChoDatabase, declared, written *corev1.Secret) error {
	setStackGres(db, secretKey(db, declared), notedSecret(written, declared))
	keepNotes(db, secretName(db, declared), notesOn(written))
	remember(written)
	fields, err := alteredValues(declared, written)
	if err != nil {
		return err
	}
	if len(fields) == 0 {
		settleAltered(ctx, r.Client, db, kindSecret, secretName(db, declared))
		return nil
	}
	webhooks, err := webhookcert.OfOthers(ctx, r.Client, corev1.Resource("secrets"))
	if err != nil {
		return err
	}
	return r.noteSecret(ctx, db, choristerv1alpha1.AlteredObject{Kind: kindSecret, Name: secretName(db, declared), Written: metav1.Now(),
		Fields: namesOf(fields), Values: secretValues(fields, nil, nil), By: onTheWay(webhooks)})
}

// dropSecret deletes a Secret that nobody shall have any more, and puts on record what somebody else did to it before.
func (r *ChoDatabaseReconciler) dropSecret(ctx context.Context, db *choristerv1alpha1.ChoDatabase, there *corev1.Secret) error {
	key := secretKey(db, there)
	noted, kept := recordOfSecret(db, there), keptNotes(db, there)
	before, known := db.Status.StackGres[key]
	delete(db.Status.StackGres, key)
	delete(db.Status.PasswordNotes, secretName(db, there))
	if there.ResourceVersion != "" {
		same := there.DeepCopy()
		same.Annotations = nil
		maps.DeleteFunc(same.Labels, func(name, _ string) bool { return name != labelApplication && name != labelDomain })
		fields := foreignInSecret(same, there, noted, kept)
		for i := range fields {
			if _, isEntry := secretEntry(fields[i].path); isEntry { // chorister doesn't compare it with anything any more.
				fields[i].is = ""
			}
		}
		if len(fields) > 0 {
			one := alteredSecret(db, there, fields)
			one.By += ". It isn't needed any more, so chorister deletes it"
			if err := r.noteSecret(ctx, db, one); err != nil {
				return err
			}
		} else if known {
			if err := r.saveSecrets(ctx, db); err != nil {
				return err
			}
		}
		return deleteAsSeen(ctx, r.Client, there)
	}
	if !known {
		return nil
	}
	goes, err := isGoing(ctx, r.Client, there.Namespace)
	if err != nil || goes {
		return err
	}
	return r.noteSecret(ctx, db, choristerv1alpha1.AlteredObject{Kind: kindSecret, Name: secretName(db, there), Written: metav1.Now(),
		By: r.whoDeletedSecret(ctx, db, there, before), Fields: []string{allDeleted}})
}

// whoDeletedSecret says who it was that a Secret of db is gone. noted is its entry in status.stackGres, which begins with its UID. If Kubernetes
// deleted it for an owner that somebody wrote there, it says the same as ownersSeen.lost, so that it isn't told twice.
func (r *ChoDatabaseReconciler) whoDeletedSecret(ctx context.Context, db *choristerv1alpha1.ChoDatabase, gone *corev1.Secret, noted string) string {
	uid, _, _ := strings.Cut(noted, ".")
	if uid == "" { // The last one with that name can be another one.
		return nameless
	}
	may := nobody // The login of a consumer is in another namespace.
	if gone.Namespace == db.Namespace {
		may = only(r.Scheme, db)
	}
	if last := deleted.of(ctx, kindSecret, gone.Namespace, gone.Name, uid); last != nil {
		if foreign := foreignOwners(last.meta, may); len(foreign) > 0 {
			return last.whoTrapped(foreign)
		}
	}
	return nameless
}

// noteOtherLogin puts on record that a Secret of somebody else is in the place of the login of a consumer. chorister leaves it alone.
func (r *ChoDatabaseReconciler) noteOtherLogin(ctx context.Context, db *choristerv1alpha1.ChoDatabase, there *corev1.Secret) error {
	if db.Status.StackGres[secretKey(db, there)] == "" {
		return nil // chorister had none there.
	}
	one := choristerv1alpha1.AlteredObject{Kind: kindSecret, Name: secretName(db, there), Written: metav1.Now(), Fields: []string{"metadata.uid"},
		Values: []choristerv1alpha1.AlteredValue{{Field: "metadata.uid", Was: "that of the Secret from chorister", Is: string(there.UID)}},
		By:     authorsOf(there, []changedField{{path: uidPath}}).text(nameless, false) + ". Somebody deleted the one that chorister made, and another one is there. chorister leaves it alone, and this consumer has no login until it is gone"}
	if last := alteredBefore(db, one.Name); last != nil && slices.Contains(last.Values, one.Values[0]) {
		return nil // Nothing new.
	}
	return r.noteSecret(ctx, db, one)
}

// settleDropped lets go of what is said about Secrets that chorister doesn't keep any more.
func (r *ChoDatabaseReconciler) settleDropped(ctx context.Context, db *choristerv1alpha1.ChoDatabase) {
	for _, one := range slices.Clone(db.Status.Altered) {
		if _, kept := db.Status.StackGres[kindSecret+"/"+one.Name]; one.Kind == kindSecret && !kept {
			settleAltered(ctx, r.Client, db, one.Kind, one.Name)
		}
	}
}

// secretOf is a Secret of db as chorister declares it, in the namespace of that or of a consumer.
func (r *ChoDatabaseReconciler) secretOf(db *choristerv1alpha1.ChoDatabase, namespace, name, application, domain string) (*corev1.Secret, error) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{labelApplication: application, labelDomain: domain}}}
	if namespace != db.Namespace {
		return secret, nil
	}
	return secret, controllerutil.SetControllerReference(db, secret, r.Scheme)
}

// readSecret reads a Secret from the API server: the cache can still have the password from before. If there is none, the
// answer has no version.
func (r *ChoDatabaseReconciler) readSecret(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	if err := liveGet(ctx, r.Client, client.ObjectKey{Namespace: namespace, Name: name}, secret); errors.IsNotFound(err) {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}, nil
	} else if err != nil {
		return nil, err
	}
	return secret, nil
}
