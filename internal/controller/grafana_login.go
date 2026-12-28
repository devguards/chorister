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
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// The Secret with the login of Grafana's administrator. Whoever has that sees the metrics of all applications. chorister makes the password and keeps
// no copy, so another one stays and is on record. The rest is put right.

const (
	// loginFact marks in status.audited of the ChoCluster which Secret has the login of Grafana.
	loginFact = "grafanaLogin="
	// loginWrittenFact marks there how chorister left it: the UID, a hash of the names in it, and when chorister claimed it, or isWriting with the
	// version that is on record already. An earlier version of chorister had no such fact, and then only who has another name counts.
	loginWrittenFact = "grafanaLoginWritten="
	// loginImmutable is at its end if somebody made it one that nobody can change, and that is on record.
	loginImmutable = "#immutable"
)

// grafanaLoginChanges wakes for what others do to it. What chorister writes there itself wakes it once more, and changes nothing then.
var grafanaLoginChanges = predicate.And(predicate.Funcs{
	CreateFunc: func(event.CreateEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return e.ObjectOld.GetResourceVersion() != e.ObjectNew.GetResourceVersion()
	},
	GenericFunc: func(event.GenericEvent) bool { return false },
}, predicate.NewPredicateFuncs(func(o client.Object) bool { return o.GetName() == grafanaLoginSecret }))

// declaredGrafanaLogin is that Secret as it should be, with the password that is there.
func declaredGrafanaLogin(namespace string, there *corev1.Secret) *corev1.Secret {
	declared := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: grafanaLoginSecret, Namespace: namespace,
		Labels: map[string]string{clusterLabelManagedBy: "chocluster", clusterLabelComponent: "grafana"}},
		Data: map[string][]byte{"username": []byte("admin"), "password": nil}}
	if there != nil {
		declared.Data["password"] = there.Data["password"]
	}
	return declared
}

// readGrafanaLogin asks the API server and not the cache, which can be behind what chorister itself wrote. It returns nil if there is none.
func readGrafanaLogin(ctx context.Context, c client.Client, namespace string) (*corev1.Secret, error) {
	there, err := (&maker{Client: c}).live(ctx, corev1.SchemeGroupVersion.WithKind(kindSecret), declaredGrafanaLogin(namespace, nil))
	if err != nil || there == nil {
		return nil, err
	}
	return there.(*corev1.Secret), nil
}

// writeGrafanaLogin makes that Secret, or puts right all but its password, and makes a password if there is none.
func writeGrafanaLogin(ctx context.Context, c client.Client, namespace string, there *corev1.Secret) (*corev1.Secret, error) {
	next := declaredGrafanaLogin(namespace, there)
	if there != nil {
		declared := next
		next = there.DeepCopy()
		setMetadata(next, declared)
		if !ptr.Deref(there.Immutable, false) || len(there.Data["password"]) == 0 { // Nobody can change the content of such a one.
			next.Data = declared.Data
		}
	}
	if len(next.Data["password"]) == 0 {
		password, err := generatePassword(24)
		if err != nil {
			return nil, err
		}
		next.Data["password"] = []byte(password)
	}
	var err error
	if there == nil {
		err = c.Create(ctx, next)
	} else if !equality.Semantic.DeepEqual(next, there) {
		err = c.Update(ctx, next)
	}
	if err == nil {
		err = claimSecret(ctx, c, next)
	}
	if err != nil {
		return nil, fmt.Errorf("make the login of Grafana: %w", err)
	}
	return next, nil
}

// ensureGrafanaLogin makes that Secret if checkGrafanaLogin found none, and returns which
// one it is. That gets into the status of the ChoCluster as a hash, so it is nothing of the password. The image's own login is admin/admin.
//
// Grafana reads it only at its start, and has no volume. So an administrator gets a new password by
// deleting the Secret: chorister makes another one and starts Grafana again.
func (r *ChoClusterReconciler) ensureGrafanaLogin(ctx context.Context, namespace string) (string, error) {
	secret, err := readGrafanaLogin(ctx, r.Client, namespace)
	if err == nil && (secret == nil || len(secret.Data["password"]) == 0) {
		secret, err = writeGrafanaLogin(ctx, r.Client, namespace, secret)
	}
	if err != nil {
		return "", err
	}
	return string(secret.UID) + "." + secret.ResourceVersion, nil
}

// changedInGrafanaLogin returns what somebody else did there, by what is on record.
func changedInGrafanaLogin(declared, there *corev1.Secret, noted string) []changedField {
	uid, rest, _ := strings.Cut(noted, ".")
	_, at, _ := strings.Cut(rest, ".")
	at, version, isWritten := strings.Cut(at, "@")
	at, wasFixed := strings.CutSuffix(at, loginImmutable)
	if isWritten && uid == string(there.UID) && version == there.ResourceVersion {
		return nil // chorister saved that, and nothing more.
	}
	isKnown := uid == string(there.UID) && at != "" && at != isWriting
	if isKnown {
		noted = strings.TrimSuffix(noted, loginImmutable)
	} else {
		noted = string(there.UID) + "." + namesInSecret(declared) + "." + isWriting
	}
	var fields []changedField
	for _, field := range foreignInSecret(declared, there, noted, nil) {
		part, name, _ := partOf(field.path)
		if !isKnown && (field.is == nil || lastWriterOf(there, part, name, nil) == "") {
			continue // It can be from chorister.
		}
		if field.path == "immutable" && wasFixed { // chorister can't change that, and it is on record.
			continue
		}
		if _, isBack := field.is.(isChangedBack); isBack {
			field.is, field.wasUnknown = redact.Hidden, true
		} else if part == configData {
			field.was, field.is = hiddenIfThere(field.was), hiddenIfThere(field.is)
		}
		fields = append(fields, field)
	}
	if len(undeclaredOwners(declared, there)) > 0 {
		fields = append(fields, changedOwner(declared, there))
	}
	return inOrder(fields)
}

func hiddenIfThere(value any) any {
	if value == nil {
		return nil
	}
	return redact.Hidden
}

// checkGrafanaLogin puts on record that somebody deleted the login of Grafana or wrote there. That is how an
// administrator gets a new password, and everybody else is locked out by it. ensureGrafanaLogin
// makes the next one. The events are saved for the next deliverAudit.
func (r *ChoClusterReconciler) checkGrafanaLogin(ctx context.Context, cluster *choristerv1alpha1.ChoCluster) error {
	namespace := audit.MonitoringNamespace(cluster)
	if namespace == "" {
		return nil
	}
	there, err := readGrafanaLogin(ctx, r.Client, namespace)
	if err != nil {
		return err
	}
	known, noted := "", ""
	facts := slices.DeleteFunc(slices.Clone(auditedFacts(cluster.Status.Audited)), func(fact string) bool {
		if value, is := strings.CutPrefix(fact, loginFact); is {
			known = value
			return true
		}
		value, is := strings.CutPrefix(fact, loginWrittenFact)
		if is {
			noted = value
		}
		return is
	})
	save := func(written string, events ...audit.Event) error {
		next := *cluster.Status.Audited.DeepCopy()
		next.Facts = slices.Clone(facts)
		if there != nil {
			next.Facts = append(next.Facts, loginFact+string(there.UID), loginWrittenFact+written)
			slices.Sort(next.Facts)
		}
		if len(events) == 0 && slices.Equal(next.Facts, cluster.Status.Audited.Facts) {
			return nil
		}
		return saveChange(ctx, r.Client, cluster, next, calm(cluster, &next.Repeated, func(e audit.Event) audit.Event { return e }, events)...)
	}
	isGone := known != "" && (there == nil || string(there.UID) != known) // The first one is no news.
	if there == nil {
		if !isGone {
			return nil
		}
		return save("", grafanaLoginGone(ctx, cluster, namespace, known, "chorister makes another password and starts Grafana again"))
	}
	declared := declaredGrafanaLogin(namespace, there)
	changed := changedInGrafanaLogin(declared, there, noted)
	isRight := len(changed) == 0 && isAllClaimed(there) && len(there.Data["password"]) > 0
	asLeft := func() string {
		written := string(there.UID) + "." + namesInSecret(declared) + "." + claimedAt(there)
		if ptr.Deref(there.Immutable, false) {
			written += loginImmutable
		}
		return written
	}
	if isRight && !isGone {
		return save(asLeft())
	}
	var events []audit.Event
	look := lookedAt{did: "was changed", fields: changed, last: lastWrite(there)}
	switch {
	case isGone:
		then := "Another one is there already"
		if by, _ := clientsOf(there, changed, look.last, false, nil); by != "" && len(changed) > 0 {
			then += redact.Sprintf(", and who wrote it says to be %s", by)
		}
		events = append(events, grafanaLoginGone(ctx, cluster, namespace, known, then))
	case len(changed) > 0:
		if by := ownerWriter(there, undeclaredOwners(declared, there)); len(changed) == 1 && by != nil {
			look.last = *by
		}
		events = append(events, putRightEvent(cluster, declared, there, corev1.SchemeGroupVersion.WithKind(kindSecret), look, thenOfGrafanaLogin(changed, there)))
	}
	if err := save(string(there.UID)+"."+namesInSecret(declared)+"."+isWriting+"@"+there.ResourceVersion, events...); err != nil {
		return err
	}
	if there, err = writeGrafanaLogin(ctx, r.Client, namespace, there); err != nil {
		return err
	}
	return save(asLeft())
}

// thenOfGrafanaLogin says what becomes of what somebody changed there.
func thenOfGrafanaLogin(changed []changedField, there *corev1.Secret) string {
	var then []string
	isPassword := func(f changedField) bool { return f.path == "data[password]" }
	switch {
	case len(there.Data["password"]) == 0:
		then = append(then, "chorister makes another password and starts Grafana again")
	case slices.ContainsFunc(changed, isPassword):
		then = append(then, "Grafana starts again with the password that is there now. chorister leaves it, because it keeps no copy of its own")
	}
	if ptr.Deref(there.Immutable, false) {
		then = append(then, "It says that nobody can change it, so chorister leaves what it says")
	} else if slices.ContainsFunc(changed, func(f changedField) bool { return !isPassword(f) }) {
		then = append(then, "chorister puts the rest right")
	}
	return redact.Join(then, ". ")
}

// grafanaLoginGone is about the login with this UID.
func grafanaLoginGone(ctx context.Context, cluster *choristerv1alpha1.ChoCluster, namespace, uid, then string) audit.Event {
	last := deleted.of(ctx, kindSecret, namespace, grafanaLoginSecret, uid)
	how, why := last.goneText(nobody)
	details := map[string]string{"namespace": namespace, "changed": redact.Sprintf("Secret %s/%s was deleted. %s", namespace, grafanaLoginSecret, then), "went": how,
		actorUnknownDetail: actorNotSeenReason}
	if len(why.owners) > 0 {
		details["values.Secret."+grafanaLoginSecret] = valuesText([]changedField{{path: ownersPath, is: shownOwners(why.owners)}})
		if by := why.clients(); len(by) > 0 {
			details["client"] = redact.Join(by, "; ")
		}
		if doubt := why.doubt(); doubt != "" {
			details["went"] += ". " + doubt
		}
	}
	return newAuditEvent(cluster, "GrafanaLoginDeleted", auditActorUnknown, auditResultSuccess, details, loginFact+uid)
}
