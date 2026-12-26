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
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/validation"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// ensureLogin writes the Secret that opens the database, and returns it. The
// password that is there stays, also one that somebody chose, unless there is a new one. All else follows from the
// ChoDatabase, so nobody can send a compute to another address with it.
//
// The user and the database in PostgreSQL have the name of the SGCluster. With its "-", it is
// never one that PostgreSQL or StackGres uses itself ("postgres", "pgbouncer_admin", "pg_...").
func (r *ChoDatabaseReconciler) ensureLogin(ctx context.Context, db *choristerv1alpha1.ChoDatabase, secretName, password string) (*corev1.Secret, error) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: db.Namespace}}
	// Not from the cache: that can still have the password from before.
	err := liveGet(ctx, r.Client, client.ObjectKeyFromObject(secret), secret)
	if client.IgnoreNotFound(err) != nil {
		return nil, err
	}
	isNew := errors.IsNotFound(err)
	before := secret.DeepCopy()

	password = cmp.Or(password, string(secret.Data["password"]))
	if !usablePassword.MatchString(password) {
		if password, err = generatePassword(24); err != nil {
			return nil, fmt.Errorf("generating password: %w", err)
		}
	}
	setLogin(secret, sgClusterName(db), db.Namespace, sgClusterName(db), password)
	if secret.Labels == nil {
		secret.Labels = map[string]string{}
	}
	maps.Copy(secret.Labels, map[string]string{labelApplication: db.Spec.Application, labelDomain: db.Spec.Domain})
	if err := controllerutil.SetControllerReference(db, secret, r.Scheme); err != nil {
		return nil, err
	}
	if isNew {
		return secret, r.Create(ctx, secret)
	}
	if equality.Semantic.DeepEqual(before, secret) {
		return secret, nil
	}
	return secret, r.Update(ctx, secret)
}

// setLogin writes into secret what opens the database called name in namespace.
func setLogin(secret *corev1.Secret, name, namespace, user, password string) {
	host := fmt.Sprintf("%s.%s.svc", name, namespace)
	const port = "5432"
	uri := url.URL{Scheme: "postgresql", User: url.UserPassword(user, password), Host: host + ":" + port, Path: "/" + name}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	for key, value := range map[string]string{
		"host": host, "port": port, "database": name, "username": user, "password": password, "uri": uri.String(),
	} {
		secret.Data[key] = []byte(value)
	}
}

// loginSecret is the name of the Secret with the login of the owner.
func loginSecret(db *choristerv1alpha1.ChoDatabase) string {
	return fmt.Sprintf("%s--database--%s-credentials", db.Spec.Domain, db.Name)
}

// usablePassword is what every client sends the same way: visible ASCII.
var usablePassword = regexp.MustCompile(`^[!-~]{1,128}$`)

// ensureSGScript tells StackGres to make the user and the database. It runs the SQL as
// superuser, in the pod, and again when it changes.
//
// The SQL is in the SGScript itself. From a Secret, it would be whatever somebody writes there
// between chorister and StackGres. So the SGScript has no password, only what PostgreSQL keeps
// to check one.
//
// It returns since when that is the password. This is on the SGScript, because only there it
// can't differ from the password, whoever changed that and whenever chorister stopped.
//
// logins are those of other domains. Their script comes last, so one that fails keeps nobody else out.
func (r *ChoDatabaseReconciler) ensureSGScript(ctx context.Context, db *choristerv1alpha1.ChoDatabase, password string, logins []*consumerLogin) (changed string, err error) {
	// The salt follows from the password, so that the text is the same at each round.
	verifierOf := func(password, user string) (string, error) {
		salt := hmac.New(sha256.New, []byte(password))
		salt.Write([]byte(string(db.UID) + user))
		return scramVerifier(password, salt.Sum(nil)[:16])
	}
	verifier, err := verifierOf(password, "")
	if err != nil {
		return "", err
	}
	scripts, err := loginScripts(sgClusterName(db), verifier)
	if err != nil {
		return "", err
	}
	verifiers := make([]string, len(logins))
	for i, login := range logins {
		if verifiers[i], err = verifierOf(login.password, login.status.User); err != nil {
			return "", err
		}
	}
	consumers, err := consumersScript(sgClusterName(db), logins, verifiers)
	if err != nil {
		return "", err
	}
	scripts = append(scripts, map[string]any{"name": consumersEntry, "retryOnError": true, "script": consumers})
	script := ofStackGres(db, sgScriptGVK, map[string]any{
		"managedVersions": true, "continueOnError": false, "scripts": scripts,
	})
	changed = time.Now().UTC().Format(time.RFC3339)
	script.SetAnnotations(map[string]string{passwordChangedAnnotation: changed})
	return changed, r.ensureMade(ctx, db, script, func(there, own *unstructured.Unstructured) {
		keepIDs(there, own)
		before, _, _ := unstructured.NestedSlice(there.Object, "spec", "scripts")
		since := there.GetAnnotations()[passwordChangedAnnotation]
		if since != "" && slices.ContainsFunc(before, func(entry any) bool { return strings.Contains(fmt.Sprint(entry), verifier) }) {
			changed = since
			own.SetAnnotations(map[string]string{passwordChangedAnnotation: changed})
		}
	})
}

// How a Secret of a database says when its password changed. The programs that have it start again
// only when the new one works, see ChoComputeReconciler.passwordTimes. No hash of the password is needed for
// that: whoever reads one could try passwords against it.
const (
	// passwordChangedAnnotation is the time of the password in the Secret. It is on the SGScript too.
	passwordChangedAnnotation = "chorister.dev/password-changed"
	// passwordWorksAnnotation is the time of the password that opens the database.
	passwordWorksAnnotation = "chorister.dev/password-works"
	// passwordAskedByAnnotation is who asked for the password in the Secret, with a seal, until the audit log has that it works.
	passwordAskedByAnnotation = "chorister.dev/password-asked-by"
	// passwordCheck is how often chorister looks whether a new password works. Until the programs
	// start again after that, the database refuses their new connections.
	passwordCheck = 2 * time.Second
)

func passwordAskerParts(secret *corev1.Secret, changed, who string) vouch.Parts {
	return vouch.Parts{{"asked for a password", secret.Namespace, secret.Name, changed, who}}
}

// notePasswordAsker notes on the Secret who asked for the password that is from changed.
func notePasswordAsker(secret *corev1.Secret, changed, who string) {
	metav1.SetMetaDataAnnotation(&secret.ObjectMeta, passwordAskedByAnnotation, who+" "+vouch.Seal(passwordAskerParts(secret, changed, who)))
}

// passwordAsker returns who asked for the password in the Secret, or "" if nobody did. If chorister didn't write
// that name, it is "unknown", and claimed has what is there.
func passwordAsker(secret *corev1.Secret) (who, claimed string) {
	note := secret.Annotations[passwordAskedByAnnotation]
	if note == "" {
		return "", ""
	}
	if at := strings.LastIndex(note, " "); at >= 0 && vouch.Good(note[at+1:], passwordAskerParts(secret, secret.Annotations[passwordChangedAnnotation], note[:at])) {
		return note[:at], ""
	}
	return auditActorUnknown, note
}

// notePassword says on the Secret when its password changed, who asked for that, and if it works already.
func (r *ChoDatabaseReconciler) notePassword(ctx context.Context, secret *corev1.Secret, changed, askedBy string, works bool) error {
	before := secret.DeepCopy()
	if askedBy != "" {
		notePasswordAsker(secret, changed, askedBy)
	} else if secret.Annotations[passwordChangedAnnotation] != changed {
		delete(secret.Annotations, passwordAskedByAnnotation) // Nobody asked for this one.
	}
	metav1.SetMetaDataAnnotation(&secret.ObjectMeta, passwordChangedAnnotation, changed)
	if works {
		metav1.SetMetaDataAnnotation(&secret.ObjectMeta, passwordWorksAnnotation, changed)
	}
	if maps.Equal(before.Annotations, secret.Annotations) {
		return nil
	}
	return r.Patch(ctx, secret, client.MergeFrom(before))
}

// recordPassword writes to the audit log that a password somebody asked for opens the database. The
// programs don't wait for that: until they start again, the database refuses them.
func (r *ChoDatabaseReconciler) recordPassword(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret, name string) error {
	askedBy, claimed := passwordAsker(secret)
	if askedBy == "" || app == nil {
		return nil
	}
	changed := secret.Annotations[passwordChangedAnnotation]
	details := map[string]string{databaseDetail: name, "requestedBy": askedBy, "changedAt": changed}
	if claimed != "" {
		details[claimedDetail] = claimed
	}
	event := newAuditEvent(app, "DatabasePasswordWorks", auditActorController, auditResultSuccess, details, string(db.UID), changed, name)
	event.Domain = db.Spec.Domain
	if err := writeAudit(ctx, r.Client, r.AuditLogger, app, event); err != nil {
		return err
	}
	before := secret.DeepCopy()
	delete(secret.Annotations, passwordAskedByAnnotation)
	return r.Patch(ctx, secret, client.MergeFrom(before))
}

// passwordWaits tells whether a database that ran doesn't take its new password yet.
func passwordWaits(secret *corev1.Secret) bool {
	works := secret.Annotations[passwordWorksAnnotation]
	return works != "" && works != secret.Annotations[passwordChangedAnnotation]
}

// newPasswordComes is what a database says after passwordWaits, while StackGres is on time.
const newPasswordComes = "Its new password works within about a minute. Until then the one before opens it"

// getsPassword begins what a database says while a request for a new password waits.
const getsPassword = "It gets the new password that somebody asked for "

// passwordAsked tells whether somebody asked for a new password of db, a database in production, and
// whether it gets one now. by is who that was, and waits says why not yet. name is the loginName.
func (r *ChoDatabaseReconciler) passwordAsked(ctx context.Context, db *choristerv1alpha1.ChoDatabase, name string) (app *choristerv1alpha1.ChoApplication, by, waits string, err error) {
	asked := func(app *choristerv1alpha1.ChoApplication) bool {
		return slices.Contains(choristerv1alpha1.DatabaseNames(app.Annotations[choristerv1alpha1.NewPasswordAnnotation]), name)
	}
	plan, err := r.planOf(ctx, db)
	if err != nil || plan.app == nil || !asked(plan.app) {
		return nil, "", "", err
	}
	app = &choristerv1alpha1.ChoApplication{} // Not from the cache, or it could get two.
	if err := liveGet(ctx, r.Client, client.ObjectKeyFromObject(plan.app), app); err != nil || !asked(app) {
		return nil, "", "", client.IgnoreNotFound(err)
	}
	notes := edits.Of(app)
	at := slices.IndexFunc(notes, func(e edits.Edit) bool { return e.What == edits.NewPassword+name })
	switch {
	case at < 0:
		return nil, "", getsPassword + "only when chorister knows who that was: take its name out of the annotation " + choristerv1alpha1.NewPasswordAnnotation + " and write it again", nil
	case app.Status.Audited == nil || notes[at].Seq > app.Status.Audited.Edits:
		return nil, "", getsPassword + "when that is in the audit log", nil
	case !db.Status.Ready:
		return nil, "", getsPassword + "when it runs", nil
	case slices.ContainsFunc(db.Status.Conditions, func(c metav1.Condition) bool { return c.Type == conditionApplied && c.Reason == reasonNewPassword }):
		return nil, "", getsPassword + "when the one that is on its way works", nil
	}
	return app, notes[at].User, "", nil
}

// passwordMade takes the login called made out of the annotation that asks for a new password.
func (r *ChoDatabaseReconciler) passwordMade(ctx context.Context, app *choristerv1alpha1.ChoApplication, made string) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := liveGet(ctx, r.Client, client.ObjectKeyFromObject(app), app); err != nil {
			return client.IgnoreNotFound(err)
		}
		before := app.DeepCopy()
		names := slices.DeleteFunc(choristerv1alpha1.DatabaseNames(app.Annotations[choristerv1alpha1.NewPasswordAnnotation]),
			func(name string) bool { return name == made })
		metav1.SetMetaDataAnnotation(&app.ObjectMeta, choristerv1alpha1.NewPasswordAnnotation, strings.Join(names, ","))
		if len(names) == 0 {
			delete(app.Annotations, choristerv1alpha1.NewPasswordAnnotation)
		}
		return r.Patch(ctx, app, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
	})
}

// endPasswordRequest writes to the audit log that nothing came of a new password that somebody asked for, because the
// database was archived or deleted before that, and forgets the request. Otherwise the log would only have who asked. It
// returns false if the log doesn't have that yet.
func (r *ChoDatabaseReconciler) endPasswordRequest(ctx context.Context, db *choristerv1alpha1.ChoDatabase, what string) (done bool, err error) {
	plan, err := r.planOf(ctx, db)
	if err != nil || plan.app == nil || !plan.app.DeletionTimestamp.IsZero() {
		return true, err
	}
	name := db.Spec.Domain + "/" + db.Name
	end := func(login, askedBy, claimed, before string, id ...string) error {
		details := map[string]string{databaseDetail: login, "requestedBy": askedBy, "reason": "The database was " + what + " before " + before}
		if claimed != "" {
			details[claimedDetail] = claimed
		}
		event := newAuditEvent(plan.app, "DatabasePasswordRequestEnded", auditActorController, auditResultFailure, details, append(id, string(db.UID))...)
		event.Domain = db.Spec.Domain
		return writeAudit(ctx, r.Client, r.AuditLogger, plan.app, event)
	}

	secret := &corev1.Secret{}
	// The note goes when the password works. In an old one from the cache it would still be there.
	if err := liveGet(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: loginSecret(db)}, secret); client.IgnoreNotFound(err) != nil {
		return false, err
	}
	if askedBy, claimed := passwordAsker(secret); askedBy != "" {
		if err := end(name, askedBy, claimed, "chorister saw that the new password opens it", secret.Annotations[passwordChangedAnnotation]); err != nil {
			return false, err
		}
		before := secret.DeepCopy()
		delete(secret.Annotations, passwordAskedByAnnotation)
		if err := r.Patch(ctx, secret, client.MergeFrom(before)); err != nil {
			return false, err
		}
	}

	app := &choristerv1alpha1.ChoApplication{}
	if err := liveGet(ctx, r.Client, client.ObjectKeyFromObject(plan.app), app); err != nil {
		return true, client.IgnoreNotFound(err)
	}
	notes := edits.Of(app)
	for _, login := range choristerv1alpha1.DatabaseNames(app.Annotations[choristerv1alpha1.NewPasswordAnnotation]) {
		if login != name && !strings.HasPrefix(login, name+"/") { // The owner's, or that of a consumer.
			continue
		}
		asked := edits.Edit{User: auditActorUnknown}
		if at := slices.IndexFunc(notes, func(e edits.Edit) bool { return e.What == edits.NewPassword+login }); at >= 0 {
			asked = notes[at]
		}
		if app.Status.Audited == nil || asked.Seq > app.Status.Audited.Edits {
			return false, nil
		}
		if err := end(login, asked.User, "", "it got a new password", strconv.FormatInt(asked.Seq, 10)); err != nil {
			return false, err
		}
		if err := r.passwordMade(ctx, app, login); err != nil {
			return false, err
		}
	}
	return true, nil
}

// loginScripts returns the entries of an SGScript that make the user and the database called
// name. These are two, because the second one uses connections of its own, which see only a
// user that is committed: PostgreSQL makes no database in a transaction.
//
// The user may do everything in the database, but doesn't own it: an owner can set its
// search_path, and the pooler of StackGres logs in there as a superuser to look up passwords.
// It then ran a function of the user (tried).
func loginScripts(name, verifier string) ([]any, error) {
	// The name is part of SQL that a superuser runs.
	if err := validation.ValidateDatabaseName(name); err != nil {
		return nil, err
	}
	entry := func(what, sql string) any {
		return map[string]any{"name": what, "retryOnError": true, "script": sql}
	}
	return []any{
		entry("user", fmt.Sprintf(`DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%[1]s') THEN CREATE ROLE "%[1]s"; END IF;
  ALTER ROLE "%[1]s" LOGIN PASSWORD '%[2]s';
END $$;
`, name, verifier)),
		entry("database", fmt.Sprintf(`DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_database WHERE datname = '%[1]s') THEN
    PERFORM dblink_exec('dbname=postgres', 'CREATE DATABASE "%[1]s"');
  END IF;
  GRANT ALL ON DATABASE "%[1]s" TO "%[1]s";
  PERFORM dblink_exec('dbname=%[1]s', 'GRANT ALL ON SCHEMA public TO "%[1]s"');
END $$;
`, name)),
	}, nil
}

// scramVerifier is what PostgreSQL stores for a password (RFC 5802). Whoever reads it can't log
// in with it.
func scramVerifier(password string, salt []byte) (string, error) {
	const iterations = 4096 // As PostgreSQL does. chorister's own passwords have 142 random bits.
	mac := func(key []byte, message string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(message))
		return h.Sum(nil)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", fmt.Errorf("prepare the password for PostgreSQL: %w", err)
	}
	stored := sha256.Sum256(mac(key, "Client Key"))
	text := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, text(salt), text(stored[:]), text(mac(key, "Server Key"))), nil
}

// keepIDs takes the numbers that StackGres gave the scripts over from there into own.
// Everything else in the list is what chorister wrote, or goes. A script that changes gets the next
// version. StackGres does that too, but only a moment later, and until then loginProblem
// would think that it ran.
func keepIDs(there, own *unstructured.Unstructured) {
	scripts, _, _ := unstructured.NestedSlice(there.Object, "spec", "scripts")
	mine, _, _ := unstructured.NestedFieldNoCopy(own.Object, "spec", "scripts")
	for _, entry := range mine.([]any) {
		entry := entry.(map[string]any)
		for _, old := range scripts {
			if old, ok := old.(map[string]any); ok && old["name"] == entry["name"] {
				for _, key := range []string{"id", "version"} {
					if value, ok := old[key]; ok {
						entry[key] = value
					}
				}
				if version, _ := old["version"].(int64); old["script"] != entry["script"] {
					entry["version"] = version + 1
				}
			}
		}
	}
}

// keepOtherScripts puts the scripts that an SGCluster runs already into own. StackGres adds one
// of its own in front, and numbers them.
func keepOtherScripts(there, own *unstructured.Unstructured) {
	scripts, _, _ := unstructured.NestedSlice(there.Object, "spec", "managedSql", "scripts")
	for _, entry := range scripts {
		if entry, ok := entry.(map[string]any); ok && entry["sgScript"] == own.GetName() {
			_ = unstructured.SetNestedSlice(own.Object, scripts, "spec", "managedSql", "scripts")
			return
		}
	}
	mine, _, _ := unstructured.NestedSlice(own.Object, "spec", "managedSql", "scripts")
	_ = unstructured.SetNestedSlice(own.Object, append(scripts, mine...), "spec", "managedSql", "scripts")
}
