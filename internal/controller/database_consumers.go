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
	stderrors "errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Another domain that uses a database gets a user of its own there. The owner's could do everything and
// would go on working after the way is closed. The ChoDatabase says in status.consumers who has one.

// loginOfAnnotation is on the Secret with the login of a consumer, and names the database as
// "namespace/name". An owner can't be in another namespace, so chorister deletes the Secret itself.
const loginOfAnnotation = "chorister.dev/login-of"

// The events about the login of a consumer.
const (
	actionLoginMade    = "DatabaseLoginMade"
	actionLoginChanged = "DatabaseLoginChanged"
	actionLoginGone    = "DatabaseLoginGone"
)

// consumerLogin is the login that a consumer has, or gets in this round.
type consumerLogin struct {
	status   choristerv1alpha1.DatabaseConsumer
	secret   *corev1.Secret
	password string
	// asked is the application if somebody asked there for a new password, and askedBy is who.
	asked   *choristerv1alpha1.ChoApplication
	askedBy string
}

// closeLogins finds out who has a way to db now, and writes that into its status. It deletes the Secret of
// each consumer whose way is gone, before anything that could hold up the rest. app is nil for a
// database in a sandbox, which nobody else uses.
func (r *ChoDatabaseReconciler) closeLogins(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase) (open []compiler.Login, err error) {
	if app != nil && db.DeletionTimestamp.IsZero() { // LoginsOf knows of no way to an archived one.
		owners, err := ownership.ListOwners(ctx, r.Client)
		if err != nil {
			return nil, err
		}
		others, err := neighboursOf(ctx, r.Client, app)
		if err != nil {
			return nil, err
		}
		databases, err := compiler.ReadDatabases(ctx, r.Client) // Everywhere: a way can name programs of the consumer.
		if err != nil {
			return nil, err
		}
		open = compiler.LoginsOf(opening.InForce(app), others, owners, databases, compiler.DomainOf(db), db.Name)
	}
	before := db.DeepCopy()
	have := map[string]bool{}
	for i := range db.Status.Consumers {
		one := &db.Status.Consumers[i]
		have[one.User] = true
		at := slices.IndexFunc(open, func(l compiler.Login) bool { return l.User() == one.User })
		if at >= 0 && one.Gone {
			have[one.User] = false // It gets another one when the audit log has the end of this one.
			continue
		}
		if at < 0 {
			if err := r.deleteLogin(ctx, db, one); err != nil {
				return nil, err
			}
			one.Gone, one.Works, one.Admitted = true, false, false
		}
	}
	for _, l := range open {
		if _, ok := have[l.User()]; !ok {
			db.Status.Consumers = append(db.Status.Consumers, choristerv1alpha1.DatabaseConsumer{Application: l.Application, Domain: l.Domain,
				User: l.User(), Access: l.Access, Since: metav1.Now().Rfc3339Copy()})
		}
	}
	if equality.Semantic.DeepEqual(before.Status.Consumers, db.Status.Consumers) {
		return open, nil
	}
	return open, r.Status().Patch(ctx, db, client.MergeFrom(before))
}

// deleteLogin deletes the Secret of a consumer. Its namespace may be gone, or belong to somebody else by now.
func (r *ChoDatabaseReconciler) deleteLogin(ctx context.Context, db *choristerv1alpha1.ChoDatabase, one *choristerv1alpha1.DatabaseConsumer) error {
	secret, err := consumerSecret(ctx, r.Client, db, one)
	if err != nil || secret.ResourceVersion != "" && !isLoginTo(db, secret) {
		return err
	}
	return r.dropSecret(ctx, db, secret)
}

// isLoginTo says whether chorister made this Secret for a consumer of db. It says so itself, but whoever may write there can take that off.
func isLoginTo(db *choristerv1alpha1.ChoDatabase, secret *corev1.Secret) bool {
	return secret.Annotations[loginOfAnnotation] == db.Namespace+"/"+db.Name || isSameSecret(db, secret)
}

// consumerSecret reads the Secret of a consumer. Without one it has only its name.
func consumerSecret(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase, one *choristerv1alpha1.DatabaseConsumer) (*corev1.Secret, error) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: one.Application + "-" + one.Domain, Name: compiler.LoginSecretName(one.Domain, db.Namespace, db.Name)}}
	return secret, client.IgnoreNotFound(liveGet(ctx, c, client.ObjectKeyFromObject(secret), secret))
}

// loginsNow returns the logins that PostgreSQL shall know, for ensureSGScript. A new one, or one that may write
// from now on, comes in only when the audit log has it. problem says what is missing because of that; the owner of the
// database and the others don't wait for it.
func (r *ChoDatabaseReconciler) loginsNow(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, open []compiler.Login) (logins []*consumerLogin, waits string, problem error) {
	for _, one := range db.Status.Consumers {
		if one.Gone {
			continue
		}
		login := &consumerLogin{status: one}
		err := func() (err error) {
			if login.secret, err = consumerSecret(ctx, r.Client, db, &one); err != nil {
				return err
			}
			if login.secret.ResourceVersion != "" && !isLoginTo(db, login.secret) {
				if err := r.noteOtherLogin(ctx, db, login.secret); err != nil {
					return err
				}
				return fmt.Errorf("secret %s in %s isn't the login to this database", login.secret.Name, login.secret.Namespace)
			}
			if one.Secret == "" {
				if err := r.recordLogin(ctx, app, db, &one, actionLoginMade); err != nil {
					return err
				}
			}
			login.password = string(login.secret.Data["password"])
			if at := slices.IndexFunc(open, func(l compiler.Login) bool { return l.User() == one.User }); at >= 0 && one.Access != open[at].Access {
				one.Access, one.Since = open[at].Access, metav1.Now().Rfc3339Copy()
				if one.Access == choristerv1alpha1.AccessRead { // Writing ends at once. The status keeps it until that is on record.
					login.status = one
				}
				if err := r.recordLogin(ctx, app, db, &one, actionLoginChanged); err != nil {
					return err
				}
				login.status = one
			}
			var wait string
			if login.asked, login.askedBy, wait, err = r.passwordAsked(ctx, db, loginName(db, one.User)); err != nil {
				return err
			}
			if wait != "" {
				waits = "For " + redact.Item(one.User) + ": " + wait
			}
			if login.asked != nil || !usablePassword.MatchString(login.password) {
				login.password, err = generatePassword(24)
			}
			return err
		}()
		if err != nil {
			problem = stderrors.Join(problem, redact.Errorf("the login of %s: %w", one.User, err))
			if login.password == "" { // One that PostgreSQL knows already goes on as before.
				continue
			}
		}
		logins = append(logins, login)
	}
	return logins, waits, problem
}

// writeLogins gives the consumers their Secrets, after StackGres took the users. works says that
// PostgreSQL knows them.
func (r *ChoDatabaseReconciler) writeLogins(ctx context.Context, db *choristerv1alpha1.ChoDatabase, logins []*consumerLogin) error {
	for _, login := range logins {
		there := login.secret
		secret, err := r.secretOf(db, there.Namespace, there.Name, login.status.Application, login.status.Domain)
		if err != nil {
			return err
		}
		secret.Annotations = map[string]string{loginOfAnnotation: db.Namespace + "/" + db.Name}
		if string(there.Data["password"]) != login.password {
			changed := time.Now().UTC().Format(time.RFC3339)
			secret.Annotations[passwordChangedAnnotation] = changed
			if login.askedBy != "" {
				notePasswordAsker(secret, changed, login.askedBy)
			}
		}
		setLogin(secret, sgClusterName(db), db.Namespace, login.status.User, login.password)
		login.secret, err = r.putSecret(ctx, db, secret, there, false)
		if err != nil {
			return redact.Errorf("write the login of %s: %w", login.status.User, err)
		}
		if login.asked != nil {
			if err := r.passwordMade(ctx, login.asked, loginName(db, login.status.User)); err != nil {
				return err
			}
		}
	}
	return nil
}

// settleLogins writes down what PostgreSQL did, into the status of db, which the caller saves: whose login
// works, and who has none any more. pending says that something is still to come.
func (r *ChoDatabaseReconciler) settleLogins(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, logins []*consumerLogin, done bool) (pending bool, err error) {
	stay := make([]choristerv1alpha1.DatabaseConsumer, 0, len(db.Status.Consumers))
	for _, one := range db.Status.Consumers {
		at := slices.IndexFunc(logins, func(l *consumerLogin) bool { return l.status.User == one.User })
		switch {
		case one.Gone && done:
			if one.DroppedAt == nil { // The audit log can take the event much later.
				now := metav1.Now().Rfc3339Copy()
				one.DroppedAt = &now
			}
			if failed := r.recordLogin(ctx, app, db, &one, actionLoginGone); failed != nil {
				err = stderrors.Join(err, failed)
				break
			}
			continue
		case !one.Gone && at >= 0:
			login := logins[at]
			one.Access, one.Since = login.status.Access, login.status.Since
			if one.Secret, one.Works = login.secret.Name, done; !done {
				break
			}
			one.Admitted = true
			if failed := r.notePassword(ctx, db, login.secret, "", "", true); failed != nil {
				err = stderrors.Join(err, failed)
			} else if failed := r.recordPassword(ctx, app, db, login.secret, loginName(db, one.User)); failed != nil {
				err = stderrors.Join(err, failed)
			}
		}
		pending = pending || one.Gone || !one.Works
		stay = append(stay, one)
	}
	db.Status.Consumers = stay
	return pending, err
}

// endGoneLogins takes those users out of a database whose way is gone, while it is left as it is in all
// else. A login that ends doesn't wait for a disk that is encrypted. The others stay as they are.
func (r *ChoDatabaseReconciler) endGoneLogins(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase) error {
	var stay []*consumerLogin
	gone := false
	for _, one := range db.Status.Consumers {
		gone = gone || one.Gone
		if one.Gone || one.Secret == "" { // Without a Secret, PostgreSQL doesn't know it yet.
			continue
		}
		secret, err := consumerSecret(ctx, r.Client, db, &one)
		if err != nil {
			return err
		}
		if password := string(secret.Data["password"]); usablePassword.MatchString(password) {
			stay = append(stay, &consumerLogin{status: one, secret: secret, password: password})
		}
	}
	if !gone {
		return nil
	}
	return r.endLogins(ctx, app, db, stay, false)
}

// endLogins takes the users of all consumers but stay out of a database that is archived, being deleted
// or left as it is. Their Secrets are gone by then, see closeLogins. stopped says that the database itself is gone.
func (r *ChoDatabaseReconciler) endLogins(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, stay []*consumerLogin, stopped bool) error {
	if len(db.Status.Consumers) == 0 {
		return nil
	}
	if !stopped {
		secret := &corev1.Secret{}
		if err := liveGet(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: loginSecret(db)}, secret); err != nil {
			return err
		}
		if _, err := r.ensureSGScript(ctx, db, string(secret.Data["password"]), stay); err != nil {
			return err
		}
		var err error
		if stopped, err = r.serverGone(ctx, db); err != nil {
			return err
		} else if !stopped {
			problem, err := consumersProblem(ctx, r.Client, db)
			if err != nil {
				return err
			}
			stopped = problem == ""
		}
	}
	before := db.DeepCopy()
	_, err := r.settleLogins(ctx, app, db, stay, stopped)
	return stderrors.Join(err, r.Status().Patch(ctx, db, client.MergeFrom(before)))
}

// serverGone says whether nothing is left that anybody could log in to: no SGCluster, and no pod that runs on after that.
func (r *ChoDatabaseReconciler) serverGone(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (bool, error) {
	if cluster, err := clusterNow(ctx, r.Client, client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}); cluster != nil || err != nil {
		return false, err
	}
	_, runs, _, err := hasOldSize(ctx, r.Client, db)
	return !runs, err
}

// recordLogin writes to the audit log that a consumer gets a login, another access, or has none any more:
// with the promotion that put the database there and who asked for that, and the generation of both
// applications. Whoever edited those is in their own events.
func (r *ChoDatabaseReconciler) recordLogin(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, one *choristerv1alpha1.DatabaseConsumer, action string) error {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil {
		return err
	}
	if app == nil { // Its domain was taken out of the application, which is still there: see loginsLeft.
		var err error
		if app, _, err = promotedInto(ctx, r.Client, ns); err != nil || app == nil {
			return err
		}
	}
	details := map[string]string{databaseDetail: db.Spec.Domain + "/" + db.Name, "consumer": one.Application + "/" + one.Domain, "user": one.User,
		"access": one.Access, "since": one.Since.UTC().Format(time.RFC3339), "generation": fmt.Sprint(app.Generation)}
	if one.DroppedAt != nil {
		details["droppedAt"] = one.DroppedAt.UTC().Format(time.RFC3339)
	}
	if _, record, err := recordOf(ctx, r.Client, ns, db); err != nil {
		return err
	} else if record != nil && record.Request != "" {
		details["promotion"] = record.Request
		request := &choristerv1alpha1.ChoPromotionRequest{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: app.Namespace, Name: record.Request}, request); client.IgnoreNotFound(err) != nil {
			return err
		} else if err == nil {
			details["promotedBy"] = approval.Requester(request)
		}
	}
	if one.Application != app.Name {
		consumer := &choristerv1alpha1.ChoApplication{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: app.Namespace, Name: one.Application}, consumer); client.IgnoreNotFound(err) != nil {
			return err
		} else if errors.IsNotFound(err) {
			details["consumerGeneration"] = "none: the application is gone"
		} else {
			details["consumerGeneration"] = fmt.Sprint(consumer.Generation)
		}
	}
	id := []string{string(db.UID), one.User, details["since"]}
	if action == actionLoginChanged { // That time is another one at a retry.
		id = []string{string(db.UID), one.User, one.Access, details["generation"]}
	}
	event := newAuditEvent(app, action, auditActorController, auditResultSuccess, details, id...)
	event.Domain = db.Spec.Domain
	return writeAudit(ctx, r.Client, r.AuditLogger, app, event)
}

// loginName is how somebody asks for a new password of a login, see NewPasswordAnnotation. The owner's
// has no user.
func loginName(db *choristerv1alpha1.ChoDatabase, user string) string {
	return strings.TrimSuffix(db.Spec.Domain+"/"+db.Name+"/"+user, "/")
}

// consumersProblem says why PostgreSQL doesn't have the users of the consumers as in the SGScript.
func consumersProblem(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase) (string, error) {
	cluster, script, err := scriptStates(ctx, c, db)
	if err != nil {
		return "", err
	}
	return loginProblem(sgClusterName(db), cluster, script, true), nil
}

// consumerUser is what can be the name of a consumer's user. It is part of SQL that a superuser runs.
var consumerUser = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9-]*$`)

// consumersEntry is the name of the script that makes the users of the consumers.
const consumersEntry = "consumers"

// consumersScript returns the SQL that lets exactly these consumers log in to the database called name.
// verifiers has what PostgreSQL stores of their passwords.
//
// A script that isn't there any more undoes nothing, and a backup can bring old users back. So this one
// goes through all users with the comment that it writes itself. It takes the login of the others,
// ends their connections (the pooler keeps some open) and drops them. Each step has a connection of its own,
// so that the next one sees it done.
//
// They read what the owner made and what it will make. That isn't the role pg_read_all_data: it reads
// the passwords of all users too (pg_authid). Everybody may make temporary tables and large objects in PostgreSQL,
// in each database that takes connections (template1 is one), which would fill the volume. Here only the owner may.
func consumersScript(name string, logins []*consumerLogin, verifiers []string) (string, error) {
	var names, stored, writes []string
	for i, login := range logins {
		user := login.status.User
		if !consumerUser.MatchString(user) || len(user) > 63 {
			return "", redact.Errorf("%q can't be the name of a user", user)
		}
		names = append(names, "'"+user+"'")
		stored = append(stored, "'"+verifiers[i]+"'")
		writes = append(writes, fmt.Sprint(login.status.Access == choristerv1alpha1.AccessWrite))
	}
	return strings.NewReplacer("@db@", name,
		"@names@", "ARRAY["+strings.Join(names, ", ")+"]::text[]",
		"@verifiers@", "ARRAY["+strings.Join(stored, ", ")+"]::text[]",
		"@writes@", "ARRAY["+strings.Join(writes, ", ")+"]::bool[]").Replace(consumersSQL), nil
}

const consumersSQL = `DO $consumers$
DECLARE
  gone text; db text; consumer record; rights text;
BEGIN
  FOR gone IN SELECT rolname FROM pg_roles WHERE shobj_description(oid, 'pg_authid') = 'chorister: login of a consumer' AND rolname <> ALL (@names@) LOOP
    PERFORM dblink_exec('dbname=postgres', format('ALTER ROLE %I NOLOGIN', gone));
    PERFORM pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = gone;
    FOR db IN SELECT datname FROM pg_database WHERE datallowconn LOOP
      PERFORM dblink_exec(format('dbname=%L', db), format('DROP OWNED BY %I', gone));
    END LOOP;
    PERFORM dblink_exec('dbname=postgres', format('DROP ROLE %I', gone));
  END LOOP;
  IF cardinality(@names@) = 0 THEN RETURN; END IF;
  FOR db IN SELECT datname FROM pg_database WHERE datallowconn LOOP
    PERFORM dblink_exec(format('dbname=%L', db), format($all$
REVOKE TEMPORARY ON DATABASE %1$I FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION pg_catalog.lo_creat(int), pg_catalog.lo_create(oid), pg_catalog.lo_from_bytea(oid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pg_catalog.lo_creat(int), pg_catalog.lo_create(oid), pg_catalog.lo_from_bytea(oid, bytea) TO "@db@"$all$, db));
  END LOOP;
  FOR consumer IN SELECT * FROM unnest(@names@, @verifiers@, @writes@) AS c(name, verifier, writes) LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = consumer.name) THEN
      PERFORM dblink_exec('dbname=postgres', format('CREATE ROLE %1$I; COMMENT ON ROLE %1$I IS %2$L', consumer.name, 'chorister: login of a consumer'));
    END IF;
    PERFORM dblink_exec('dbname=postgres', format('ALTER ROLE %I LOGIN PASSWORD %L', consumer.name, consumer.verifier));
    rights := CASE WHEN consumer.writes THEN 'SELECT, INSERT, UPDATE, DELETE' ELSE 'SELECT' END;
    PERFORM dblink_exec('dbname=@db@', format($rights$
SET search_path = pg_catalog;
DROP OWNED BY %1$I;
DO $each$
DECLARE this text;
BEGIN
  FOR this IN SELECT oid::regnamespace FROM pg_namespace WHERE nspname = 'public' OR nspowner = '"@db@"'::regrole LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %%s TO %1$I', this);
  END LOOP;
  FOR this IN SELECT oid::regclass FROM pg_class WHERE relowner = '"@db@"'::regrole AND relkind IN ('r', 'p', 'v', 'm', 'f') LOOP
    EXECUTE format('GRANT %2$s ON %%s TO %1$I', this);
  END LOOP;
  FOR this IN SELECT oid::regclass FROM pg_class WHERE %3$L AND relowner = '"@db@"'::regrole AND relkind = 'S' LOOP
    EXECUTE format('GRANT USAGE ON SEQUENCE %%s TO %1$I', this);
  END LOOP;
END $each$;
ALTER DEFAULT PRIVILEGES FOR ROLE "@db@" GRANT USAGE ON SCHEMAS TO %1$I;
ALTER DEFAULT PRIVILEGES FOR ROLE "@db@" GRANT %2$s ON TABLES TO %1$I;
ALTER DEFAULT PRIVILEGES FOR ROLE "@db@" %4$s USAGE ON SEQUENCES %5$s %1$I$rights$,
      consumer.name, rights, consumer.writes, CASE WHEN consumer.writes THEN 'GRANT' ELSE 'REVOKE' END, CASE WHEN consumer.writes THEN 'TO' ELSE 'FROM' END));
  END LOOP;
END $consumers$;
`
