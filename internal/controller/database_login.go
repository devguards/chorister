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
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/url"
	"regexp"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/validation"
)

// ensureLogin writes the Secret that opens the database, and returns the password in it. The
// password that is there stays, also one that somebody chose. All else follows from the
// ChoDatabase, so nobody can send a compute to another address with it.
//
// The user and the database in PostgreSQL have the name of the SGCluster. With its "-", it is
// never one that PostgreSQL or StackGres uses itself ("postgres", "pgbouncer_admin", "pg_...").
func (r *ChoDatabaseReconciler) ensureLogin(ctx context.Context, db *choristerv1alpha1.ChoDatabase, secretName string) (string, error) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: db.Namespace}}
	err := r.Get(ctx, client.ObjectKeyFromObject(secret), secret)
	if client.IgnoreNotFound(err) != nil {
		return "", err
	}
	isNew := errors.IsNotFound(err)
	before := secret.DeepCopy()

	password := string(secret.Data["password"])
	if !usablePassword.MatchString(password) {
		if password, err = generatePassword(24); err != nil {
			return "", fmt.Errorf("generating password: %w", err)
		}
	}
	name, host := sgClusterName(db), fmt.Sprintf("%s.%s.svc", sgClusterName(db), db.Namespace)
	const port = "5432"
	uri := url.URL{Scheme: "postgresql", User: url.UserPassword(name, password), Host: host + ":" + port, Path: "/" + name}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	for key, value := range map[string]string{
		"host": host, "port": port, "database": name, "username": name, "password": password, "uri": uri.String(),
	} {
		secret.Data[key] = []byte(value)
	}
	if secret.Labels == nil {
		secret.Labels = map[string]string{}
	}
	maps.Copy(secret.Labels, map[string]string{labelApplication: db.Spec.Application, labelDomain: db.Spec.Domain})
	if err := controllerutil.SetControllerReference(db, secret, r.Scheme); err != nil {
		return "", err
	}
	if isNew {
		return password, r.Create(ctx, secret)
	}
	if equality.Semantic.DeepEqual(before, secret) {
		return password, nil
	}
	return password, r.Update(ctx, secret)
}

// usablePassword is what every client sends the same way: visible ASCII.
var usablePassword = regexp.MustCompile(`^[!-~]{1,128}$`)

// ensureSGScript tells StackGres to make the user and the database. It runs the SQL as
// superuser, in the pod, and again when it changes.
//
// The SQL is in the SGScript itself. From a Secret, it would be whatever somebody writes there
// between chorister and StackGres. So the SGScript has no password, only what PostgreSQL keeps
// to check one.
func (r *ChoDatabaseReconciler) ensureSGScript(ctx context.Context, db *choristerv1alpha1.ChoDatabase, password string) error {
	// The salt follows from the password, so that the text is the same at each round.
	salt := hmac.New(sha256.New, []byte(password))
	salt.Write([]byte(db.UID))
	verifier, err := scramVerifier(password, salt.Sum(nil)[:16])
	if err != nil {
		return err
	}
	scripts, err := loginScripts(sgClusterName(db), verifier)
	if err != nil {
		return err
	}
	return r.ensureOwnFields(ctx, ofStackGres(db, sgScriptGVK, map[string]any{
		"managedVersions": true, "continueOnError": false, "scripts": scripts,
	}), keepIDs)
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
// Everything else in the list is what chorister wrote, or goes.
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
