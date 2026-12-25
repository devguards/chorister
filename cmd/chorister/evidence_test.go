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

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
	"github.com/chorister-dev/chorister/internal/evidence"
)

func evidenceClient(t *testing.T) client.Client {
	t.Helper()
	scheme, err := newCLIScheme()
	if err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		testApp("myproduct", []choristerv1alpha1.DomainSpec{{Name: "payments"}}, "Ready", "essential"),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-1"}}).Build()
}

func collectEvidence(c client.Client, args ...string) (string, error) {
	return executeCmdWithClientAndKube(c, kubernetesfake.NewClientset(),
		append([]string{"admin", "evidence", "collect", "--app", "myproduct"}, args...)...)
}

func TestCLI_AdminEvidenceCollect(t *testing.T) {
	c := evidenceClient(t)
	t.Setenv("CHORISTER_LOKI_URL", lokitest.New(t).URL)
	folder := filepath.Join(t.TempDir(), "bundle")
	out, err := collectEvidence(c, "--output", folder)
	if err != nil || !strings.Contains(out, "Digest: sha256:") {
		t.Fatalf("got error %v:\n%s", err, out)
	}
	if info, err := os.Stat(filepath.Join(folder, "SUMMARY.md")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("only the user may read personal data, got %v, %v", info, err)
	}
	if _, err := collectEvidence(c, "--output", folder); err == nil {
		t.Error("it wrote over another bundle")
	}
}

// Without the audit log there is a bundle, but a script must not take it for a whole one.
func TestCLI_AdminEvidenceCollect_Partial(t *testing.T) {
	c := evidenceClient(t)
	t.Setenv("CHORISTER_LOKI_URL", "http://auditor:s3cret@127.0.0.1:1")
	file := filepath.Join(t.TempDir(), "bundle.tar.gz")
	out, err := collectEvidence(c, "--output", file)
	if err == nil || !strings.Contains(err.Error(), "not complete") ||
		!strings.Contains(out, "audit-log.json is missing: can't reach Loki") {
		t.Errorf("got error %v:\n%s", err, out)
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("the password of Loki is in the output:\n%s", out)
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("there should be a bundle all the same: %v", err)
	}
	if out, err := collectEvidence(c, "--output", file+".2.tar.gz", "--allow-partial"); err != nil {
		t.Errorf("--allow-partial should accept that: %v\n%s", err, out)
	}
}

// An application that is gone has only the log. A name that nobody had is a mistake.
func TestCLI_AdminEvidence_Deleted(t *testing.T) {
	loki := lokitest.New(t)
	t.Setenv("CHORISTER_LOKI_URL", loki.URL)
	c := evidenceClient(t)
	logger := audit.NewAutoLogger(c, loki.URL, io.Discard)
	for _, action := range []string{"ApplicationCreated", "ApplicationDeleted"} {
		if err := logger.Log(t.Context(), audit.Event{ID: action, Action: action, Actor: "ada@example.com",
			Resource:  "ChoApplication/old",
			Namespace: "cho-system", Application: "old", Timestamp: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "bundle.tar.gz")
	out, err := collectEvidence(c, "--app", "old", "--output", file)
	if err != nil || !strings.Contains(out, "by ada@example.com (event 2). The bundle has only what the audit log says") {
		t.Fatalf("got error %v:\n%s", err, out)
	}
	if out, err := executeCmdWithClient(nil, "admin", "evidence", "verify", file, "--allow-unknown-origin"); err != nil ||
		!strings.Contains(out, "the bundle of a deleted application") {
		t.Errorf("got error %v:\n%s", err, out)
	}
	_, err = collectEvidence(c, "--app", "odl", "--output", file+"2")
	if err == nil || !strings.Contains(err.Error(), "has no deletion of one") {
		t.Errorf("got error %v", err)
	}
	_, err = collectEvidence(c, "--deletion", "2", "--output", file+"2")
	if err == nil || !strings.Contains(err.Error(), "event 2 of the audit log doesn't say") {
		t.Errorf("--deletion has to be about the application, got error %v", err)
	}
	if _, err := os.Stat(file + "2"); err == nil {
		t.Error("there should be no bundle")
	}
}

// From collecting to checking with a key, and the exit code when something was changed.
func TestCLI_AdminEvidenceVerify(t *testing.T) {
	t.Setenv("CHORISTER_LOKI_URL", lokitest.New(t).URL)
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, kind string, key []byte, err error) string {
		path := filepath.Join(dir, name)
		block := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: key})
		if err := errors.Join(err, os.WriteFile(path, block, 0o600)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	keyFile := write("key", "PRIVATE KEY", der, err)
	der, err = x509.MarshalPKIXPublicKey(public)
	pubFile := write("pub", "PUBLIC KEY", der, err)

	folder := filepath.Join(dir, "bundle")
	if out, err := collectEvidence(evidenceClient(t), "--output", folder, "--sign-key", keyFile); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	verify := func() (string, error) { // without a cluster
		return executeCmdWithClient(nil, "admin", "evidence", "verify", folder, "--public-key", pubFile)
	}
	// This cluster never wrote an event, and nothing else is wrong.
	out, err := verify()
	if err == nil || !strings.Contains(err.Error(), "1 problem(s)") ||
		!strings.Contains(out, "the cluster has no end of a log in ConfigMap") {
		t.Errorf("got error %v:\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(folder, "scans.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = verify()
	if err == nil || !strings.Contains(out, "scans.json is not the file the manifest lists") {
		t.Errorf("got error %v:\n%s", err, out)
	}
}

// A bundle that fits together, but nobody knows who made it, must not pass in a script.
func TestCLI_AdminEvidenceVerify_UnknownOrigin(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "bundle")
	if err := os.CopyFS(folder, os.DirFS("../../internal/evidence/testdata/sample")); err != nil {
		t.Fatal(err)
	}
	files, err := evidence.Read(folder)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(args ...string) (string, error) {
		return executeCmdWithClient(nil, append([]string{"admin", "evidence", "verify", folder}, args...)...)
	}
	out, err := verify()
	if err == nil || !strings.Contains(err.Error(), "unverified") || !strings.Contains(out, "UNVERIFIED") ||
		strings.Contains(out, "Passed") {
		t.Errorf("got error %v:\n%s", err, out)
	}
	out, err = verify("--allow-unknown-origin")
	if err != nil || !strings.Contains(out, "Nobody knows who made this bundle") || strings.Contains(out, "Passed") {
		t.Errorf("got error %v:\n%s", err, out)
	}
	out, err = verify("--digest", (&evidence.Bundle{Files: files}).Digest())
	if err != nil || !strings.Contains(out, "Passed. This shows:") {
		t.Errorf("got error %v:\n%s", err, out)
	}
	// The flag is about who made it, not about what is in it.
	if err := os.WriteFile(filepath.Join(folder, "scans.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err = verify("--allow-unknown-origin"); err == nil || !strings.Contains(out, "DID NOT PASS") {
		t.Errorf("got error %v:\n%s", err, out)
	}
}
