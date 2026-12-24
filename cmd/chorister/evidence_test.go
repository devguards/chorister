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
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit/lokitest"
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
	return executeCmdWithClient(c, append([]string{"admin", "evidence", "collect", "--app", "myproduct"}, args...)...)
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
