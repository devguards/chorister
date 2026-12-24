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

package scanning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/registry"
)

// mockRunner is a test double for CommandRunner.
type mockRunner struct {
	output []byte
	err    error
	config string
	args   []string
}

func (m *mockRunner) Run(_ context.Context, dockerConfig []byte, _ string, args ...string) ([]byte, error) {
	m.config, m.args = string(dockerConfig), args
	return m.output, m.err
}

func TestSignatureScanner_NoVulnerabilities(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{
		"myapp/api:v1.0.0",
		"myapp/worker:v2.3.1",
		"nginx:1.25",
	}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 0 {
		t.Errorf("expected 0 critical findings, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
	if result.Scanner != "signature-scanner" {
		t.Errorf("expected scanner name signature-scanner, got %s", result.Scanner)
	}
}

func TestNewDefaultScanner_ReturnsTrivyScanner(t *testing.T) {
	scanner := NewDefaultScanner()
	ts, ok := scanner.(*TrivyScanner)
	if !ok {
		t.Errorf("expected NewDefaultScanner to return *TrivyScanner, got %T", scanner)
	}
	if ts.ServerURL != "" {
		t.Errorf("expected empty server (local mode) for default scanner, got %q", ts.ServerURL)
	}
}

func TestNewDefaultScanner_IsNotSignatureScanner(t *testing.T) {
	scanner := NewDefaultScanner()
	if _, ok := scanner.(SignatureScanner); ok {
		t.Error("NewDefaultScanner must not return SignatureScanner (simulated)")
	}
}

func TestSignatureScanner_DetectsCriticalImages(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{
		"myapp/api:v1.0.0",
		"vulnerable-critical-image:latest",
	}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 1 {
		t.Errorf("expected 1 critical finding, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Severity != "Critical" {
		t.Errorf("expected severity Critical, got %s", result.Findings[0].Severity)
	}
	if result.Findings[0].Image != "vulnerable-critical-image:latest" {
		t.Errorf("expected image vulnerable-critical-image:latest, got %s", result.Findings[0].Image)
	}
}

func TestSignatureScanner_DetectsHighImages(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{
		"some-high-risk-image:v1",
	}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 0 {
		t.Errorf("expected 0 critical findings for high-only, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Severity != "High" {
		t.Errorf("expected severity High, got %s", result.Findings[0].Severity)
	}
}

func TestSignatureScanner_DetectsCVEInImageName(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{
		"registry.example.com/app-with-cve-fix:v1",
	}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 1 {
		t.Errorf("expected 1 critical (cve in name), got %d", result.CriticalCount)
	}
}

func TestSignatureScanner_MultipleMixedImages(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{
		"clean-app:v1.0",
		"critical-vuln-app:latest",
		"high-risk-lib:v2",
		"another-clean:v3",
		"cve-patched:v1.1",
	}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 2 {
		t.Errorf("expected 2 critical findings, got %d", result.CriticalCount)
	}
	// 2 critical + 1 high
	if len(result.Findings) != 3 {
		t.Errorf("expected 3 total findings, got %d", len(result.Findings))
	}
}

func TestSignatureScanner_EmptyImageList(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 0 {
		t.Errorf("expected 0 critical for empty list, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for empty list, got %d", len(result.Findings))
	}
}

func TestSignatureScanner_CaseInsensitive(t *testing.T) {
	scanner := SignatureScanner{}
	result, err := scanner.ScanImages(context.Background(), []string{
		"app-CRITICAL-issue:v1",
		"HIGH-severity-lib:v2",
	}, nil)
	if err != nil {
		t.Fatalf("ScanImages returned error: %v", err)
	}
	if result.CriticalCount != 1 {
		t.Errorf("expected 1 critical (case insensitive), got %d", result.CriticalCount)
	}
	if len(result.Findings) != 2 {
		t.Errorf("expected 2 findings (case insensitive), got %d", len(result.Findings))
	}
}

func TestNewDefaultScanner_ImplementsInterface(t *testing.T) {
	var _ Scanner = NewDefaultScanner()
}

// ---------------------------------------------------------------------------
// TrivyScanner tests (using mockRunner)
// ---------------------------------------------------------------------------

func trivyJSON(results []trivyResult) []byte {
	report := trivyReport{Results: results}
	b, _ := json.Marshal(report)
	return b
}

func TestTrivyScanner_NoVulnerabilities(t *testing.T) {
	scanner := &TrivyScanner{Runner: &mockRunner{output: trivyJSON(nil)}}
	result, err := scanner.ScanImages(context.Background(), []string{"clean:v1"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Scanner != "trivy" {
		t.Errorf("expected scanner name trivy, got %s", result.Scanner)
	}
	if result.CriticalCount != 0 {
		t.Errorf("expected 0 critical, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
}

func TestTrivyScanner_ParsesCriticalAndHigh(t *testing.T) {
	out := trivyJSON([]trivyResult{{
		Vulnerabilities: []trivyVulnerability{
			{VulnerabilityID: "CVE-2024-1234", PkgName: "libssl", Severity: "CRITICAL", Title: "OpenSSL RCE", FixedVersion: "3.0.14"},
			{VulnerabilityID: "CVE-2024-5678", PkgName: "curl", Severity: "HIGH", Title: "Curl HSTS bypass"},
		},
	}})
	scanner := &TrivyScanner{Runner: &mockRunner{output: out}}
	result, err := scanner.ScanImages(context.Background(), []string{"myapp:v1"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.CriticalCount != 1 {
		t.Errorf("expected 1 critical, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(result.Findings))
	}
	if result.Findings[0].ID != "CVE-2024-1234" {
		t.Errorf("expected CVE-2024-1234, got %s", result.Findings[0].ID)
	}
	if result.Findings[0].Severity != "Critical" {
		t.Errorf("expected normalized Critical, got %s", result.Findings[0].Severity)
	}
	if result.Findings[0].FixedVersion != "3.0.14" {
		t.Errorf("expected fixed version 3.0.14, got %s", result.Findings[0].FixedVersion)
	}
	if result.Findings[1].Severity != "HIGH" {
		t.Errorf("expected HIGH, got %s", result.Findings[1].Severity)
	}
}

func TestTrivyScanner_MultipleImages(t *testing.T) {
	out := trivyJSON([]trivyResult{{
		Vulnerabilities: []trivyVulnerability{
			{VulnerabilityID: "CVE-2024-0001", PkgName: "zlib", Severity: "CRITICAL", Title: "zlib overflow"},
		},
	}})
	scanner := &TrivyScanner{Runner: &mockRunner{output: out}}
	result, err := scanner.ScanImages(context.Background(), []string{"img1:v1", "img2:v2"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Each image returns the same mock output: 1 critical each
	if result.CriticalCount != 2 {
		t.Errorf("expected 2 critical across 2 images, got %d", result.CriticalCount)
	}
	if len(result.Findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(result.Findings))
	}
	if result.Findings[0].Image != "img1:v1" {
		t.Errorf("expected image img1:v1, got %s", result.Findings[0].Image)
	}
	if result.Findings[1].Image != "img2:v2" {
		t.Errorf("expected image img2:v2, got %s", result.Findings[1].Image)
	}
}

func TestTrivyScanner_ExecError(t *testing.T) {
	scanner := &TrivyScanner{Runner: &mockRunner{err: fmt.Errorf("trivy not found")}}
	_, err := scanner.ScanImages(context.Background(), []string{"myapp:v1"}, nil)
	if err == nil {
		t.Fatal("expected error when trivy exec fails")
	}
}

func TestTrivyScanner_InvalidJSON(t *testing.T) {
	scanner := &TrivyScanner{Runner: &mockRunner{output: []byte("not json")}}
	_, err := scanner.ScanImages(context.Background(), []string{"myapp:v1"}, nil)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestTrivyScanner_ServerMode(t *testing.T) {
	// Verify that server URL is accepted (we can't verify the args without
	// inspecting the mock, but we ensure it doesn't error).
	out := trivyJSON(nil)
	scanner := NewTrivyScanner("http://trivy.internal:4954")
	scanner.Runner = &mockRunner{output: out}
	result, err := scanner.ScanImages(context.Background(), []string{"clean:v1"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.CriticalCount != 0 {
		t.Errorf("expected 0 critical, got %d", result.CriticalCount)
	}
}

func TestTrivyScanner_ImageIsNoOption(t *testing.T) {
	runner := &mockRunner{output: trivyJSON(nil)}
	if _, err := (&TrivyScanner{Runner: runner}).ScanImages(context.Background(), []string{"--input=/empty.tar"}, nil); err != nil {
		t.Fatal(err)
	}
	if last := runner.args[len(runner.args)-2:]; last[0] != "--" || last[1] != "--input=/empty.tar" {
		t.Errorf("trivy would read the image as an option: %q", runner.args)
	}
}

func TestTrivyScanner_ImplementsInterface(t *testing.T) {
	var _ Scanner = &TrivyScanner{}
}

func TestExecRunner_SaysWhatWasWrong(t *testing.T) {
	for script, want := range map[string]string{
		`printf '2026-12-24T09:36:24Z\tFATAL\tFatal error\tscan error: 1 error occurred:\n\t* remote error: GET https://r/v2/: UNAUTHORIZED\n\n\n' >&2; exit 1`: "exit status 1: remote error: GET https://r/v2/: UNAUTHORIZED",
		`printf '2026-12-24T09:36:24Z\tFATAL\tFatal error\tinit error: mkdir /tmp/trivy4185095696: read-only\n' >&2; exit 1`:                                    "exit status 1: init error: mkdir /tmp/trivyN: read-only",
		`exit 3`: "exit status 3",
	} {
		if _, err := (execRunner{}).Run(context.Background(), nil, "sh", "-c", script); err == nil || err.Error() != want {
			t.Errorf("got %v, want %s", err, want)
		}
	}
	if got := lastWords(strings.Repeat("x", 400)); len(got) != 303 {
		t.Errorf("got %d characters", len(got))
	}
}

func TestExecRunner_OneAtATime(t *testing.T) {
	oneScan <- struct{}{}
	defer func() { <-oneScan }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := (execRunner{}).Run(ctx, nil, "true"); err != context.DeadlineExceeded {
		t.Errorf("got %v, want to wait for the scan that runs", err)
	}
}

func TestTrivyScanner_LogsInToTheRegistry(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); user != "bob" || password != "pw" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("a", 64))
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	credentials, err := registry.ParsePullSecret(map[string][]byte{".dockerconfigjson": []byte(
		`{"auths":{"` + host + `":{"username":"bob","password":"pw"},"other.example.com":{"username":"eve","password":"no"}}}`)})
	if err != nil {
		t.Fatal(err)
	}
	runner := &mockRunner{output: trivyJSON(nil)}
	if _, err := (&TrivyScanner{Runner: runner}).ScanImages(context.Background(), []string{host + "/app:1"}, credentials); err != nil {
		t.Fatal(err)
	}
	if want := `{"auths":{"` + host + `":{"auth":"Ym9iOnB3"}}}`; runner.config != want {
		t.Errorf("got %s, want %s", runner.config, want)
	}
}

func TestExecRunner_LeavesNoPassword(t *testing.T) {
	for _, script := range []string{
		`echo $DOCKER_CONFIG; stat -c %a $DOCKER_CONFIG $DOCKER_CONFIG/config.json; cat $DOCKER_CONFIG/config.json`,
		`echo $DOCKER_CONFIG; exit 1`,
	} {
		out, err := (execRunner{}).Run(context.Background(), []byte("secret"), "sh", "-c", script)
		dir, rest, _ := strings.Cut(string(out), "\n")
		if err == nil && rest != "700\n600\nsecret" {
			t.Errorf("got %s", rest)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", dir, err)
		}
	}

	// A scan was killed with the controller, and now one runs that needs no login.
	dir, err := writeDockerConfig([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := (execRunner{}).Run(context.Background(), nil, "ls", filepath.Dir(dir)); err != nil || strings.Contains(string(out), filepath.Base(dir)) {
		t.Errorf("still there during the next scan: %s, %v", out, err)
	}
}

func TestRunningImages_WithoutLogin(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&choristerv1alpha1.ChoCompute{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "n"},
			Spec: choristerv1alpha1.ChoComputeSpec{Image: "bob:hunter2@reg.example.com/a:1"}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "n"},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "b", Image: "bob:hunter2@reg.example.com/b:1"}}}},
	).Build()
	images, err := RunningImages(context.Background(), c, "n")
	if want := "[{***@reg.example.com/a:1 } {***@reg.example.com/b:1 }]"; err != nil || fmt.Sprint(images) != want {
		t.Errorf("got %v, %v, want %s", images, err, want)
	}
}
