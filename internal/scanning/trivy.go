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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/registry"
)

// ErrScannerUnavailable indicates the scanner backend cannot run at all
// (e.g. the trivy binary is not present in the controller image). Callers
// distinguish this from a scan that ran and failed: promotion gating stays
// fail-closed but reports the misconfiguration instead of erroring opaquely.
var ErrScannerUnavailable = errors.New("vulnerability scanner unavailable")

type Scanner interface {
	// ScanImages fetches the images with those of the credentials that fit, if any does.
	ScanImages(ctx context.Context, images []string, credentials []registry.Credentials) (ScanResult, error)
}

type ScanResult struct {
	Scanner       string
	CriticalCount int
	Findings      []choristerv1alpha1.VulnerabilityFinding
}

// SignatureScanner is a simulated scanner for testing and development.
// It matches vulnerability keywords in image names instead of performing real scans.
type SignatureScanner struct{}

func NewDefaultScanner() Scanner {
	return NewTrivyScanner("")
}

func (SignatureScanner) ScanImages(_ context.Context, images []string, _ []registry.Credentials) (ScanResult, error) {
	result := ScanResult{Scanner: "signature-scanner"}
	for _, image := range images {
		lower := strings.ToLower(image)
		switch {
		case strings.Contains(lower, "critical"), strings.Contains(lower, "cve"), strings.Contains(lower, "vuln"):
			result.CriticalCount++
			result.Findings = append(result.Findings, choristerv1alpha1.VulnerabilityFinding{
				Image:    image,
				ID:       "SIMULATED-CRITICAL-CVE",
				Severity: "Critical",
				Package:  "application",
				Title:    "Image matched critical vulnerability signature",
			})
		case strings.Contains(lower, "high"):
			result.Findings = append(result.Findings, choristerv1alpha1.VulnerabilityFinding{
				Image:    image,
				ID:       "SIMULATED-HIGH-CVE",
				Severity: "High",
				Package:  "application",
				Title:    "Image matched high vulnerability signature",
			})
		}
	}
	return result, nil
}

// CommandRunner abstracts command execution for testing.
type CommandRunner interface {
	// Run runs a program that finds the logins of docker in dockerConfig, if it isn't nil.
	Run(ctx context.Context, dockerConfig []byte, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

// oneScan lets one trivy run at a time. A scan takes up to a gigabyte of memory,
// which it shares with the controller.
var oneScan = make(chan struct{}, 1)

func (execRunner) Run(ctx context.Context, dockerConfig []byte, name string, args ...string) ([]byte, error) {
	select {
	case oneScan <- struct{}{}:
		defer func() { <-oneScan }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	// Also without a config: an earlier scan may have been killed with the container.
	dir, err := writeDockerConfig(dockerConfig)
	defer func() { _ = os.RemoveAll(dir) }()
	if err != nil {
		return nil, fmt.Errorf("hand over the login for the registry: %w", err)
	}
	if dockerConfig != nil {
		cmd.Env = append(os.Environ(), "DOCKER_CONFIG="+dir)
	}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err() // More telling than "signal: killed".
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		return nil, fmt.Errorf("%w: %s", err, lastWords(string(exit.Stderr)))
	}
	return out, err
}

// writeDockerConfig writes a password where only this user can read it: a file, because
// everybody can see the arguments of a program, and in memory, where the system has a
// place for that. The name is the same for every scan of a process, and in a container
// after a restart too, so that what was left behind goes.
func writeDockerConfig(config []byte) (dir string, err error) {
	parent := "/dev/shm"
	if info, err := os.Stat(parent); err != nil || !info.IsDir() {
		parent = os.TempDir()
	}
	dir = filepath.Join(parent, fmt.Sprintf("chorister-scan-%d", os.Getpid()))
	if err := os.RemoveAll(dir); err != nil || config == nil {
		return dir, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return dir, err
	}
	return dir, os.WriteFile(filepath.Join(dir, "config.json"), config, 0o600)
}

// changing matches what differs between two failures with the same cause, such as
// the name of a temporary directory.
var changing = regexp.MustCompile(`\d{6,}`)

// lastWords returns what a program said was wrong: the last line of its log,
// without the time.
func lastWords(stderr string) string {
	stderr = strings.TrimSpace(redact.Text(stderr))
	line := stderr[strings.LastIndex(stderr, "\n")+1:]
	line = strings.TrimSpace(line[strings.LastIndex(line, "\t")+1:])
	line = changing.ReplaceAllString(strings.TrimPrefix(line, "* "), "N")
	if r := []rune(line); len(r) > 300 {
		return string(r[:300]) + "..."
	}
	return line
}

// TrivyScanner shells out to the trivy CLI to scan container images.
type TrivyScanner struct {
	// ServerURL is the optional Trivy server URL for client-server mode.
	// If empty, trivy runs in standalone mode.
	ServerURL string
	// Runner abstracts command execution (nil uses real exec).
	Runner CommandRunner
}

// NewTrivyScanner creates a scanner that invokes `trivy image`.
func NewTrivyScanner(serverURL string) *TrivyScanner {
	return &TrivyScanner{ServerURL: serverURL}
}

func (t *TrivyScanner) runner() CommandRunner {
	if t.Runner != nil {
		return t.Runner
	}
	return execRunner{}
}

func (t *TrivyScanner) ScanImages(ctx context.Context, images []string, credentials []registry.Credentials) (ScanResult, error) {
	result := ScanResult{Scanner: "trivy"}
	for _, image := range images {
		if err := registry.CheckNoLogin(image); err != nil {
			return result, err
		}
		findings, err := t.scanOneImage(ctx, image, credentials)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return result, fmt.Errorf("%w: trivy binary not found in PATH", ErrScannerUnavailable)
			}
			return result, fmt.Errorf("trivy scan %s: %w", image, err)
		}
		for i := range findings {
			if findings[i].Severity == "CRITICAL" {
				findings[i].Severity = "Critical"
				result.CriticalCount++
			}
		}
		result.Findings = append(result.Findings, findings...)
	}
	return result, nil
}

func (t *TrivyScanner) scanOneImage(ctx context.Context, image string, credentials []registry.Credentials) ([]choristerv1alpha1.VulnerabilityFinding, error) {
	// A cluster has no docker or containerd that trivy could ask for the image.
	args := []string{"image", "--image-src", "remote", "--format", "json", "--severity", "CRITICAL,HIGH", "--quiet"}
	if t.ServerURL != "" {
		args = append(args, "--server", t.ServerURL)
	}
	args = append(args, "--", image) // Whoever names an image can't give trivy an option with it.

	dockerConfig, err := registry.DockerConfig(ctx, image, credentials)
	if err != nil {
		return nil, err
	}
	out, err := t.runner().Run(ctx, dockerConfig, "trivy", args...)
	if err != nil {
		return nil, fmt.Errorf("exec trivy: %w", err)
	}

	var report trivyReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("parse trivy output: %w", err)
	}

	var findings []choristerv1alpha1.VulnerabilityFinding
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			findings = append(findings, choristerv1alpha1.VulnerabilityFinding{
				Image:        image,
				ID:           v.VulnerabilityID,
				Severity:     v.Severity,
				Package:      v.PkgName,
				FixedVersion: v.FixedVersion,
				Title:        v.Title,
			})
		}
	}
	return findings, nil
}

// trivyReport is the subset of Trivy JSON output we parse.
type trivyReport struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
}

type trivyVulnerability struct {
	VulnerabilityID string `json:"VulnerabilityID"`
	PkgName         string `json:"PkgName"`
	Severity        string `json:"Severity"`
	Title           string `json:"Title"`
	FixedVersion    string `json:"FixedVersion"`
}
