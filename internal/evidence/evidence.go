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

// Package evidence makes a dated bundle of what the cluster says about an application,
// for an auditor who has no access to the cluster.
package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/report"
)

// The files of a bundle. Each holds what one source said.
const (
	SummaryFile = "SUMMARY.md"
	// PageFile is the summary for a browser.
	PageFile     = "SUMMARY.html"
	ManifestFile = "manifest.json"
	// signatureFile is the Ed25519 signature of the manifest, 64 bytes as openssl writes them.
	signatureFile = "manifest.json.sig"

	applicationFile = "application.json"
	accessFile      = "access.json"
	policiesFile    = "policies.json"
	promotionsFile  = "promotions.json"
	membershipsFile = "memberships.json"
	scansFile       = "scans.json"
	complianceFile  = "compliance.json"
	auditLogFile    = "audit-log.json"
)

// sources says what is in each file, in the order of the bundle.
var sources = []struct{ name, about string }{
	{applicationFile, "What the application declares, with its sandboxes and its openings to the internet"},
	{accessFile, "Who can reach what, compared with what is declared"},
	{policiesFile, "The network policies behind that: those of the application and for the whole cluster, and those of others that open a path to it"},
	{promotionsFile, "All requests to change production that still exist, with who asked and who approved"},
	{membershipsFile, "Who was given access to the application, with which role and until when"},
	{scansFile, "Results of the scans of container images for known vulnerabilities"},
	{complianceFile, "The checks of the application and the cluster, each with what was looked at"},
	{auditLogFile, "The audit log of the period as it is stored, with the numbers and hashes that show gaps and changes. It covers every application in the cluster"},
}

// format is the version of the files and of how the summary is made of them. Raise it
// when the same files would give another summary: an older bundle can't be compared then.
const format = 36

// Manifest says what is in a bundle, where it is from, and what is missing.
type Manifest struct {
	Format      int       `json:"format"`
	Application string    `json:"application"`
	CollectedAt time.Time `json:"collectedAt"`
	// CollectedBy is who the cluster says ran the command.
	CollectedBy string `json:"collectedBy"`
	// Cluster is the UID of the namespace kube-system, which no two clusters share.
	Cluster string `json:"cluster"`
	// Tool is the version of chorister that made the bundle.
	Tool   string `json:"tool"`
	Period Period `json:"period"`
	// Deleted is only there if the application is gone. The bundle is from the audit log alone then.
	Deleted *Deletion `json:"deleted,omitempty"`
	// Missing is what could not be collected.
	Missing []Missing `json:"missing"`
	Files   []File    `json:"files"`
}

// Period is what the audit log covers. The rest is as it was when it was collected.
type Period struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Missing is a file that isn't there, and why.
type Missing struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// File is a file of the bundle with its checksum.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	About  string `json:"about"`
}

// Bundle is a manifest and all the files, the manifest too, by name.
type Bundle struct {
	Manifest *Manifest
	Files    map[string][]byte
}

// Digest is the checksum of the manifest. As that has the checksums of all the other
// files, it stands for the whole bundle.
func (b *Bundle) Digest() string { return "sha256:" + checksum(b.Files[ManifestFile]) }

// names returns the files in the order in which people should see them.
func (b *Bundle) names() []string {
	names := append(make([]string, 0, len(sources)+4), PageFile, SummaryFile, ManifestFile, signatureFile)
	for _, s := range sources {
		names = append(names, s.name)
	}
	return slices.DeleteFunc(names, func(name string) bool { return b.Files[name] == nil })
}

// Sign adds a signature of the manifest, and so of the whole bundle.
func (b *Bundle) Sign(key ed25519.PrivateKey) {
	b.Files[signatureFile] = ed25519.Sign(key, b.Files[ManifestFile])
}

// PrivateKey reads an Ed25519 key as "openssl genpkey -algorithm ed25519" writes it.
func PrivateKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errNoKey
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if private, ok := key.(ed25519.PrivateKey); ok && err == nil {
		return private, nil
	}
	return nil, errNoKey
}

// PublicKey reads an Ed25519 key as "openssl pkey -pubout" writes it.
func PublicKey(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errNoKey
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if public, ok := key.(ed25519.PublicKey); ok && err == nil {
		return public, nil
	}
	return nil, errNoKey
}

var errNoKey = errors.New("the file doesn't hold an Ed25519 key of the right kind in PEM form")

func checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func encode(v any) ([]byte, error) {
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// declared is the content of applicationFile.
type declared struct {
	Application choristerv1alpha1.ChoApplication `json:"application"`
	Sandboxes   []choristerv1alpha1.ChoSandbox   `json:"sandboxes"`
	Networks    []choristerv1alpha1.ChoNetwork   `json:"networks"`
	Cluster     *clusterNow                      `json:"cluster,omitempty"`
	// NotCompared is null in bundles of older versions, which don't say anything about that.
	NotCompared []notCompared `json:"notCompared"`
	// NotLogged are the events that only the status of the application, or of something in it, has. Bundles of older versions don't have them.
	NotLogged []notLogged `json:"notLogged,omitempty"`
}

// clusterNow is what the ChoClusters say now of what their events are about, each as "kind namespace/name". What is null is not
// known, and bundles of older versions have none of it.
type clusterNow struct {
	// Guests are in the namespace of the audit log and the metrics, and not from chorister.
	Guests []string `json:"guests"`
	// Policies are those of chorister in there that are not as it wrote them.
	Policies []string `json:"policies"`
	// Parts are those of the monitoring stack that somebody changed and that aren't right again.
	Parts []string `json:"parts"`
	// Unedited are the ChoClusters with content that changed although nobody edited it.
	Unedited []string `json:"unedited"`
	// Waiting are the events that chorister has noted and that aren't in the audit log yet, if they say that rules of a kind are
	// missing or that all are there again. What comes and goes all the time waits for up to ten minutes.
	Waiting []waitingEvent `json:"waiting,omitempty"`
	// NotLogged are the others.
	NotLogged []notLogged `json:"notLogged,omitempty"`
}

// waitingEvent is what an event says that isn't in the audit log yet.
type waitingEvent struct {
	Action string    `json:"action"`
	At     time.Time `json:"at"`
	// Until, UntilUnknown and Repeated are details of the event.
	Until        string `json:"until,omitempty"`
	UntilUnknown string `json:"untilUnknown,omitempty"`
	Repeated     string `json:"repeated,omitempty"`
	// Problems is all that the event says was wrong.
	Problems string `json:"problems,omitempty"`
	// Still is what it says is wrong now, without what was before. Bundles of older versions don't have it.
	Still string `json:"still,omitempty"`
	// From, NotBefore, Reason and Client are details of the event too. Bundles of older versions don't have them.
	From      string `json:"from,omitempty"`
	NotBefore string `json:"notBefore,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Client    string `json:"client,omitempty"`
	// RepeatedClients is one more of those, with who wrote it by the events that this one stands for. It came later than the others.
	RepeatedClients string `json:"repeatedClients,omitempty"`
}

// content is what the files say. What is missing is nil.
type content struct {
	declared    *declared
	access      *access.Matrix
	policies    []unstructured.Unstructured
	promotions  []choristerv1alpha1.ChoPromotionRequest
	memberships []choristerv1alpha1.ChoDomainMembership
	scans       []choristerv1alpha1.ChoVulnerabilityReport
	compliance  *report.ComplianceResult
	log         *audit.Excerpt
}

func read(files map[string][]byte) (*content, error) {
	c := &content{}
	for name, into := range map[string]any{
		applicationFile: &c.declared, accessFile: &c.access, policiesFile: &c.policies, promotionsFile: &c.promotions,
		membershipsFile: &c.memberships, scansFile: &c.scans, complianceFile: &c.compliance, auditLogFile: &c.log,
	} {
		if files[name] == nil {
			continue
		}
		d := json.NewDecoder(bytes.NewReader(files[name]))
		d.DisallowUnknownFields() // One file under the name of another would seem empty.
		if err := d.Decode(into); err != nil {
			return nil, fmt.Errorf("%s can't be read: %w", name, err)
		}
		if string(bytes.TrimSpace(files[name])) == "null" {
			return nil, fmt.Errorf("%s says nothing", name)
		}
		if _, err := d.Token(); err != io.EOF {
			return nil, fmt.Errorf("%s has something after its end", name)
		}
	}
	return c, nil
}
