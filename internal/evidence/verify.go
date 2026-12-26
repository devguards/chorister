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

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/chorister-dev/chorister/internal/audit"
)

// Trust is what an auditor got in another way than the bundle, and what they accept.
type Trust struct {
	// Digest is the one that collect printed, if they have it.
	Digest string
	// Key belongs to whoever signed the bundle, if they have it.
	Key ed25519.PublicKey
	// AllowPartial accepts a bundle that says that something is missing.
	AllowPartial bool
	// AcceptExpired accepts that the oldest events are gone, see audit.ChainReport.
	AcceptExpired bool
}

// Result is what a check of a bundle found out, in words.
type Result struct {
	Manifest *Manifest // nil if it can't be read
	Digest   string
	// Problems are reasons not to rely on the bundle.
	Problems []string
	// Shown and NotShown say what a bundle without problems proves, and what it doesn't.
	Shown, NotShown []string
	// UnknownOrigin says that there was nothing to compare the bundle with. Then a bundle without
	// problems fits together, and anybody may have made it.
	UnknownOrigin bool
}

func (r *Result) problem(format string, args ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
}

// Verify checks a bundle without asking anybody: neither the cluster nor whoever sent it.
func Verify(files map[string][]byte, trust Trust) *Result {
	r := &Result{}
	manifest := files[ManifestFile]
	if manifest == nil {
		r.problem("there is no %s, so nothing says what belongs in the bundle", ManifestFile)
		return r
	}
	r.Digest = (&Bundle{Files: files}).Digest()
	r.checkOrigin(files, trust)

	m := &Manifest{}
	if err := json.Unmarshal(manifest, m); err != nil {
		r.problem("%s can't be read: %v", ManifestFile, err)
		return r
	}
	r.Manifest = m
	if m.Format != format {
		r.problem("chorister %s made this bundle in format %d, and this version only knows format %d. Check it with the version that made it", m.Tool, m.Format, format)
		return r
	}
	r.checkFiles(files, m)
	if len(r.Problems) > 0 {
		return r // What is in the files doesn't matter then.
	}
	c, err := read(files)
	if err != nil {
		r.problem("%v", err)
		return r
	}
	r.checkContent(files, m, c)
	r.checkLog(m, c, trust.AcceptExpired, trust.AllowPartial)

	for _, missing := range m.Missing {
		if m.Deleted != nil {
			break // see checkFiles
		}
		text := fmt.Sprintf("%s could not be collected: %s", missing.File, missing.Reason)
		if trust.AllowPartial {
			r.NotShown = append(r.NotShown, text)
		} else {
			r.Problems = append(r.Problems, text)
		}
	}
	r.NotShown = append(r.NotShown,
		"That the cluster told the truth. The bundle has what the cluster answered to whoever collected it.",
		"What happened before "+at(m.Period.From)+", and what administrators did past chorister, unless an event says so.")
	return r
}

// checkOrigin compares the bundle with what the auditor got in another way.
func (r *Result) checkOrigin(files map[string][]byte, trust Trust) {
	signature := files[signatureFile]
	if trust.Digest != "" {
		if want := strings.ToLower(strings.TrimSpace(trust.Digest)); want == r.Digest || "sha256:"+want == r.Digest {
			r.Shown = append(r.Shown, "This is the bundle with the digest you gave.")
		} else {
			r.problem("the digest is not the one you gave: this is another bundle, or it was changed")
		}
	}
	switch {
	case trust.Key != nil && signature == nil:
		r.problem("the bundle is not signed")
	case trust.Key != nil && !ed25519.Verify(trust.Key, files[ManifestFile], signature):
		r.problem("the signature doesn't fit: it was signed with another key, or the bundle was changed")
	case trust.Key != nil:
		r.Shown = append(r.Shown, "Whoever has the private key to your public key signed this bundle.")
	case signature != nil:
		r.NotShown = append(r.NotShown, "Who signed it. There is a signature, and it was not checked: that needs the public key.")
	}
	if trust.Digest == "" && trust.Key == nil {
		r.UnknownOrigin = true
		r.NotShown = append(r.NotShown, "Who made it. Everybody who can write files can make a bundle that fits together like this one. "+
			"Ask whoever collected it for the digest or the public key, in another way than the one the bundle came, and check again with that.")
	}
}

// checkFiles compares the files with the manifest, and the manifest with what every
// bundle has to have.
func (r *Result) checkFiles(files map[string][]byte, m *Manifest) {
	listed := map[string]bool{ManifestFile: true, signatureFile: true}
	for _, f := range m.Files {
		data, found := files[f.Name]
		switch {
		case listed[f.Name]:
			r.problem("%s lists %s twice", ManifestFile, f.Name)
		case !found:
			r.problem("%s is not there, but the manifest lists it: it was removed", f.Name)
		case checksum(data) != f.SHA256:
			r.problem("%s is not the file the manifest lists: it was changed or replaced", f.Name)
		}
		listed[f.Name] = true
	}
	for _, name := range sortedNames(files) {
		if !listed[name] {
			r.problem("%s is not in the manifest: it was added", name)
		}
	}
	known := map[string]bool{ManifestFile: true, signatureFile: true, SummaryFile: true, PageFile: true}
	for _, name := range []string{SummaryFile, PageFile} {
		if !listed[name] {
			r.problem("the manifest doesn't list %s", name)
		}
	}
	for _, s := range sources {
		known[s.name] = true
		missing := slices.ContainsFunc(m.Missing, func(missing Missing) bool { return missing.File == s.name })
		if listed[s.name] == missing {
			r.problem("the manifest has to list %s either as a file or as missing", s.name)
		}
	}
	if m.Deleted != nil && !slices.Equal(m.Missing, goneFiles()) {
		r.problem("%s says that the application was deleted. Then everything but %s has to be missing for that reason, and nothing else, but it lists other files as missing",
			ManifestFile, auditLogFile)
	}
	for _, name := range sortedNames(listed) {
		if !known[name] {
			r.problem("the manifest lists %s, which chorister doesn't write", name)
		}
	}
}

// checkContent makes the summary and the manifest again from the other files.
func (r *Result) checkContent(files map[string][]byte, m *Manifest, c *content) {
	again := &Bundle{Manifest: &Manifest{}, Files: map[string][]byte{}}
	*again.Manifest = *m
	again.Manifest.Files = nil
	for _, s := range sources {
		if files[s.name] != nil {
			again.Files[s.name] = files[s.name]
		}
	}
	if err := again.close(); err != nil {
		r.problem("the summary can't be made again: %v", err)
		return
	}
	same := true
	for _, name := range []string{SummaryFile, PageFile} {
		if !bytes.Equal(again.Files[name], files[name]) {
			r.problem("%s doesn't say what the other files say: one or the other was changed", name)
			same = false
		}
	}
	if same && !bytes.Equal(again.Files[ManifestFile], files[ManifestFile]) {
		r.problem("%s is not written the way chorister does: it was changed", ManifestFile)
	}
	about := map[string]string{}
	if c.declared != nil {
		about[applicationFile] = c.declared.Application.Name
	}
	if c.access != nil {
		about[accessFile] = c.access.Application
	}
	if c.compliance != nil {
		about[complianceFile] = c.compliance.AppName
	}
	for _, name := range sortedNames(about) {
		if about[name] != m.Application {
			r.problem("%s is about the application %q, but the bundle is about %q", name, about[name], m.Application)
		}
	}
	r.Shown = append(r.Shown,
		"The files are those in the manifest. None was changed, added or removed since that was written.",
		"The summary says what the other files say, as text and as a page. Both were made again from them and compared.")
}

// checkLog checks the chain of the audit log again.
func (r *Result) checkLog(m *Manifest, c *content, acceptExpired, allowPartial bool) {
	if c.log == nil {
		return
	}
	if !c.log.From.Equal(m.Period.From) || !c.log.Read.Equal(m.Period.To) {
		r.problem("the manifest gives another period than %s", auditLogFile)
	}
	if head := c.log.Head; head != nil && head.Chain != m.Cluster {
		r.problem("the audit log is from cluster %s, but the bundle is from %s", head.Chain, m.Cluster)
	}
	chain := c.log.Verify()
	if acceptExpired {
		chain.AcceptExpired()
	}
	for _, p := range chain.Problems {
		r.problem("the audit log is not intact (%s): %s", p.Kind, p.Detail)
	}
	if len(chain.Problems) == 0 && chain.Verified > 0 {
		r.Shown = append(r.Shown, fmt.Sprintf("The audit log has no gap and no changed event from the first of its %s to event %d at %s, the last one the cluster knew of.",
			number(chain.Verified, "event", "events"), chain.HeadSeq, at(c.log.Head.Time)))
	}
	if m.Deleted != nil {
		r.checkDeletion(m, c.log, allowPartial)
	}
	s := newSummary(m, c)
	for _, remark := range s.d.wrong {
		r.problem("%s doesn't fit the audit log. %s", promotionsFile, remark)
	}
	for _, remark := range s.d.unknown {
		r.NotShown = append(r.NotShown, remark.String()+".")
	}
	proven := 0
	for _, e := range s.d.events {
		if !e.Unproven {
			proven++
		}
	}
	if len(s.d.wrong) == 0 && proven > 0 {
		r.Shown = append(r.Shown, fmt.Sprintf("The audit log has an event for %s about production in %s, with the same people, roles, checksums and images.",
			number(proven, "decision", "decisions"), promotionsFile))
	}
	// Differences between what was asked for and what is there.
	for _, gap := range s.unrecorded() {
		r.NotShown = append(r.NotShown, gap.String()+".")
	}
	for _, note := range chain.Notes {
		r.NotShown = append(r.NotShown, "About the audit log: "+note+".")
	}
	if chain.Verified == 0 && len(chain.Problems) == 0 {
		r.NotShown = append(r.NotShown, "What happened in the period: the audit log has no event that could be checked.")
	}
}

// checkDeletion looks for the deletion in the log. Without it, everybody could leave out all
// files that show something bad, and say that the application is gone.
func (r *Result) checkDeletion(m *Manifest, log *audit.Excerpt, allowPartial bool) {
	all, found, err := findDeletion(log, m.Application, m.Deleted.Event)
	if err != nil {
		r.problem("%s says that the application was deleted, but: %v", ManifestFile, err)
		return
	}
	if said := all[found].deletion(); said.Event != m.Deleted.Event || said.By != m.Deleted.By || said.Gone != m.Deleted.Gone || !said.At.Equal(m.Deleted.At) || !said.Asked.Equal(m.Deleted.Asked) {
		r.problem("%s says that the application was deleted %s, but the audit log says %s", ManifestFile, m.Deleted, said)
		return
	}
	r.Shown = append(r.Shown, fmt.Sprintf("This is the bundle of a deleted application: %s was deleted %s, and the audit log has no gap from there on.", m.Application, m.Deleted))
	gone := make([]string, 0, len(sources))
	for _, missing := range m.Missing {
		gone = append(gone, missing.File)
	}
	r.NotShown = append(r.NotShown, "Who could reach what, the checks, and what else only the cluster could show while the application was there. These files are missing for that reason: "+
		strings.Join(gone, ", ")+".")
	if found+1 < len(all) {
		next := all[found+1].first
		text := fmt.Sprintf("there is a newer application %s, made at %s (event %d), and this bundle says nothing about it", m.Application, at(next.Timestamp), next.Seq)
		if allowPartial {
			r.NotShown = append(r.NotShown, "Anything about the application that has the name now: "+text+".")
		} else {
			r.problem("this bundle is about an application that was deleted, but %s", text)
		}
	}
	if found > 0 {
		r.NotShown = append(r.NotShown, "Anything about older applications with the same name. The summary names those that were deleted.")
	}
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
