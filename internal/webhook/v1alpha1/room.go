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

package v1alpha1

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/opening"
)

// Kubernetes takes 256 KiB for all annotations of an object together, and refuses every change of one that needs more.
// chorister keeps two things there: who changed the object, until the audit log has it, and of an application also a copy of
// all that is in force. Without a limit for the application, nobody could take a single way out of one that is nearly
// 256 KiB long, because the copy of what is left doesn't fit next to the name of who does it. So what grows has to leave
// room, and what gets smaller never has to.
const (
	// allAnnotations is what Kubernetes takes.
	allAnnotations = 256 << 10
	// maxAnnotated is what the copy and the annotations of others can take. The rest is for names.
	maxAnnotated = allAnnotations - 64<<10
	// forClosing is what remains of that rest for those who close something, isolate a domain or delete the object while
	// the log can't be written and very many others have changed it already.
	forClosing = 16 << 10
	// perDomain is for the note about who isolates a domain or takes it out, and for the annotation that isolates it.
	// Somebody may do that with all domains at once.
	perDomain = 600
	// forWishes is what the wishes for a database can take of the room for names, each. They name one database after the
	// other, and the last thing that somebody does with an application can take one: to let its databases go.
	forWishes = 4 << 10
)

// enoughRoom tells whether the annotations of an object leave room for those who take something back later. annotations are
// the notes of chorister about this change, and wait says that the change isn't one of those that can't wait.
func enoughRoom(req admission.Request, before, after *auditedObject, annotations map[string]string, wait bool) error {
	need, err := after.annotated(req, req.Object.Raw, annotations)
	if err != nil {
		return err
	}
	names := len(annotations[approval.WrittenAnnotation]) + len(annotations[approval.AskedAnnotation]) + edits.Size(edits.OfNotes(annotations[edits.Annotation])) + need.people
	if need.bytes <= maxAnnotated && need.bytes+names <= allAnnotations-forClosing {
		return nil
	}
	was, err := before.annotated(req, req.OldObject.Raw, before.Metadata.Annotations)
	if err != nil {
		return err
	}
	if need.bytes > maxAnnotated && need.bytes > was.bytes {
		return need.tooMuch(req)
	}
	if wait && need.bytes+names > allAnnotations-forClosing {
		if req.Kind.Kind == applicationKind && need.people > names/2 {
			return fmt.Errorf("too many people changed this %s since somebody approved it the last time, and chorister has to keep all their names until then: "+
				"let somebody approve what waits, or take that out", req.Kind.Kind)
		}
		return edits.ErrTooMany
	}
	return nil
}

// annotated is what the annotations of an object take or can take soon, without the names of people.
type annotated struct {
	bytes, people int
	// copied is how much of it is what is in force of an application, and domains is how many there are to isolate or to
	// take out, or that somebody has isolated or taken out.
	copied, domains int
	// longest is the longest annotation of others.
	longest       string
	longestBytes  int
	name, inSpace string
}

// annotated counts what is there with the notes of chorister in own.
func (o *auditedObject) annotated(req admission.Request, raw []byte, own map[string]string) (a annotated, err error) {
	if len(raw) == 0 {
		return a, nil
	}
	a.name, a.inSpace = o.Metadata.Name, req.Namespace
	domains := o.domains() // and all others that somebody has isolated or taken out
	for name, text := range o.Metadata.Annotations {
		if domain, ok := strings.CutPrefix(name, isolationPrefix); ok {
			if !o.hasNamespace(domain) { // One that has it was counted, or is on its way out: to isolate that never has to wait.
				domains[domain] = true
			}
			continue
		}
		size := len(name) + len(text)
		switch {
		case slices.Contains([]string{edits.Annotation, opening.Annotation, approval.WrittenAnnotation, approval.AskedAnnotation}, name):
			continue
		case name == choristerv1alpha1.WithoutBackupAnnotation, name == choristerv1alpha1.NewPasswordAnnotation:
			size = max(size-forWishes, 0)
		}
		a.bytes += size
		if size > a.longestBytes {
			a.longest, a.longestBytes = name, size
		}
	}
	for _, e := range edits.OfNotes(own[edits.Annotation]) {
		if domain, ok := strings.CutPrefix(e.What, edits.RemovedDomain); ok {
			domains[domain] = true
		}
	}
	a.domains = len(domains)
	a.bytes += a.domains * perDomain
	if req.Kind.Kind == applicationKind {
		app := &choristerv1alpha1.ChoApplication{}
		if err := json.Unmarshal(raw, app); err != nil {
			return a, err
		}
		if note := own[opening.Annotation]; note != "" {
			app.Annotations = map[string]string{opening.Annotation: note}
			app.Generation = opening.NotedGeneration(note)
		}
		a.copied, a.people = opening.CanKeep(app), opening.People(app)
		a.bytes += a.copied
	}
	return a, nil
}

// tooMuch says what to do about it.
func (a annotated) tooMuch(req admission.Request) error {
	kib := func(bytes int) int { return (bytes + 1023) >> 10 }
	text := fmt.Sprintf("this %s would take %d KiB of annotations, and there is room for %d: Kubernetes stores %d KiB of them with an object, and the rest is for the names of those who change it. "+
		"Without it, nobody could take back anything here. ", req.Kind.Kind, kib(a.bytes), maxAnnotated>>10, allAnnotations>>10)
	if a.copied > 0 {
		text += fmt.Sprintf("%d KiB are the copy that chorister keeps of all that is approved, and %d KiB are for the notes about its %d domains. ", kib(a.copied), kib(a.domains*perDomain), a.domains)
	}
	if a.longestBytes > a.bytes/4 {
		text += fmt.Sprintf("%d KiB are the annotation %s. ", kib(a.longestBytes), a.longest)
		if a.longest == corev1.LastAppliedConfigAnnotation {
			return fmt.Errorf("%skubectl apply writes it, with everything once more. Without it, twice as much fits: kubectl annotate %s %s -n %s %s- takes it away, and kubectl apply --server-side doesn't write it. Or make it smaller, for instance by splitting it",
				text, strings.ToLower(req.Kind.Kind), a.name, a.inSpace, a.longest)
		}
		return fmt.Errorf("%sTake that out, or make it shorter", text)
	}
	return fmt.Errorf("%sMake it smaller, for instance by splitting it. If it names the same programs again and again, let their whole domain use the way instead", text)
}
