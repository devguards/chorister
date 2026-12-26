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

package approval

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/vouch"
)

// WrittenAnnotation says who wrote a ChoDomainMembership. The webhook writes it with every change of
// the spec, and it has a seal, because it decides whose approval counts. The notes in
// chorister.dev/edits have none, and go once the audit log has them.
const WrittenAnnotation = "chorister.dev/written-by"

type writer struct {
	User string    `json:"user"`
	At   time.Time `json:"at"` // the last time
}

// written is the content of the annotation.
type written struct {
	Generation int64    `json:"generation"`
	By         []writer `json:"by"`
	// Unknown says that somebody else wrote it too, while the webhook was off.
	Unknown bool   `json:"unknown,omitempty"`
	Seal    string `json:"seal"`
}

func (w *written) parts(m *choristerv1alpha1.ChoDomainMembership) []string {
	uid, name := opening.Identity(m, w.Generation)
	by, _ := json.Marshal(w.By) // plain values can't fail
	return []string{"written by", uid, m.Namespace, name, strconv.FormatInt(w.Generation, 10),
		m.Spec.Application, m.Spec.Domain, m.Spec.Identity, m.Spec.Role, string(by), strconv.FormatBool(w.Unknown)}
}

// writersOf returns who wrote m, and whether that is all of them.
func writersOf(m *choristerv1alpha1.ChoDomainMembership) (by []writer, known bool) {
	var w written
	if json.Unmarshal([]byte(m.Annotations[WrittenAnnotation]), &w) != nil || w.Generation != m.Generation || !vouch.Good(w.Seal, w.parts(m)...) ||
		w.Generation == 1 && (len(w.By) != 1 || !opening.Created(m, w.By[0].At)) {
		return nil, false
	}
	return w.By, !w.Unknown
}

// WrittenNote returns the annotation for after, which user makes of before. before is nil for a new
// membership. after must have the generation that it gets.
func WrittenNote(before, after *choristerv1alpha1.ChoDomainMembership, user string) string {
	w := written{Generation: after.Generation}
	if before != nil {
		by, known := writersOf(before)
		w.By, w.Unknown = slices.DeleteFunc(slices.Clone(by), func(b writer) bool { return b.User == user }), !known
	}
	w.By = append(w.By, writer{user, time.Now().UTC()})
	w.Seal = vouch.Seal(w.parts(after)...)
	data, _ := json.Marshal(w) // plain values can't fail
	return string(data)
}

// SamePerson tells whether two names are surely the same person: they differ in case or in spaces
// around them at most. That two other names belong to one person, chorister can't tell.
func SamePerson(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func isOneOf(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return SamePerson(n, name) })
}

// byAuthor says why m makes nobody an approver of what waits in app, because one of its authors wrote
// m after the change. If they did before it, m counts, and remark is what the approvers should know. So it
// does if the author is a service account: with GitOps the same one writes everything, whoever wanted it.
func byAuthor(app *choristerv1alpha1.ChoApplication, m *choristerv1alpha1.ChoDomainMembership) (remark string, refused error) {
	by, known := writersOf(m)
	if !known {
		return "", fmt.Errorf("chorister doesn't know everybody who wrote the membership %s of %q, because its webhook was off or its key is new. Delete that membership and make it again",
			m.Name, m.Spec.Identity)
	}
	authors, _ := opening.Authors(app)
	since := opening.ChangedSince(app)
	var remarks []string
	for _, w := range by {
		if !isOneOf(authors, w.User) {
			continue
		}
		if opening.IsServiceAccount(w.User) { // It writes all that is in Git, again and again, so the times say nothing.
			remarks = append(remarks, fmt.Sprintf("The same service account wrote the change and made %s an approver (%s, membership %s): chorister can't tell who was behind it. A required review in the repository does.",
				m.Spec.Identity, w.User, m.Name))
			continue
		}
		if !w.At.Before(since) {
			return "", fmt.Errorf("the membership %s of %q doesn't count for this: %s wrote it, and also changed application %q, before that. Somebody whom no author made an approver has to approve",
				m.Name, m.Spec.Identity, w.User, app.Name)
		}
		remarks = append(remarks, fmt.Sprintf("%s may approve because of the membership %s, which %s wrote, who also changed the application. That was before the change.", m.Spec.Identity, m.Name, w.User))
	}
	return strings.Join(remarks, " "), nil
}
