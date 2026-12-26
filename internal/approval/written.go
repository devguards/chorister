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
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/redact"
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

func (w *written) parts(m *choristerv1alpha1.ChoDomainMembership) vouch.Parts {
	uid, name := opening.Identity(m, w.Generation)
	by, _ := json.Marshal(w.By) // plain values can't fail
	return vouch.Parts{{"written by", uid, m.Namespace, name, strconv.FormatInt(w.Generation, 10),
		m.Spec.Application, m.Spec.Domain, m.Spec.Identity, m.Spec.Role, string(by), strconv.FormatBool(w.Unknown)}}
}

// writersOf returns who wrote m, and whether that is all of them. Without checked, for a program without the key, it
// believes the note, unless the controller said of it that it isn't good.
func writersOf(m *choristerv1alpha1.ChoDomainMembership, checked bool) (by []writer, known bool) {
	var w written
	good := func() bool {
		if checked {
			return vouch.Good(w.Seal, w.parts(m))
		}
		said := meta.FindStatusCondition(m.Status.Conditions, WritersKnown)
		return said == nil || said.Status != metav1.ConditionFalse || said.ObservedGeneration != m.Generation
	}
	if json.Unmarshal([]byte(m.Annotations[WrittenAnnotation]), &w) != nil || w.Generation != m.Generation || !good() ||
		w.Generation == 1 && (len(w.By) != 1 || !opening.Created(m, w.By[0].At)) {
		return nil, false
	}
	return w.By, !w.Unknown
}

// WritersKnown is the condition of a ChoDomainMembership that is False if chorister doesn't know everybody who wrote it.
// The command line can't check the seal of the note, and shall name such a membership to those who have to make it again.
const WritersKnown = "WritersKnown"

// SayWritersKnown puts the condition WritersKnown into the status of m, for the controller to save, or takes it out.
func SayWritersKnown(m *choristerv1alpha1.ChoDomainMembership) {
	if _, known := writersOf(m, true); known {
		meta.RemoveStatusCondition(&m.Status.Conditions, WritersKnown)
		return
	}
	meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{Type: WritersKnown, Status: metav1.ConditionFalse, Reason: "NoGoodNote", ObservedGeneration: m.Generation,
		Message: "chorister doesn't know everybody who wrote this membership, so nobody can approve by it. The access that it gives goes on. If it shall count for approvals, delete it and make it again"})
}

// WrittenNote returns the annotation for after, which user makes of before. before is nil for a new
// membership. after must have the generation that it gets.
func WrittenNote(before, after *choristerv1alpha1.ChoDomainMembership, user string) string {
	w := written{Generation: after.Generation}
	if before != nil {
		by, known := writersOf(before, true)
		w.By, w.Unknown = slices.DeleteFunc(slices.Clone(by), func(b writer) bool { return b.User == user }), !known
	}
	w.By = append(w.By, writer{user, time.Now().UTC()})
	w.Seal = vouch.Seal(w.parts(after))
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

// author is somebody who has a part in what waits for approval.
type author struct {
	name  string
	did   string    // what part, such as: changed application "shop"
	since time.Time // since when
}

// reason says why somebody who has a role that counts can't approve something. More people read a request than the
// memberships, so only its kind stands there, and how many it is true of.
type reason struct {
	kind string // goes on after "3 because"
	text string // with names
}

func (r *reason) Error() string { return r.text }

const (
	isAccount      = "a service account has the role, and this takes a person"
	hasEnded       = "the membership ended or gives no rights"
	isNotLogged    = "the audit log doesn't have the latest change of the membership yet"
	unknownWriters = "chorister doesn't know everybody who wrote the membership, which helps nobody approve until it is deleted and made again"
	byAnAuthor     = "somebody who has a part in what waits wrote the membership after that"
)

// kinds counts reasons, for those who may not read the names.
func kinds(reasons []*reason) string {
	count := map[string]int{}
	for _, r := range reasons {
		count[r.kind]++
	}
	texts := make([]string, 0, len(count))
	for _, kind := range slices.Sorted(maps.Keys(count)) {
		texts = append(texts, redact.Sprintf("%d because %s", count[kind], kind))
	}
	return opening.Some(texts, "; ") // one kind for each other application
}

// remark is what others should know about an approver.
type remark struct {
	full string // names the membership and who wrote it
	told string // is for the request
}

// byAuthor says why m makes nobody an approver of what waits, because one of its authors wrote m
// afterwards. If they did before, m counts, and said is what the approvers should know. So it
// does if the author is a service account: with GitOps the same one writes everything, whoever wanted it.
func byAuthor(authors []author, m *choristerv1alpha1.ChoDomainMembership, checked bool) (said remark, refused *reason) {
	by, known := writersOf(m, checked)
	if !known {
		return remark{}, &reason{unknownWriters, redact.Sprintf("chorister doesn't know everybody who wrote the membership %s of %q, because its webhook was off or its key is new. Delete that membership and make it again",
			m.Name, m.Spec.Identity)}
	}
	var remarks, told []string
	for _, w := range by {
		i := slices.IndexFunc(authors, func(a author) bool { return SamePerson(a.name, w.User) })
		if i < 0 {
			continue
		}
		a := authors[i]
		if opening.IsServiceAccount(w.User) { // It writes all that is in Git, again and again, so the times say nothing.
			remarks = append(remarks, redact.Sprintf("The same service account %s and made %s an approver (%s, membership %s): chorister can't tell who was behind it. A required review in the repository does.",
				a.did, m.Spec.Identity, w.User, m.Name))
			told = append(told, redact.Sprintf("The same service account %s and made somebody an approver who approved: chorister can't tell who was behind it. A required review in the repository does.", a.did))
			continue
		}
		if !w.At.Before(a.since) {
			return remark{}, &reason{byAnAuthor, redact.Sprintf("the membership %s of %q doesn't count for this: %s wrote it, and also %s, before that. Somebody whom no author made an approver has to approve",
				m.Name, m.Spec.Identity, w.User, a.did)}
		}
		remarks = append(remarks, redact.Sprintf("%s may approve because of the membership %s, which %s wrote, who also %s. The membership was there before.", m.Spec.Identity, m.Name, w.User, a.did))
		told = append(told, redact.Sprintf("Somebody who approved is an approver because of a membership that was written by somebody who also %s. The membership was there before.", a.did))
	}
	return remark{redact.Join(remarks, " "), redact.Join(told, " ")}, nil
}

// changedBy returns the authors of what waits in the application of v: those who changed it since the last approval,
// and those who made another application that it has a link with.
func changedBy(v opening.View) []author {
	authors := make([]author, 0, len(v.Authors))
	for _, name := range v.Authors {
		did := redact.Sprintf("changed application %q", v.App.Name)
		if other := v.Others[name]; other != "" {
			did = redact.Sprintf("made or changed application %q, which %q has a link with", other, v.App.Name)
		}
		authors = append(authors, author{name, did, v.Since})
	}
	return authors
}

// promotedBy returns those who have a part in the promotion pr.
func promotedBy(pr *choristerv1alpha1.ChoPromotionRequest) []author {
	var authors []author
	if pr.Status.Content != nil {
		for _, e := range pr.Status.Content.Editors {
			authors = append(authors, author{e.User, redact.Sprintf("changed sandbox %q", pr.Spec.Sandbox), e.Since.Time})
		}
	}
	// Last, because whoever did both changed something before they asked.
	return append(authors, author{pr.Spec.RequestedBy, "asked for this promotion", pr.CreationTimestamp.Time})
}
