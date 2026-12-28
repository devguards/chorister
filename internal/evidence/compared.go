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
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/redact"
)

// notCompared is a component in production of which chorister can't say whether what it made for it is still right. So a change of that
// has no event.
type notCompared struct {
	// Name is as "kind namespace/name", or the namespace if Problem says that nobody could read what is in it.
	Name string `json:"name"`
	// Since is when chorister began to say so. Without it, chorister says nothing about that, and Created is when somebody made the component.
	Since    *metav1.Time `json:"since,omitempty"`
	Created  *metav1.Time `json:"created,omitempty"`
	Archived *metav1.Time `json:"archived,omitempty"`
	// Ready is what the component says about itself, so also why chorister leaves it alone.
	Ready   string `json:"ready,omitempty"`
	Problem string `json:"problem,omitempty"`
	// Refused is why chorister looks at nothing in the namespace Name, which was that of a domain. What is in it isn't in the evidence.
	Refused string `json:"refused,omitempty"`
}

// withoutOwner returns the namespaces of the domains of app that don't say any more that they belong to it.
func withoutOwner(app *choristerv1alpha1.ChoApplication, namespaces []corev1.Namespace) (all []notCompared) {
	for domain := range app.Status.NamespaceUIDs {
		claim := ownership.ForDomain(app, domain)
		for i := range namespaces {
			if ns := &namespaces[i]; ns.Name == claim.Namespace && ns.UID == claim.UID && ns.DeletionTimestamp.IsZero() {
				if err := claim.Check(ns); err != nil {
					all = append(all, notCompared{Name: ns.Name, Refused: ownership.SinceRefused(app, domain, err).Error()})
				}
			}
		}
	}
	return all
}

// collectNotCompared looks into the namespaces of the domains of an application, and adds more. places are of all namespaces.
func collectNotCompared(ctx context.Context, c client.Client, application string, namespaces []corev1.Namespace, places map[string]ownership.Place, more ...notCompared) []notCompared {
	all := append([]notCompared{}, more...)
	for i := range namespaces {
		ns := &namespaces[i]
		if places[ns.Name].Application != application || !strings.HasPrefix(ns.Annotations[ownership.Annotation], "ChoApplication/") {
			continue
		}
		components, err := query.NewQuerier(c).ListDomainResources(ctx, ns.Name)
		if err != nil {
			all = append(all, notCompared{Name: ns.Name, Problem: redact.Text(err.Error())})
			continue
		}
		add := func(kind string, o client.Object, conditions []metav1.Condition, archived *metav1.Time) {
			one := notCompared{Name: kind + " " + ns.Name + "/" + o.GetName(), Archived: archived}
			switch says := meta.FindStatusCondition(conditions, "AsWritten"); {
			case says == nil:
				created := o.GetCreationTimestamp()
				one.Created = &created
			case says.Status != metav1.ConditionUnknown || says.Reason != "NotCompared":
				return
			default:
				one.Since = &says.LastTransitionTime
			}
			if ready := meta.FindStatusCondition(conditions, "Ready"); ready != nil {
				one.Ready = ready.Message
			}
			all = append(all, one)
		}
		for i := range components.Computes {
			o := &components.Computes[i]
			add("ChoCompute", o, o.Status.Conditions, nil)
		}
		for i := range components.Databases {
			o := &components.Databases[i]
			add("ChoDatabase", o, o.Status.Conditions, o.Status.ArchivedAt)
		}
		for i := range components.Queues {
			o := &components.Queues[i]
			add("ChoQueue", o, o.Status.Conditions, o.Status.ArchivedAt)
		}
		for i := range components.Caches {
			o := &components.Caches[i]
			add("ChoCache", o, o.Status.Conditions, o.Status.ArchivedAt)
		}
		for i := range components.Storages {
			o := &components.Storages[i]
			add("ChoStorage", o, o.Status.Conditions, o.Status.ArchivedAt)
		}
	}
	slices.SortFunc(all, func(a, b notCompared) int { return cmp.Compare(a.Name, b.Name) })
	return all
}

// soonCompared is how long chorister may need until it has compared what it has just made. It looks once a minute, and can say only at the
// look after the one that made something that it is right.
const soonCompared = 5 * time.Minute

const (
	cannotCompare     = "It has no complete record of what it made for it, or can't read what is there"
	cannotCompareThen = "It had no complete record of what it made for it, or couldn't read what was there"
)

const notComparedTitle = "Whether somebody changed what chorister made for a component in production"

// findComparedAgain is for what the log says of times that are over. findNotCompared has the rest, from the components themselves.
func (s *summary) findComparedAgain(f *findings, all []*episode) {
	byName := map[string][]*episode{}
	for _, e := range all {
		if e.ended() {
			byName[e.name] = append(byName[e.name], e)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		times, seen := make([]string, 0, len(byName[name])), make([]uint64, 0, 2*len(byName[name]))
		for _, e := range byName[name] {
			one := e.finding(notPromoted, "", "")
			when := "until " + at(one.until) + ", and no event says since when"
			if !one.noStart {
				when = "from " + at(one.from) + " to " + after(one.from, one.until)
			}
			times, seen = append(times, when+one.detail), append(seen, one.events...)
		}
		const most = 5
		text := strings.TrimPrefix(name, "Not compared ") + ": chorister couldn't compare it " + strings.Join(times[:min(len(times), most)], "; ")
		if more := len(times) - most; more > 0 {
			text += fmt.Sprintf("; and %d times more", more)
		}
		var look []string
		if len(seen) > 0 {
			look = append(look, eventNumbers(seen))
		}
		f.doubt(notComparedTitle, text+". "+cannotCompareThen+". So a change of it in that time can be missing in the audit log and in this summary", look...)
	}
}

// findNotCompared names what chorister can't judge, or whoever reads the bundle takes it that nobody changed anything there.
func (s *summary) findNotCompared(f *findings) {
	if s.c.declared == nil {
		return
	}
	for _, one := range s.c.declared.NotCompared {
		name := one.Name
		if one.Archived != nil {
			name += ", archived since " + at(one.Archived.Time)
		}
		var text string
		// Only a time that has come leaves something out: anybody who writes the status can put one there that is still to come.
		age := time.Duration(-1)
		if since := cmp.Or(one.Since, one.Created); since != nil {
			age = s.m.CollectedAt.Sub(since.Time)
		}
		switch {
		case one.Problem != "":
			text = fmt.Sprintf("namespace %s: nobody could read here which components are in it and what chorister says about them: %s", name, one.Problem)
		case one.Refused != "":
			f.doubt(notComparedTitle, one.Refused+". So a change of anything in it can be missing in the audit log and in this summary, "+
				"and what is in it, also its ChoNetworks, is missing in this evidence", applicationFile)
			continue
		case age >= 0 && age < soonCompared:
			continue
		case one.Since == nil:
			text = name + ": nothing says that chorister ever compared it"
		case age < 0:
			text = fmt.Sprintf("%s: chorister can't compare it, and nobody knows since when: its status names %s, which was still to come. "+cannotCompare, name, at(one.Since.Time))
		default:
			text = fmt.Sprintf("%s: since %s chorister can't compare it. "+cannotCompare, name, at(one.Since.Time))
		}
		text += ". So a change of it can be missing in the audit log and in this summary"
		if ready := strings.TrimSuffix(one.Ready, "."); ready != "" {
			text += ". What the component says about itself: " + ready
		}
		f.doubt(notComparedTitle, text, applicationFile)
	}
}
