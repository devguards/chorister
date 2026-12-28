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
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/redact"
)

// notLogged is an event that chorister keeps in the status of an object until the audit log has it. While Loki is down, or if the same thing
// comes again and again, that is the only place that tells of it.
type notLogged struct {
	// In is the object, as "kind namespace/name".
	In string `json:"in"`
	// Event is null if Problem says why nobody can read it.
	Event   *audit.Event `json:"event"`
	Problem string       `json:"problem,omitempty"`
}

// notLoggedIn returns what waits in the status of an object, with what chorister holds back because it came too often.
func notLoggedIn(kind string, o client.Object, audited *choristerv1alpha1.AuditedState, rules *choristerv1alpha1.NetworkRules) (all []notLogged) {
	var waiting []string
	held := func(repeated map[string]choristerv1alpha1.RepeatedChange) {
		for _, thing := range slices.Sorted(maps.Keys(repeated)) {
			waiting = append(waiting, repeated[thing].Held)
		}
	}
	if audited != nil {
		waiting = slices.Clone(audited.Pending)
		held(audited.Repeated)
	}
	if rules != nil {
		held(rules.Repeated)
	}
	for _, line := range waiting {
		if line == "" {
			continue
		}
		one := notLogged{In: kind + " " + strings.TrimPrefix(o.GetNamespace()+"/"+o.GetName(), "/")}
		if e, err := audit.Unpack(line); err != nil {
			one.Problem = redact.Text(err.Error())
		} else {
			one.Event = &e
		}
		all = append(all, one)
	}
	return all
}

// collectNotLogged looks at everything that is about the application and has a status with such events.
func collectNotLogged(all *declared, memberships []choristerv1alpha1.ChoDomainMembership, promotions []choristerv1alpha1.ChoPromotionRequest) (found []notLogged) {
	found = notLoggedIn("ChoApplication", &all.Application, all.Application.Status.Audited, all.Application.Status.Rules)
	for i := range all.Sandboxes {
		found = append(found, notLoggedIn("ChoSandbox", &all.Sandboxes[i], all.Sandboxes[i].Status.Audited, all.Sandboxes[i].Status.Rules)...)
	}
	for i := range all.Networks {
		found = append(found, notLoggedIn("ChoNetwork", &all.Networks[i], all.Networks[i].Status.Audited, all.Networks[i].Status.Rules)...)
	}
	for i := range memberships {
		found = append(found, notLoggedIn("ChoDomainMembership", &memberships[i], memberships[i].Status.Audited, nil)...)
	}
	for i := range promotions {
		found = append(found, notLoggedIn("ChoPromotionRequest", &promotions[i], promotions[i].Status.Audited, nil)...)
	}
	return found
}

const notLoggedTitle = "What chorister has noted and the audit log doesn't have yet"

// findNotLogged names the events that only a status has. What they say isn't among the other findings: anybody who can write the status can put
// one there about somebody else, and only chorister can tell those from its own.
func (s *summary) findNotLogged(f *findings) {
	if s.c.declared == nil {
		return
	}
	var inLog []audit.Record
	if s.c.log != nil {
		inLog = append(s.c.log.EarlierRecords(), s.c.log.Records()...)
	}
	by := map[string][]string{}
	all := s.c.declared.NotLogged
	if s.c.declared.Cluster != nil {
		all = slices.Concat(all, s.c.declared.Cluster.NotLogged)
	}
	for _, one := range all {
		if one.Event == nil {
			by[one.In] = append(by[one.In], "one that nobody can read: "+one.Problem)
			continue
		}
		// Shortly after chorister wrote one into the log, its status can still have it.
		if e := one.Event; (e.Application == "" || e.Application == s.m.Application) && !slices.ContainsFunc(inLog, func(r audit.Record) bool {
			return r.Action == e.Action && r.Resource == e.Resource && r.Timestamp.Equal(e.Timestamp)
		}) {
			by[one.In] = append(by[one.In], sayNotLogged(e))
		}
	}
	for _, in := range slices.Sorted(maps.Keys(by)) {
		f.doubt(notLoggedTitle, fmt.Sprintf("%s: %s in its status, and not in the audit log of this bundle: %s. "+
			"chorister puts them there when Loki takes them, and only if it wrote them itself. Nobody can tell that from here, so no other finding goes by them. "+
			applicationFile+" has all that they say, under notLogged", in, number(len(by[in]), "event is", "events are"), some(by[in], 5)), applicationFile)
	}
}

// sayNotLogged names nobody: nothing in the bundle shows that chorister wrote the event.
func sayNotLogged(e *audit.Event) string {
	about := e.Resource
	for _, kind := range remarkable {
		if name := e.Details[kind.detail]; (e.Action == kind.found || e.Action == kind.gone) && name != "" {
			about = name
		}
	}
	said := fmt.Sprintf("%s about %s at %s", e.Action, about, at(e.Timestamp.In(time.UTC)))
	if repeated := e.Details["repeated"]; repeated != "" { // It stands for all of these.
		said += " (" + repeated + ")"
	}
	return said
}
