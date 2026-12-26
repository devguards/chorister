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

package opening

import (
	"maps"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"

	"github.com/chorister-dev/chorister/internal/redact"
)

// An application names others at the other end of its links. What somebody approved is a link to one
// of them, and not to whatever has its name after it was deleted: anybody could make that one, with
// approvers of their choice.

// names returns the other applications that c has a way to or from.
func (c Content) names() []string { return slices.Sorted(maps.Keys(c.named())) }

func (c Content) named() map[string]bool {
	names := map[string]bool{}
	for _, link := range c.Links {
		names[link.Target] = true
	}
	for _, d := range c.Domains {
		if d.Supplies != nil {
			for _, consumer := range d.Supplies.Consumers {
				names[consumer.Application] = true
			}
		}
	}
	return names
}

// Names tells whether app declares a way to or from the application called other.
func Names(app *choristerv1alpha1.ChoApplication, other string) bool {
	return Wanted(app).named()[other]
}

// Without returns c without the ways to and from the other applications with these names.
func (c Content) Without(others ...string) Content {
	gone := setOf(others)
	c.Links = slices.DeleteFunc(slices.Clone(c.Links), func(l choristerv1alpha1.LinkSpec) bool { return gone[l.Target] })
	c.Domains = slices.Clone(c.Domains)
	for i, d := range c.Domains {
		if d.Supplies != nil {
			supplies := d.Supplies.DeepCopy()
			supplies.Consumers = slices.DeleteFunc(supplies.Consumers, func(s choristerv1alpha1.SupplyConsumer) bool { return gone[s.Application] })
			c.Domains[i].Supplies = supplies
		}
	}
	c.Others = maps.Clone(c.Others)
	maps.DeleteFunc(c.Others, func(name, _ string) bool { return gone[name] })
	return c
}

// approve notes which application each way of c to or from another one is for, by the name and the UID of each.
func (c *Content) approve(others map[string]string) {
	named := c.named()
	for name, uid := range others {
		if !named[name] {
			continue
		}
		if c.Others == nil {
			c.Others = map[string]string{}
		}
		c.Others[name] = uid
	}
}

// isFor tells whether what c has about the application called name was approved for the one with uid.
func (c Content) isFor(name, uid string) bool {
	return !c.named()[name] || c.Others[name] == uid
}

// Stranger is an application that nobody approved a link with, although one with its name is approved.
type Stranger struct {
	choristerv1alpha1.OtherApplication
	// Before is the UID of the one that it was approved for, or empty if there was none yet.
	Before string
}

// Writers names who wrote it.
func (s Stranger) Writers() string { return redact.Join(s.writers(), ", ") }

func (s Stranger) writers() []string {
	var names []string
	if s.Unknown { // First, because Some may leave out the last.
		names = append(names, "somebody whom chorister doesn't know")
	}
	return append(names, s.WrittenBy...)
}

// Reason says why a link with it has to be approved again.
func (s Stranger) Reason() string {
	made := redact.Sprintf("was made at %s, and made or changed by %s", s.Since.UTC().Format(time.RFC3339), Some(s.writers(), ", "))
	if s.Before == "" {
		return redact.Sprintf("When somebody approved a link with %s, there was no application of that name. This one %s.", s.Name, made)
	}
	return redact.Sprintf("The application %s isn't the one that a link was approved for: that was deleted, and this one %s.", s.Name, made)
}

// know returns s without what was approved for another application than the one that has its name now.
// Whoever made the new one wrote what waits because of that.
func (s stand) know(in *choristerv1alpha1.InForce) stand {
	if in == nil {
		return s
	}
	named, gone, known := s.content.named(), []string(nil), setOf(s.authors)
	s.authors, s.others = slices.Clone(s.authors), maps.Clone(s.others)
	for _, other := range in.Others {
		if !named[other.Name] || s.content.Others[other.Name] == other.UID {
			continue
		}
		s.strangers = append(s.strangers, Stranger{other, s.content.Others[other.Name]})
		gone, named[other.Name] = append(gone, other.Name), false
		if s.others == nil {
			s.others = map[string]string{}
		}
		for _, author := range other.WrittenBy {
			if !known[author] {
				s.authors, s.others[author], known[author] = append(s.authors, author), other.Name, true
			}
		}
		s.unknown = s.unknown || other.Unknown
		if s.since.IsZero() || other.Since.Time.Before(s.since) {
			s.since = other.Since.Time
		}
	}
	if len(gone) > 0 {
		s.content = s.content.Without(gone...)
		slices.Sort(s.authors)
	}
	return s
}

// Agreed tells whether what is approved on either side is for the other one of these two applications.
// status.inForce.others can be behind that for a moment.
func Agreed(app, other *choristerv1alpha1.ChoApplication) bool {
	return standing(app, !Broken(app)).content.isFor(other.Name, string(other.UID)) &&
		standing(other, !Broken(other)).content.isFor(app.Name, string(app.UID))
}

// Others returns status.inForce.others for app, if all are the applications in its namespace now. One
// that is gone stays, so that nothing has to be approved because of that alone.
func Others(app *choristerv1alpha1.ChoApplication, all []choristerv1alpha1.ChoApplication) []choristerv1alpha1.OtherApplication {
	var before, now []choristerv1alpha1.OtherApplication
	if app.Status.InForce != nil {
		before = app.Status.InForce.Others
	}
	for _, name := range Wanted(app).names() {
		called := func(o choristerv1alpha1.OtherApplication) bool { return o.Name == name }
		i := slices.IndexFunc(all, func(a choristerv1alpha1.ChoApplication) bool { return a.Name == name && a.Namespace == app.Namespace })
		j := slices.IndexFunc(before, called)
		switch {
		case i >= 0 && (j < 0 || before[j].UID != string(all[i].UID)):
			other := choristerv1alpha1.OtherApplication{Name: name, UID: string(all[i].UID), Unknown: true, Since: metav1.NewTime(all[i].CreationTimestamp.UTC())}
			if t, good := trailOf(&all[i], true); good {
				other.WrittenBy, other.Unknown = slices.Clone(t.Authors), t.Unknown || t.Made == ""
				// Its authors begin anew when nothing waits there. Whoever made it stays, whenever this looks.
				if t.Made != "" && !slices.Contains(other.WrittenBy, t.Made) {
					other.WrittenBy = append(other.WrittenBy, t.Made)
					slices.Sort(other.WrittenBy)
				}
			}
			now = append(now, other)
		case j >= 0:
			now = append(now, before[j])
		}
	}
	return now
}

// Replaced returns the applications that have the name of another one now, for which something of app was approved.
func Replaced(app *choristerv1alpha1.ChoApplication) []Stranger {
	return standing(app, !Broken(app)).strangers
}
