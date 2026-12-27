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

package access

import (
	"maps"
	"slices"
	"strings"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"

	"github.com/chorister-dev/chorister/internal/redact"
)

// CauseFormat has to go up when the words of a Cause change: they tell one from another,
// and other words for the same thing would look like something new.
const CauseFormat = 2

// Cause is one reason why access isn't as declared, with all paths it is the reason for.
// The names of the ends of a path say what the policies of the whole cluster can tell
// apart, so somebody else's policy can change them. The cause stays the same.
type Cause struct {
	Verdict Verdict
	Reason  string
	// Paths can also be the nodes or pods that couldn't be checked.
	Paths []string
	// Between says where the paths are, whatever opens them: the domains or sandboxes, and
	// "elsewhere" for all that isn't the application's own.
	Between []string
	// Waits says that chorister itself keeps the paths closed until a database knows a login.
	Waits bool
	// Unrecorded says that chorister keeps the paths closed until the audit log has what declares them.
	Unrecorded bool
}

// Compare compares one application. It returns the number of paths that are open as
// declared, and the causes of all others, the worst first. That a path to or from an
// isolated domain is closed isn't among them, because somebody asked for that.
func (c *Cluster) Compare(app *choristerv1alpha1.ChoApplication) (open int, causes []Cause) {
	in := c.Input(app)
	m := Compare(in)
	mine, _ := ownNamespaces(in)
	place := func(end string) string {
		end, _, _ = strings.Cut(end, " (") // Names of ends begin with the namespace.
		end, _, _ = strings.Cut(end, "/")
		if mine[end] == "" {
			return "elsewhere"
		}
		return end
	}
	written := c.written()
	add := func(verdict Verdict, waits bool, reason string, paths ...string) *Cause {
		i := slices.IndexFunc(causes, func(c Cause) bool { return c.Verdict == verdict && c.Reason == reason })
		if i < 0 {
			i = len(causes)
			causes = append(causes, Cause{Verdict: verdict, Reason: reason, Waits: waits})
		}
		causes[i].Waits = causes[i].Waits && waits
		causes[i].Paths = append(causes[i].Paths, paths...)
		return &causes[i]
	}
	for i := range m.Rows {
		r := &m.Rows[i]
		switch {
		case r.Verdict == Open:
			open++
		case !r.isolated:
			path := r.From + " -> " + r.To + ", " + r.Ports
			if r.Verdict == Closed {
				path += ": " + r.Why
			}
			cause := add(r.Verdict, r.waits, r.Cause(func(policy string) bool { return written[policy] }), path)
			cause.Unrecorded = r.unrecorded && (len(cause.Paths) == 1 || cause.Unrecorded)
			if between := place(r.From) + " -> " + place(r.To); !slices.Contains(cause.Between, between) {
				cause.Between = append(cause.Between, between)
			}
		}
	}
	for _, reason := range m.Unchecked {
		// Nodes and pods come and go, and the reason stays the same.
		if nodes, ok := strings.CutPrefix(reason, uncheckedNodes); ok {
			add(Unknown, false, "Not checked: whether every node enforces the network policies, because an agent of Cilium isn't ready", strings.Split(nodes, ", ")...)
		} else if pod, ok := strings.CutSuffix(reason, uncheckedPod); ok {
			add(Unknown, false, "Not checked: pods that Cilium doesn't know. They may have started before Cilium: start them again", strings.TrimPrefix(pod, "pod "))
		} else if rest, ok := strings.CutPrefix(reason, uncheckedSettings); ok {
			i := strings.LastIndex(rest, ": ")
			add(Unknown, false, "Not checked: "+uncheckedSettings+rest[:i], strings.Split(rest[i+2:], ", ")...)
		} else {
			add(Unknown, false, "Not checked: "+reason)
		}
	}
	return open, causes
}

// written names the policies that chorister wrote, as AllowedBy does.
func (c *Cluster) written() map[string]bool {
	if c.ours != nil {
		return c.ours
	}
	c.ours = map[string]bool{}
	add := func(rules *choristerv1alpha1.NetworkRules) {
		if rules == nil {
			return
		}
		for key := range maps.Keys(rules.Written) {
			kind, name, _ := strings.Cut(key, "/")
			c.ours[kind+" "+name] = true
		}
	}
	for i := range c.shared.Applications {
		add(c.shared.Applications[i].Status.Rules)
	}
	for i := range c.shared.Sandboxes {
		add(c.shared.Sandboxes[i].Status.Rules)
	}
	for i := range c.shared.Networks {
		add(c.shared.Networks[i].Status.Rules)
	}
	return c.ours
}

// Cause says why a path isn't as declared: which policies of others open it, or which
// declaration doesn't work. byChorister tells whether chorister wrote a policy.
func (r *Row) Cause(byChorister func(policy string) bool) string {
	if r.Verdict == Closed {
		// Names of ends begin with the namespace.
		from, _, _ := strings.Cut(r.From, " (")
		from, _, _ = strings.Cut(from, "/")
		return "declared from " + from + " by " + redact.Join(r.DeclaredBy, " and ")
	}
	policies := slices.DeleteFunc(slices.Sorted(slices.Values(r.AllowedBy)), byChorister)
	if len(policies) == 0 {
		policies = r.AllowedBy
	} else if r.Verdict == NotDeclared {
		return redact.Join(policies, " and ")
	}
	reason := strings.Trim(redact.Join(policies, " and ")+", "+r.Why, ", ")
	if r.To == anywhere {
		reason = r.From + ": " + reason
	}
	return reason
}
