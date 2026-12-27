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
// Package access compares what applications declare with what the network policies in the
// cluster allow.
package access

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/redact"
)

// Verdict is the result for one path.
type Verdict string

const (
	Open        Verdict = "declared-and-open"
	Closed      Verdict = "declared-but-closed"
	NotDeclared Verdict = "OPEN-BUT-NOT-DECLARED"
	Unknown     Verdict = "unknown"
)

// Input is everything the comparison needs. It reads nothing itself.
type Input struct {
	// App is the application with what is in force of it. What somebody declared and nobody
	// approved is closed on purpose.
	App *choristerv1alpha1.ChoApplication
	// wants is the application as it is declared. That is enough in a sandbox.
	wants *choristerv1alpha1.ChoApplication
	// Applications are the others in the namespace of App, for links.
	Applications []choristerv1alpha1.ChoApplication
	Sandboxes    []choristerv1alpha1.ChoSandbox
	Networks     []choristerv1alpha1.ChoNetwork
	// Components are those of the other kinds, to find the ones that are in the wrong namespace.
	Components []client.Object
	DNS        choristerv1alpha1.DNSSpec
	Databases  compiler.Databases
	Metrics    compiler.Metrics

	Namespaces      []corev1.Namespace
	Pods            []corev1.Pod
	NetworkPolicies []networkingv1.NetworkPolicy
	// CiliumPolicies holds both kinds: with a namespace and for the whole cluster.
	CiliumPolicies []unstructured.Unstructured

	// NotEnforced says why the policies count for nothing, where that is known.
	NotEnforced []NotEnforced
	// Unchecked says what couldn't be found out, each with the reason.
	Unchecked []string
	// Notes says where something else had to do in place of a look at the cluster.
	Notes []string

	// policies are all policies as readPolicies returns them, if somebody did that already.
	policies []policy
}

// NotEnforced is a reason why the policies count for nothing on some nodes, or on all.
type NotEnforced struct {
	Why   string
	Nodes []string
}

func (n *NotEnforced) where() string {
	if more := len(n.Nodes) - 5; more > 0 {
		return fmt.Sprintf("the nodes %s and %d more", redact.Join(n.Nodes[:5], ", "), more)
	}
	if len(n.Nodes) == 1 {
		return "the node " + n.Nodes[0]
	}
	return "the nodes " + redact.Join(n.Nodes, ", ")
}

// readPolicies brings the policies of all kinds into one form.
func (in *Input) readPolicies() []policy {
	policies := make([]policy, 0, len(in.NetworkPolicies)+len(in.CiliumPolicies))
	for i := range in.NetworkPolicies {
		policies = append(policies, readNetworkPolicy(&in.NetworkPolicies[i]))
	}
	for i := range in.CiliumPolicies {
		policies = append(policies, readCiliumPolicy(&in.CiliumPolicies[i])...)
	}
	slices.SortStableFunc(policies, func(a, b policy) int { return cmp.Compare(a.name, b.name) })
	return policies
}

// Matrix is what an application declares next to what is open. Traffic that isn't
// declared and is closed has no row.
type Matrix struct {
	Application string `json:"application"`
	Rows        []Row  `json:"rows"`
	// NotAgreed are wishes of one side that the other side doesn't agree to, and
	// declarations that aren't valid. They open nothing.
	NotAgreed []string `json:"notAgreed"`
	// OnNodeNetwork are the pods that use the network of their node. No network policy
	// applies to them, and each reaches every pod on its node.
	OnNodeNetwork []string `json:"onNodeNetwork"`
	// Unchecked is what couldn't be judged at all. Each makes the result incomplete.
	Unchecked []string `json:"unchecked"`
	// Notes are what the comparison can't show, and where it had to go by something else.
	Notes []string `json:"notes"`
	// Ends says which pods run now at the ends in the rows.
	Ends []End `json:"ends"`
	// Compared counts the pairs of ends that were looked at in both directions.
	Compared int `json:"compared"`
}

// End is one end of a path in a row.
type End struct {
	Name string   `json:"name"`
	Pods []string `json:"pods"`
}

// Row is one path.
type Row struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Ports are like "TCP 8080", or "everything".
	Ports string `json:"ports"`
	// Only names the requests that get through, if not all do.
	Only       []string `json:"only,omitempty"`
	DeclaredBy []string `json:"declaredBy,omitempty"`
	// AllowedBy names the policies that open the path. For one that is closed or
	// unknown, Why says more.
	AllowedBy []string `json:"allowedBy,omitempty"`
	Verdict   Verdict  `json:"verdict"`
	Why       string   `json:"why,omitempty"`
	// NoPods says that no such pod runs now at one of the ends.
	NoPods bool `json:"noPodsNow,omitempty"`
	// isolated says that the path is closed because somebody isolated a domain.
	isolated bool
	// waits says that it is closed because the database doesn't know the login of the consumer yet.
	waits bool
	// unrecorded says that it is closed because the audit log doesn't have yet what declares it.
	unrecorded bool
}

// anywhere is the other end of a pod that no policy applies to.
const anywhere = "anywhere"

// Counts are the numbers of a matrix.
type Counts struct{ Open, Closed, NotDeclared, Unknown int }

// Count counts the rows by verdict. What couldn't be checked counts as unknown.
func (m *Matrix) Count() Counts {
	c := Counts{Unknown: len(m.Unchecked)}
	for i := range m.Rows {
		switch m.Rows[i].Verdict {
		case Open:
			c.Open++
		case Closed:
			c.Closed++
		case NotDeclared:
			c.NotDeclared++
		default:
			c.Unknown++
		}
	}
	return c
}

// Differences are the lines for people about everything that isn't as declared, the worst
// first.
func (m *Matrix) Differences() []string {
	var lines []string
	for i := range m.Rows {
		if m.Rows[i].Verdict != Open {
			lines = append(lines, m.Rows[i].String())
		}
	}
	for _, reason := range m.Unchecked {
		lines = append(lines, "not checked: "+reason)
	}
	return lines
}

func (r *Row) String() string {
	text := fmt.Sprintf("%s: %s -> %s, %s", r.Verdict, r.From, r.To, r.Ports)
	if len(r.Only) > 0 {
		text += " (" + redact.Join(r.Only, ", ") + ")"
	}
	if len(r.AllowedBy) > 0 {
		text += ", allowed by " + redact.Join(r.AllowedBy, " and ")
	}
	if r.Why != "" {
		text += ": " + r.Why
	}
	return text
}

var notes = []string{
	"The node a pod runs on always gets in, because Kubernetes checks the health of pods from there. So does whoever has access to that node.",
	"A host outside the cluster is recognised by its address. Other hosts on the same address can be reached too.",
	"Cilium counts with the settings that its agents started with. What somebody changed inside a running agent, from its pod or its node, can't be seen here. It ends when the agent restarts.",
	"Ingress from the internet also needs a route at the gateway. This compares what the network lets through.",
}

// Compare compares what an application declares with what the policies allow: into, out of
// and between the namespaces of its domains and sandboxes.
func Compare(in *Input) *Matrix {
	m := &Matrix{Application: in.App.Name, Rows: []Row{}, NotAgreed: []string{}, OnNodeNetwork: []string{},
		Unchecked: slices.Clone(in.Unchecked), Notes: slices.Concat(notes, in.Notes)}
	mine, missing := ownNamespaces(in)
	m.Unchecked = append(m.Unchecked, missing...)
	if m.Unchecked == nil {
		m.Unchecked = []string{}
	}
	declared, notAgreed := declarations(in, mine)
	m.NotAgreed = append(m.NotAgreed, notAgreed...)

	for i := range in.Pods {
		pod := &in.Pods[i]
		if !pod.Spec.HostNetwork || finished(pod) {
			continue
		}
		m.OnNodeNetwork = append(m.OnNodeNetwork, fmt.Sprintf("%s/%s on %s", pod.Namespace, pod.Name, pod.Spec.NodeName))
		if mine[pod.Namespace] != "" {
			m.Rows = append(m.Rows, Row{From: pod.Namespace + "/" + pod.Name, To: anywhere, Ports: everything, Verdict: NotDeclared,
				Why: "the pod uses the network of its node, where no policy applies"})
		}
	}
	slices.Sort(m.OnNodeNetwork)
	for _, n := range in.NotEnforced {
		m.Rows = append(m.Rows, Row{From: anywhere, To: "every domain's pods on " + n.where(), Ports: everything, Verdict: NotDeclared, Why: n.Why})
	}
	if len(mine) == 0 {
		return m
	}

	policies := in.policies
	if policies == nil {
		policies = in.readPolicies()
	}
	inside, outside := findParties(in, policies, mine, declared)

	c := &comparison{declared: declared, egress: map[*party]*side{}, ingress: map[*party]*side{}}
	for _, p := range slices.Concat(inside, outside) {
		c.egress[p] = sideOf(p, policies, func(p *policy) *rules { return &p.egress })
		c.ingress[p] = sideOf(p, policies, func(p *policy) *rules { return &p.ingress })
	}
	var paths []path
	add := func(from, to *party) {
		m.Compared++
		paths = append(paths, path{from: from, to: to, found: c.compare(from, to)})
	}
	for _, p := range inside {
		for _, other := range inside {
			add(p, other)
		}
		for _, other := range outside {
			add(p, other)
			if other.entity != "host" && other.host == "" { // See notes: a node gets in to its pods.
				add(other, p)
			}
		}
	}
	m.Rows = append(m.Rows, fold(paths)...)
	m.Ends = ends(m.Rows, slices.Concat(inside, outside))
	order := []Verdict{NotDeclared, Unknown, Closed, Open}
	slices.SortStableFunc(m.Rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(slices.Index(order, a.Verdict), slices.Index(order, b.Verdict)),
			cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Ports, b.Ports))
	})
	return m
}

// comparison holds what is needed to judge one pair of ends.
type comparison struct {
	declared        []declaration
	egress, ingress map[*party]*side
}

// side is what the policies say about one end, in one direction.
type side struct {
	closes answer // whether it only accepts what is allowed
	closer string // a policy that closes it
	rules  []appliedRule
}

type appliedRule struct {
	*rule
	policy  string
	applies answer
}

func sideOf(p *party, policies []policy, direction func(*policy) *rules) *side {
	s := &side{}
	if !p.isPod() {
		return s
	}
	for i := range policies {
		applies := policies[i].subject.matches(p.labels)
		if applies == no {
			continue
		}
		r := direction(&policies[i])
		if r.closes && applies > s.closes {
			s.closes, s.closer = applies, policies[i].name
		}
		for j := range r.list {
			s.rules = append(s.rules, appliedRule{&r.list[j], policies[i].name, applies})
		}
	}
	return s
}

// finding is the judgement on some traffic of a pair.
type finding struct {
	state     answer
	only      []string // nil means any request
	allowedBy []string
	why       string
}

// against returns the rules of a side that can mean the other end.
func (s *side) against(other *party) *side {
	narrow := &side{closes: s.closes, closer: s.closer}
	for _, r := range s.rules {
		matched := no
		switch {
		case r.anywhere:
			matched = maybe
		case r.anyPeer:
			matched = yes
		default:
			for i := range r.peers {
				matched = max(matched, r.peers[i].matches(other))
			}
		}
		if matched != no {
			r.applies = min(r.applies, matched)
			narrow.rules = append(narrow.rules, r)
		}
	}
	return narrow
}

// judge judges one port of one protocol. to is the end that listens there.
func (s *side) judge(protocol string, port int, to *party) finding {
	open, plain, doubted, perhapsDenied := no, false, "", ""
	var limits, by []string
	for _, r := range s.rules {
		matched, limited := r.applies, r.ports != nil && !r.anywhere
		var limit []string
		if limited {
			ports := no
			unlimited := false
			for i := range r.ports {
				one := r.ports[i].matches(protocol, port, to)
				ports = max(ports, one)
				if one == yes {
					unlimited = unlimited || r.ports[i].limit == nil
					limit = append(limit, r.ports[i].limit...)
				}
			}
			matched, limited = min(matched, ports), !unlimited
		}
		if matched == no {
			continue
		}
		if r.doubt != "" {
			matched = maybe
		}
		if matched == maybe {
			reason := cmp.Or(r.doubt, "nobody can tell whether it applies")
			if r.deny {
				perhapsDenied = r.policy + " may refuse it: " + reason
			} else {
				doubted = r.policy + " may allow it: " + reason
			}
			continue
		}
		if r.deny {
			return finding{state: no, why: r.policy + " refuses it"}
		}
		open = yes
		by = addOnce(by, r.policy)
		plain = plain || !limited
		for _, item := range limit {
			limits = addOnce(limits, item)
		}
	}
	result := finding{state: yes, allowedBy: by}
	switch {
	case s.closes == no:
	case open == yes:
		if plain {
			limits = widen(limits)
		}
		slices.Sort(limits)
		result.only = limits
	case s.closes == maybe:
		result.state, result.why = maybe, s.closer+" may close it"
	case doubted != "":
		result.state, result.why = maybe, doubted
	default:
		return finding{state: no, why: "no policy allows it"}
	}
	if perhapsDenied != "" {
		result.state, result.why = maybe, perhapsDenied
	}
	return result
}

// widen says what is left of limits when another rule allows the same traffic without any.
// The port stays behind Cilium's proxy, which then lets every request through, but still
// nothing that isn't a request. Seen with HTTP and DNS on Cilium 1.18.
func widen(limits []string) []string {
	var wide []string
	for _, limit := range limits {
		switch {
		case strings.HasPrefix(limit, anyRequest):
			wide = addOnce(wide, anyRequest)
		case strings.HasPrefix(limit, lookupOf("")):
			wide = addOnce(wide, lookupOf("*"))
		default:
			return nil
		}
	}
	return wide
}

func (p *portRange) matches(protocol string, port int, to *party) answer {
	if p.protocol != protocol {
		return no
	}
	if p.name == "" {
		return is(p.first <= port && port <= p.last)
	}
	if !to.isPod() {
		return no
	}
	numbers := to.ports[p.name]
	if len(to.running) == 0 {
		return maybe // A pod can give this name to any port.
	}
	return is(slices.ContainsFunc(numbers, func(n portRange) bool { return n.protocol == protocol && n.first == port }))
}

// outcome is a finding for a range of ports, next to what is declared.
type outcome struct {
	protocol    string
	first, last int
	row         Row // without the ends and the ports
}

// compare judges all traffic from one end to the other. Between two ports that a rule or
// a declaration names, nothing changes, so one of them stands for all.
func (c *comparison) compare(from, to *party) []outcome {
	egress, ingress := c.egress[from].against(to), c.ingress[to].against(from)
	var declared []*declaration
	for i := range c.declared {
		if c.declared[i].matches(from, to) {
			declared = append(declared, &c.declared[i])
		}
	}
	if len(declared) == 0 && (egress.closes == yes && len(egress.rules) == 0 || ingress.closes == yes && len(ingress.rules) == 0) {
		return nil
	}
	starts := map[string][]int{}
	mark := func(p *portRange) {
		if p.name == "" {
			starts[p.protocol] = append(starts[p.protocol], p.first, p.last+1)
			return
		}
		for _, numbers := range to.ports {
			for _, n := range numbers {
				starts[n.protocol] = append(starts[n.protocol], n.first, n.last+1)
			}
		}
	}
	for _, r := range slices.Concat(egress.rules, ingress.rules) {
		for i := range r.ports {
			mark(&r.ports[i])
		}
	}
	for _, d := range declared {
		for i := range d.ports {
			mark(&d.ports[i])
		}
	}
	var found []outcome
	for _, protocol := range protocols {
		list := append(starts[protocol], 1)
		slices.Sort(list)
		list = slices.Compact(list)
		for i, first := range list {
			last := maxPort
			if i+1 < len(list) {
				last = list[i+1] - 1
			}
			if first < 1 || first > maxPort {
				continue
			}
			row, relevant := judgeRow(egress.judge(protocol, first, to), ingress.judge(protocol, first, to), to, declared, protocol, first)
			if !relevant {
				continue
			}
			if n := len(found) - 1; n >= 0 && found[n].protocol == protocol && found[n].last == first-1 && sameRow(&found[n].row, &row) {
				found[n].last = last
				continue
			}
			found = append(found, outcome{protocol, first, last, row})
		}
	}
	return found
}

func sameRow(a, b *Row) bool {
	return a.Verdict == b.Verdict && a.Why == b.Why && slices.Equal(a.Only, b.Only) &&
		slices.Equal(a.DeclaredBy, b.DeclaredBy) && slices.Equal(a.AllowedBy, b.AllowedBy)
}

// judgeRow puts the two sides and the declarations together. Both sides have to allow. The
// result is false for what is closed and not declared.
func judgeRow(out, in finding, to *party, declared []*declaration, protocol string, port int) (Row, bool) {
	row := Row{}
	var expected []*declaration
	for _, d := range declared {
		if d.ports == nil || slices.ContainsFunc(d.ports, func(p portRange) bool { return p.matches(protocol, port, to) == yes }) {
			expected = append(expected, d)
			row.DeclaredBy = addOnce(row.DeclaredBy, d.by)
		}
	}
	state := min(out.state, in.state)
	if state == no {
		if len(expected) == 0 {
			return row, false
		}
		row.Verdict = Closed
		if out.state == no {
			row.Why = "on the way out " + out.why
		} else {
			row.Why = "on the way in " + in.why
		}
		if reason := expected[0].suspended; reason != "" {
			row.Why, row.isolated = reason, true
		} else if !slices.ContainsFunc(expected, func(d *declaration) bool { return !d.waits }) {
			row.Why, row.waits = "chorister opens it when the database knows the login of the consumer", true
		} else if !slices.ContainsFunc(expected, func(d *declaration) bool { return !d.unrecorded }) {
			row.Why, row.unrecorded = "chorister keeps it closed until the audit log has the latest change of what declares it", true
		}
		return row, true
	}
	for _, name := range slices.Concat(out.allowedBy, in.allowedBy) {
		row.AllowedBy = addOnce(row.AllowedBy, name)
	}
	for _, item := range slices.Concat(out.only, in.only) {
		row.Only = addOnce(row.Only, item)
	}
	if state == maybe {
		row.Verdict = Unknown
		row.Why = cmp.Or(out.why, in.why)
		return row, true
	}
	row.Verdict = NotDeclared
	for _, d := range expected {
		switch {
		case d.suspended != "":
			row.Why = cmp.Or(row.Why, "it should be closed, because "+d.suspended)
		case d.only == nil || within(out.only, d.only) || within(in.only, d.only):
			row.Verdict, row.Why = Open, ""
			return row, true
		default:
			row.Why = "only this is declared: " + redact.Join(d.only, ", ")
		}
	}
	if len(row.AllowedBy) == 0 {
		row.Why = cmp.Or(row.Why, "no policy closes it")
	}
	return row, true
}

// within tells whether a limit lets through no more than what is declared.
func within(limit, declared []string) bool {
	return limit != nil && !slices.ContainsFunc(limit, func(item string) bool {
		anyIsDeclared := strings.HasPrefix(item, anyRequest) && slices.Contains(declared, anyRequest)
		return !anyIsDeclared && !slices.Contains(declared, item)
	})
}

type path struct {
	from, to *party
	found    []outcome
}

// fold makes rows of the paths. Where it is the same for all pods of a namespace, they
// get one row together.
func fold(paths []path) []Row {
	type key struct{ from, to string }
	content := map[key]map[string]Row{} // by ends, then by what was found
	var order []key
	add := func(k key, text string, row Row) {
		if content[k] == nil {
			content[k] = map[string]Row{}
			order = append(order, k)
		}
		if known, ok := content[k][text]; ok {
			row.NoPods = row.NoPods && known.NoPods
		}
		content[k][text] = row
	}

	// The other end of a path, and all the ends it was compared with in one namespace.
	size := map[string]int{}
	seen := map[*party]bool{}
	place := map[string]string{}
	for i := range paths {
		for _, p := range []*party{paths[i].from, paths[i].to} {
			if !seen[p] {
				seen[p] = true
				place[p.name] = p.place
				size[p.place]++
			}
		}
	}
	for i := range paths {
		p := &paths[i]
		for text, row := range p.rows() {
			row.NoPods = p.from.isPod() && len(p.from.running) == 0 || p.to.isPod() && len(p.to.running) == 0
			add(key{p.from.name, p.to.name}, text, row)
		}
	}

	// First the pods that send, then those that receive.
	for _, sending := range []bool{true, false} {
		type group struct{ place, other, text string }
		members := map[group][]key{}
		var groups []group
		for _, k := range order {
			name, other := k.from, k.to
			if !sending {
				name, other = k.to, k.from
			}
			if place[name] == "" {
				continue
			}
			for _, text := range sortedKeys(content[k]) {
				g := group{place[name], other, text}
				if members[g] == nil {
					groups = append(groups, g)
				}
				members[g] = append(members[g], k)
			}
		}
		for _, g := range groups {
			if len(members[g]) < size[g.place] || size[g.place] == 1 {
				continue
			}
			row := content[members[g][0]][g.text]
			for _, k := range members[g] {
				row.NoPods = row.NoPods && content[k][g.text].NoPods
				delete(content[k], g.text)
			}
			all := key{g.place + allPods, g.other}
			if !sending {
				all = key{g.other, g.place + allPods}
			}
			add(all, g.text, row)
		}
	}

	// Pods that could be started, for which it is the same as for those that run.
	for _, k := range order {
		same := key{strings.TrimSuffix(k.from, noneRuns), strings.TrimSuffix(k.to, noneRuns)}
		for text := range content[k] {
			if _, ok := content[same][text]; ok && same != k {
				delete(content[k], text)
			}
		}
	}

	rows := make([]Row, 0, len(order))
	for _, k := range order {
		for _, text := range sortedKeys(content[k]) {
			row := content[k][text]
			row.From, row.To = k.from, k.to
			rows = append(rows, row)
		}
	}
	return rows
}

// allPods follows the name of a namespace if a row is about all pods in it.
const allPods = " (all pods)"

// ends lists the running pods behind the names in the rows.
func ends(rows []Row, parties []*party) []End {
	pods := map[string][]string{}
	for i := range rows {
		pods[rows[i].From], pods[rows[i].To] = nil, nil
	}
	for _, p := range parties {
		for _, name := range []string{p.name, p.place + allPods} {
			if _, used := pods[name]; used {
				pods[name] = append(pods[name], p.running...)
			}
		}
	}
	list := []End{}
	for _, name := range sortedKeys(pods) {
		if len(pods[name]) > 0 {
			slices.Sort(pods[name])
			list = append(list, End{name, pods[name]})
		}
	}
	return list
}

const everything = "everything"

// rows returns what was found on a path. Ports for which the same was found share a row.
func (p *path) rows() map[string]Row {
	rows := map[string]Row{}
	for i := range p.found {
		o := &p.found[i]
		text := o.protocol
		switch {
		case o.first == 1 && o.last == maxPort:
			text += " all"
		case o.first == o.last:
			text += fmt.Sprintf(" %d", o.first)
		default:
			text += fmt.Sprintf(" %d-%d", o.first, o.last)
		}
		same := false
		for key, row := range rows {
			if sameRow(&row, &o.row) {
				row.Ports += ", " + text
				rows[key] = row
				same = true
				break
			}
		}
		if !same {
			o.row.Ports = text
			rows[fmt.Sprint(i)] = o.row
		}
	}
	named := make(map[string]Row, len(rows))
	for _, row := range rows {
		row.Ports = strings.Replace(row.Ports, "TCP all, UDP all, SCTP all, ICMP all", everything, 1)
		row.Ports = strings.Replace(row.Ports, "ICMP all", "ICMP", 1)
		named[fmt.Sprintf("%v", []any{row.Verdict, row.Ports, row.Only, row.DeclaredBy, row.AllowedBy, row.Why})] = row
	}
	return named
}
