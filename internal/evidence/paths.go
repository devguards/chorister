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
	"regexp"
	"slices"
	"strings"

	"github.com/chorister-dev/chorister/internal/access"
	"github.com/chorister-dev/chorister/internal/compiler"
)

// Part 2 has every path of the matrix. What isn't as declared stands first, each path in its own line and by the
// name that the file has. Of the rest, the ways between domains come first: they are what people declare. What every
// program may do, such as looking up names, is one line for each reason.

// ways are the tables of part 2, in their order.
type ways int

const (
	notAsDeclared ways = iota
	betweenDomains
	withOutside
	fromCluster
	inside
)

var wayTitles = []struct{ title, about string }{
	notAsDeclared:  {"Not as declared", ""},
	betweenDomains: {"From one domain to another", "Also to and from the domains of other applications."},
	withOutside:    {"To and from the world outside", ""},
	fromCluster:    {"What programs need from the cluster", "chorister opens these by itself where programs need them."},
	inside:         {"Inside one domain or sandbox", "Programs in the same domain, or in the same sandbox, may reach each other."},
}

// wayOf goes by what the path is declared with. What has a reason that this doesn't know is with the
// world outside, where people look.
func wayOf(r *access.Row) ways {
	if r.Verdict != access.Open {
		return notAsDeclared
	}
	by := func(prefixes ...string) func(string) bool {
		return func(reason string) bool {
			return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(reason, p) })
		}
	}
	outside := !strings.ContainsAny(r.To, "/ ") // The name of a host. Pods have a place in front, or "(all pods)" behind.
	switch {
	case slices.ContainsFunc(r.DeclaredBy, by("consumes of ", "link ")):
		return betweenDomains
	case slices.ContainsFunc(r.DeclaredBy, by("same domain", "same sandbox")):
		return inside
	case len(r.DeclaredBy) > 0 && !slices.ContainsFunc(r.DeclaredBy, func(reason string) bool {
		return !by("dns", "ChoDatabase, ", "metrics of ")(reason) && (outside || !by("databaseBackups of ")(reason))
	}):
		return fromCluster
	}
	return withOutside
}

var databasePart = regexp.MustCompile("^([^/ ]+)/(" + strings.Join(compiler.DatabasePods, "|") + ")( .*)?$")

// whoIs calls the pods that StackGres makes by what they are for. Nobody else may read their labels.
func whoIs(name string) string {
	switch part := databasePart.FindStringSubmatch(name); {
	case part == nil:
		return name
	case part[2] == compiler.DatabasePods[0]:
		return "the databases of " + part[1]
	default:
		return "what starts the backups of the databases in " + part[1]
	}
}

// pathTables writes them. Paths that are open as declared, with the same target for the same reason, are one line.
func (s *summary) pathTables(m *access.Matrix) {
	type line struct {
		to, ports, by string
		from          []string
	}
	var wrong [][]string
	lines := map[ways][]*line{}
	verdicts := map[access.Verdict]string{access.NotDeclared: "**YES, NOT DECLARED**", access.Closed: "**no, though declared**", access.Unknown: "**unknown**"}
	for i := range m.Rows {
		r := &m.Rows[i]
		way := wayOf(r)
		if way == notAsDeclared {
			wrong = append(wrong, []string{text(r.From), text(r.To), portsText(r), verdicts[r.Verdict], texts(r.DeclaredBy)})
			continue
		}
		one := line{to: whoIs(r.To), ports: portsText(r), by: texts(r.DeclaredBy)}
		if way == inside {
			one.to = "the same place"
		}
		at := slices.IndexFunc(lines[way], func(l *line) bool { return l.to == one.to && l.ports == one.ports && l.by == one.by })
		if at < 0 {
			at, lines[way] = len(lines[way]), append(lines[way], &one)
		}
		if from := lines[way][at]; !slices.Contains(from.from, whoIs(r.From)) {
			from.from = append(from.from, whoIs(r.From))
		}
	}
	for way, about := range wayTitles {
		way := ways(way)
		none := len(lines[way]) == 0
		if way == notAsDeclared && len(wrong) == 0 || none && (way == fromCluster || way == inside) {
			continue
		}
		s.line("### %s\n", about.title)
		switch {
		case way == notAsDeclared:
			s.table([]string{"From", "To", "Port", "Open", "Declared by"}, wrong)
			continue
		case none:
			s.line("No such way is open as declared.\n")
			continue
		case about.about != "":
			s.line("%s\n", about.about)
		}
		rows := make([][]string, 0, len(lines[way]))
		for _, l := range lines[way] {
			rows = append(rows, []string{texts(l.from), text(l.to), l.ports, l.by})
		}
		s.table([]string{"From", "To", "Port", "Declared by"}, rows)
	}
	s.sayTerms(m)
}

// terms explains what stands in the last column, if it does.
var terms = []struct{ in, term, says string }{
	{"consumes of ", "**consumes** and **supplies**", "a domain asks for something, and another one offers it. The way is open only if both do."},
	{"link ", "**link**", "the same between two applications: one asks for it in a link, and a domain of the other one offers it."},
	{"port 5432 of its Service", "**port 5432 of its Service**", "programs call a database on port 5432. In front of the database stands a program that takes these calls on port 6432, " +
		"and that is the port the network policies see. Both numbers are the same way in."},
	{" (read)", "**(read)**", "the login that the programs of this domain have to that database. It may read all its tables and change nothing."},
	{" (write)", "**(write)**", "the login that the programs of this domain have to that database. It may read all its tables, and add, change and delete what is in them."},
	{"ChoNetwork ", "**ChoNetwork**", "the object that somebody declares a way to or from the internet with."},
	{"dns", "**dns**", "looking up the address that belongs to a name. kube-dns is the program of the cluster that answers."},
	{"ChoDatabase, ", "**ChoDatabase, which needs the API server to run**", "what keeps a database running and starts its backups writes into the cluster how that goes, such as which copy of the database is the main one."},
	{"databaseBackups of ", "**databaseBackups of the ChoCluster**", "the setting for the whole cluster that says where backups of databases go."},
	{"metrics of ", "**metrics of**", "the monitoring of the cluster reads figures from this program, such as how busy it is."},
}

func (s *summary) sayTerms(m *access.Matrix) {
	var items []string
	for _, t := range terms {
		if slices.ContainsFunc(m.Rows, func(r access.Row) bool {
			return slices.ContainsFunc(r.DeclaredBy, func(by string) bool {
				return strings.HasPrefix(by, t.in) || t.in != "dns" && strings.Contains(by, " "+strings.TrimPrefix(t.in, " "))
			})
		}) {
			items = append(items, t.term+": "+t.says)
		}
	}
	if len(items) > 0 {
		s.line("What the last column means:\n")
		s.list(items)
	}
}
