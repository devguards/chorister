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

package redact

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// writers are the packages whose texts get into the audit log, a condition or a request.
var writers = []string{"api/v1alpha1", "internal/access", "internal/approval", "internal/compiler", "internal/controller", "internal/diff", "internal/edits",
	"internal/lastbackup", "internal/opening", "internal/requirements", "internal/scanning", "internal/validation", "internal/webhook/v1alpha1"}

// forPrograms are texts there that a program reads and that have to stay as they are, by the end of the name of the file.
var forPrograms = map[string][]string{
	// What is on record. The audit log gets each on its own.
	"controller/audit_events.go":        {`strings.Join(parts, "\x00")`, `"identity=" +`, `"oidcGroup=" +`, `"owner=" +`, `"approval=" +`},
	"controller/audit_actor.go":         {`askedFact + who`},
	"controller/promotion_decisions.go": {`"approval=" + a.Approver`, `factEnded + a.Approver`},
	"controller/foreign_rights.go":      {`"owner=" + sandbox.Spec.Owner`, `"owner=" + m.Spec.Identity`},
	"controller/rules.go":               {`strings.Join([]string{name, r.uid`},
	// What is compared, or goes into a hash.
	"controller/drift.go":                 {`strings.Join([]string{stateFormat`, `namesOf(rule.changed))), ", ")`, `strings.Join([]string{namespace, change.Look`},
	"controller/chocompute_controller.go": {`strings.Join(times, ",")`},
	"controller/openings.go":              {`strings.Join(all, ",")`},
	"controller/vulnerability_monitor.go": {`t.request), "\n")`},
	"controller/database_began.go":        {`db.Spec.RestoreFrom + "@"`},
	"opening/closed.go":                   {`namesBetween`}, // names of components
	"opening/compare.go":                  {`namesBetween`},
	// Settings, SQL and annotations.
	"controller/choqueue_controller.go":       {`strings.Join(lines, "\n")`},
	"controller/database_consumers.go":        {`"/" + user`, `"'" + user`, `strings.Join(names, ", ")`, `strings.Join(stored, ", ")`, `strings.Join(writes, ", ")`},
	"controller/database_login.go":            {`string(db.UID) + user`, `who + " "`, `strings.Join(names, ",")`},
	"controller/database_restore.go":          {`strings.Join(deletes, ",")`},
	"controller/promotion_content.go":         {`strings.Join(one.uids, " ")`},
	"controller/changed_fields.go":            {`strings.Join(withoutNames(field.path), ".")`},
	"controller/choapplication_controller.go": {`strings.Join(kept, ",")`, `strings.Join(messages`}, // each is an Item already
	"controller/audit_network.go":             {`strings.Join(texts[:n], separator)`},               // like these
}

// named is what people can name almost as they like: Kubernetes checks names of namespaces and pods, but not these.
var named = regexp.MustCompile(`(?i)^(By|User|Username|Identity|Approver|Actor|RejectedBy|Manager|Owner|Issuer|JWKSUri|RestoreFrom|Requester|RequestedBy|Editor|who|OIDCGroup)$`)

// Several things in one text have to go through Join or Sprintf of this package, or the name of one can hide the others.
// This finds a new place where they don't.
func TestJoinedTexts(t *testing.T) {
	found := map[string]bool{}
	for _, dir := range writers {
		files, err := filepath.Glob(filepath.Join("../..", dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no files in %s: %v", dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			source, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, file, source, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				if why := unsafeText(n); why != "" {
					var b bytes.Buffer
					_ = printer.Fprint(&b, fset, n)
					text := strings.Join(strings.Fields(b.String()), " ")
					name := strings.TrimPrefix(file, "../../internal/")
					ok := slices.ContainsFunc(forPrograms[name], func(known string) bool {
						if !strings.Contains(text, known) {
							return false
						}
						found[name+known] = true
						return true
					})
					if !ok {
						t.Errorf("%s: %s: %.200s", fset.Position(n.Pos()), why, text)
					}
				}
				return true
			})
		}
	}
	for name, all := range forPrograms {
		for _, known := range all {
			if !found[name+known] {
				t.Errorf("%s isn't in %s any more, take it out here", known, name)
			}
		}
	}
}

func unsafeText(n ast.Node) string {
	switch n := n.(type) {
	case *ast.CallExpr:
		of, _ := n.Fun.(*ast.SelectorExpr)
		if of == nil {
			return ""
		}
		pkg, _ := of.X.(*ast.Ident)
		switch {
		case pkg == nil:
		case pkg.Name == "strings" && of.Sel.Name == "Join":
			return "use redact.Join"
		case pkg.Name == "fmt" && (of.Sel.Name == "Sprintf" || of.Sel.Name == "Errorf" || of.Sel.Name == "Fprintf") && slices.ContainsFunc(n.Args, isNamed):
			return "use redact." + strings.TrimPrefix(of.Sel.Name, "F")
		}
	case *ast.BinaryExpr:
		if n.Op == token.ADD && (isNamed(n.X) || isNamed(n.Y)) {
			return "use redact.Item"
		}
	}
	return ""
}

// isNamed is for the name of a variable, a field or a method that gives one.
func isNamed(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return named.MatchString(e.Name)
	case *ast.SelectorExpr:
		return named.MatchString(e.Sel.Name)
	case *ast.CallExpr:
		return isNamed(e.Fun)
	}
	return false
}
