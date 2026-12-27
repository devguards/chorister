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
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

// Whoever writes a word like password next to it can't hide what runs. SQL needs no blank between two statements.
func TestNoSecretHidesWhatRuns(t *testing.T) {
	for _, one := range []struct{ is, shown string }{
		{"SELECT 'password=Hunter2x';ALTER/**/USER/**/eve/**/SUPERUSER;SELECT 1", "ALTER/**/USER/**/eve/**/SUPERUSER;SELECT 1"},
		{"SELECT 'password=Hunter2x'; ALTER USER eve SUPERUSER", "'; ALTER USER eve SUPERUSER"},
		{"SELECT 'password=Hunter2x'FROM/**/evil()", "FROM/**/evil()"},
		{"SELECT/*password=Hunter2x*/evil()", "*/evil()"},
		{"SELECT 1/* token:\" */; ALTER USER eve SUPERUSER; /* \" */ SELECT 2", "; ALTER USER eve SUPERUSER; |SELECT 2"},
		{"SELECT 'token:\"'; ALTER USER eve SUPERUSER; SELECT '\"'", "; ALTER USER eve SUPERUSER; SELECT "},
		{"SELECT 1 -- token:\"\n; ALTER USER eve SUPERUSER;\nSELECT '\"'", "; ALTER USER eve SUPERUSER;\nSELECT "},
		{"SELECT $a$ password= $a$,evil(),$b$ x $b$", ",evil(),"},
		{"SELECT 'https://a?b';ALTER/**/USER/**/eve/**/SUPERUSER", "ALTER/**/USER/**/eve/**/SUPERUSER"},
		{"SELECT $a$https://a?b$a$;GRANT all TO eve", "GRANT all TO eve"},
		{"ALTER USER a PASSWORD 'Hunter2x'SUPERUSER CREATEROLE;SELECT 'a'", "SUPERUSER CREATEROLE;SELECT 'a'"},
		{"ALTER USER a PASSWORD 'Hunter2x\\'SUPERUSER CREATEROLE;SELECT 'a'", "SUPERUSER CREATEROLE;SELECT 'a'"},
		{"ALTER USER a PASSWORD /* it's */ 'Hunter2x;Hunter2x'; DROP TABLE t", "; DROP TABLE t"},
		{"UPDATE t SET token=pg_read_file('Hunter2x')", "token=pg_read_file("},
		{"SELECT dblink('host=e password=''Hunter2x Hunter2x'' user=a'); DROP TABLE t", "host=e| user=a'); DROP TABLE t"},
		{"DO $$ BEGIN EXECUTE 'ALTER USER eve PASSWORD ''Hunter2x'' SUPERUSER'; END $$", "ALTER USER eve PASSWORD '| SUPERUSER'; END $$"},
	} {
		for how, got := range map[string]string{
			"a field": Runs(map[string]any{"script": one.is}).(map[string]any)["script"].(string),
			"a file":  Setting("init.sql", one.is),
			"psql":    fmt.Sprint(Command(nil, []any{"psql", "-c", one.is})),
		} {
			if how == "psql" && strings.Contains(one.is, `\`) {
				continue // It could be a command of psql.
			}
			check(t, how, one.is, Text(Text(got)), one.shown)
		}
	}
	// Also in other texts, as far as one can say where something else begins.
	for _, one := range []struct{ is, shown string }{
		{"SELECT 'password=Hunter2x';ALTER/**/USER/**/eve", "ALTER/**/USER/**/eve"},
		{"x token:\"Hunter2x\nminer\ny: \"", "miner"},
		{"f(password=Hunter2x)||miner(1)", "miner("},
		{"a password=Hunter2x;DROP TABLE t", "DROP TABLE t"},
		{"Server=db;Password=Hunter2x;Database=shop", "Database=shop"},
		{"key := client.miner(Hunter2x), wanted", "client.miner(|wanted"},
	} {
		check(t, "a text", one.is, Text(Runs(map[string]any{"other": one.is}).(map[string]any)["other"].(string)), one.shown)
	}
	// These have the signs of something that runs, and are secrets.
	for _, is := range []string{"password=Hunter2x)Hunter2x", "password=Hunter2x;Hunter2x", "password='Hunter2x;Hunter2x'", "--token Hunter2x|Hunter2x*Hunter2x", "https://a.example.com/?sig=Hunter2x;Hunter2x)", "password=(Hunter2x)"} {
		check(t, "Text", is, Text(is), "")
	}
}

// The same with many statements that nobody thought of.
func TestNoPieceOfSQLHidesAnother(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	one := func(of ...string) string { return of[r.Intn(len(of))] }
	for range 2000 {
		begins := "" // of a secret, that ends nowhere
		for range 1 + r.Intn(3) {
			begins += one("token:\"", "password=", "password=x", "token: ", "--token ", "authorization: bearer ", "a", "\"", "password='' ", "https://a?b", "https://a@", "$$", "-- ", "/* ", "*/", " ", "password ", "-----BEGIN PRIVATE KEY-----", "token = ")
		}
		secret := "Hunter2x"
		for range r.Intn(3) {
			secret += one(" ", ";", "$", "\"", "/", "@", "#", "(", ")", "&", "=", ":", "%", "é", ",", "]", "|", "*", "--", "/*", "''") + "Hunter2x"
		}
		n := 2 + r.Intn(4)
		all, runs := make([]string, 0, 2*n), make([]string, 0, n)
		for i := range n {
			all = append(all, one("ALTER USER a PASSWORD "+one("", "/**/", "E")+"'"+secret+"'", "ALTER USER a PASSWORD $x$"+secret+"$x$", "SELECT crypt('"+secret+"', gen_salt('bf'))",
				"SELECT '"+strings.ReplaceAll(strings.ReplaceAll(begins, "''", "'"), "'", "''")+"'", "SELECT 1/*"+strings.NewReplacer("*/", "", "/*", "").Replace(begins)+"*/", "SELECT 1 --"+begins+"\n", "SELECT $q$"+begins+"$q$", `SELECT 1 "`+strings.ReplaceAll(begins, `"`, `""`)+`"`))
			runs = append(runs, one("SELECT evil%d(", "ALTER/**/USER/**/eve%d/**/SUPERUSER", "DROP TABLE t%d", "GRANT all%d TO eve"))
			runs[i] = fmt.Sprintf(runs[i], i)
			all = append(all, runs[i])
			if strings.HasSuffix(runs[i], "(") {
				all[len(all)-1] += "1)"
			}
		}
		is := strings.Join(all, one(";", "; ", ";\n"))
		got := Text(Text(Runs(map[string]any{"script": is}).(map[string]any)["script"].(string)))
		if strings.Contains(got, "Hunter2x") || slices.ContainsFunc(runs, func(run string) bool { return !strings.Contains(got, run) }) {
			t.Fatalf("%q\nis shown as %q", is, got)
		}
	}
}

// A name in a path that has a secret in it, or looks like the beginning of one, hides no other name.
func TestNoNameHidesTheFieldsBelow(t *testing.T) {
	for is, want := range map[string]string{
		"spec.a.password=x1.other":    "spec.a.password=***.other",
		`a["password=x1"].b`:          `a["password=***"].b`,
		"a[password=x1].b":            "a[password=***].b",
		"token:.b.c":                  `token:"".b.c`,
		"a[token: ].b":                `a[token: ""].b`,
		"a.https://a?x1.c[x@y].d":     `a.https://a?***".c[x@y].d`,
		"a.https://a.c[x@y].d":        `a.https://a".c[x@y].d`,
		`a["token:\"].b.c["d"].e`:     `a["token:\""].b.c["d"].e`,
		"spec.containers[web].image":  "spec.containers[web].image",
		`data["app.kubernetes.io/x"]`: `data["app.kubernetes.io/x"]`,
	} {
		if got := Path(is); got != want || Text(got) != want || Path(got) != want {
			t.Errorf("%s is %s, then %s, want %s", is, got, Path(Text(got)), want)
		}
	}
	if got := Paths([]string{"a.password=x1.b", "a.password=x2.b", "a.b"}); !slices.Equal(got, []string{"a.password=***.b", "a.password=***.b (2)", "a.b"}) {
		t.Errorf("two fields have one name: %q", got)
	}
}
