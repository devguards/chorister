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

package diff

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// What the audit log leaves out has to be marked, or it stays there for ever.
func TestPrivateFields(t *testing.T) {
	changes, err := Fields(nil, json.RawMessage(`{"image":"web:1","command":["a"],"args":["a"],"labels":{"team":"red"},
		"env":[{"name":"A","value":"1"},{"name":"B","valueFrom":{"secretKeyRef":{"name":"db"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	private := map[string]bool{}
	for _, change := range changes {
		private[change.Path] = change.Private
	}
	want := map[string]bool{"image": false, "command": true, "args": true, "labels.team": true, "env[A]": true, "env[B].valueFrom.secretKeyRef.name": false}
	if !maps.Equal(private, want) {
		t.Errorf("got %v, want %v", private, want)
	}
	logged := (&choristerv1alpha1.ComponentChange{Replaces: "abc", Fields: changes}).Logged()
	if text := strings.Join(logged, "\n"); !strings.Contains(text, "env[A]: set\n") || !strings.Contains(text, `image: not set -> "web:1"`) {
		t.Errorf("logged: %s", text)
	}
}

func TestFields(t *testing.T) {
	long := strings.Repeat("x", 5000)
	script := func(middle string) string {
		return `{"args":["` + strings.Repeat("a", 500) + middle + strings.Repeat("z", 500) + `"]}`
	}
	for name, c := range map[string]struct {
		before, after string
		want          []string
	}{
		"the same":           {`{"a":1,"env":[{"name":"A","value":"1"}]}`, `{"env":[{"name":"A","value":"1"}],"a":1}`, nil},
		"plain fields":       {`{"image":"web:1","replicas":1}`, `{"image":"web:2","port":80}`, []string{`image: "web:1" -> "web:2"`, `port: not set -> 80`, `replicas: 1 -> not set`}},
		"a field of a field": {`{"new":{"thing":{"x":1,"y":2}}}`, `{"new":{"thing":{"x":1,"y":3}}}`, []string{`new.thing.y: 2 -> 3`}},
		"a key with a dot":   {`{"labels":{"a.b/c":"1"}}`, `{"labels":{"a.b/c":"2"}}`, []string{`labels[a.b/c]: "1" -> "2"`}},
		"nothing at all":     {`{"a":{}}`, `{"a":[]}`, []string{`a: {} -> []`}},
		"large numbers":      {`{"a":9007199254740993}`, `{"a":9007199254740992}`, []string{`a: 9007199254740993 -> 9007199254740992`}},
		"variables": {`{"env":[{"name":"A","value":"1"},{"name":"B","value":"2"}]}`,
			`{"env":[{"name":"A","value":"3"},{"name":"C","valueFrom":{"secretKeyRef":{"name":"db-password","key":"password"}}},{"name":"D"}]}`,
			[]string{`env[A]: "1" -> "3"`, `env[B]: "2" -> not set`, `env[C].valueFrom.secretKeyRef.key: not set -> "password"`,
				`env[C].valueFrom.secretKeyRef.name: not set -> "db-password"`, `env[D]: not set -> {}`}},
		"the order of variables": {`{"env":[{"name":"A"},{"name":"B"},{"name":"C"}]}`, `{"env":[{"name":"C"},{"name":"A"}]}`,
			[]string{`env (order): A, C -> C, A`, `env[B]: {} -> not set`}},
		"one name twice": {`{"env":[{"name":"A","value":"1"}]}`, `{"env":[{"name":"A","value":"1"},{"name":"A","value":"2"}]}`,
			[]string{`env: not set -> [{"name":"A","value":"1"},{"name":"A","value":"2"}]`, `env[A]: "1" -> not set`}},
		"words of a command": {`{"command":["a b"]}`, `{"command":["a","b"]}`, []string{`command: ["a b"] -> ["a","b"]`}},
		"secrets": {`{"args":["--password","one"],"env":[{"name":"DB_PASS","value":"one"},{"name":"URL","value":"pg://me:one@db/x"},{"name":"SKIP_AUTH","value":"false"}]}`,
			`{"args":["--password","two"],"env":[{"name":"DB_PASS","value":"two"},{"name":"URL","value":"pg://me:two@other/x"},{"name":"SKIP_AUTH","value":"true"}]}`,
			[]string{`args: ["--password","***"] -> ["--password","***"] (another value, but not shown)`,
				`env[DB_PASS]: "***" -> "***" (another value, but not shown)`, `env[SKIP_AUTH]: "false" -> "true"`, `env[URL]: "pg://***@db/x" -> "pg://***@other/x"`}},
		"a text that pretends": {`{}`, `{"env":[{"name":"A]: \"1\", image[","value":"\u202e\u001b[2J\", <b>"}]}`,
			[]string{`env["A]: \"1\", image["]: not set -> "\u202e\u001b[2J\", <b>"`}},
		"the middle of a long text": {script("good"), script("evil"), []string{
			`args: [462 characters that stay] ` + strings.Repeat("a", 40) + "good" + strings.Repeat("z", 40) + ` [462 characters that stay] -> [462 characters that stay] ` +
				strings.Repeat("a", 40) + "evil" + strings.Repeat("z", 40) + ` [462 characters that stay]`}},
		"a long text": {`{}`, `{"a":"` + long + `"}`, []string{`a: not set -> "` + long[:3999] + ` [1002 more characters]`}},
	} {
		t.Run(name, func(t *testing.T) {
			changes, err := Fields(json.RawMessage(c.before), json.RawMessage(c.after))
			if err != nil {
				t.Fatal(err)
			}
			got := make([]string, 0, len(changes))
			for _, change := range changes {
				got = append(got, change.String())
			}
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
			paths, err := Paths(json.RawMessage(c.before), json.RawMessage(c.after))
			if err != nil || !slices.EqualFunc(paths, changes, func(path string, change choristerv1alpha1.FieldChange) bool { return path == change.Path }) {
				t.Errorf("the paths are %q, %v", paths, err)
			}
		})
	}
}

// A webhook compares what somebody sends before the schema limits it, and has ten seconds.
func TestPathsInTime(t *testing.T) {
	list := func(from int) any {
		items := make([]any, 80_000)
		for i := range items {
			items[i] = map[string]any{"name": strconv.Itoa(from + i)}
		}
		return map[string]any{"claims": items}
	}
	for what, c := range map[string]struct {
		before, after any
		changes       int
	}{
		"a list that is the same": {list(0), list(0), 0},
		"a list that moved":       {list(0), list(1), 2},
		"a list that is new":      {list(0), list(100_000), 160_000},
		"long texts":              {map[string]any{"a": strings.Repeat("a://b:c@", 150_000)}, map[string]any{"a": strings.Repeat("a://b:c", 150_000)}, 1},
	} {
		start := time.Now()
		paths, err := Paths(c.before, c.after)
		if err != nil || len(paths) != c.changes {
			t.Errorf("%s: %d changes, %v", what, len(paths), err)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s took %s", what, took)
		}
	}
}
