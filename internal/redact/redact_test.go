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
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/cputime"
)

func TestText(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
	for text, want := range map[string]string{
		"https://bob:hunter2@idp.example.com/keys":                           "https://***@idp.example.com/keys",
		"https://hunter2@idp.example.com":                                    "https://***@idp.example.com",
		`parse "https://bob:hun/ter2@idp/": invalid port`:                    `parse "https://***@idp/": invalid port`,
		"https://a.com/x,https://bob:hunter2@b.com/y":                        "https://a.com/x,https://***@b.com/y",
		"https://idp/keys?tenant=x&sig=hunter2#t=hunter2":                    "https://idp/keys?tenant=***&sig=***#t=***",
		"https://idp/keys?hunter2":                                           "https://idp/keys?***",
		`{"jwksUri":"https://idp/k?a=b\u0026key=hunter2"}`:                   `{"jwksUri":"https://idp/k?a=***\u0026key=***"}`,
		`{"note":"see \"https://idp/k?key=hunter2\" ok"}`:                    `{"note":"see \"https://idp/k?key=***\" ok"}`,
		`{"image":"bob:hun/ter2@reg.example.com:5000/api:1"}`:                `{"image":"***@reg.example.com:5000/api:1"}`,
		`tag "bob:hunt@er2@reg/api": invalid`:                                `tag "***@reg/api": invalid`,
		"+ image=bob:hunter2@reg/api@sha256:12":                              "+ image=***@reg/api@sha256:12",
		"DB_PASSWORD=hunter2 is wrong":                                       "DB_PASSWORD=*** is wrong",
		`{"apiKey": "hunter 2"}`:                                             `{"apiKey": "***"}`,
		"run --db-password hunter2 now":                                      "run --db-password *** now",
		"Authorization: Basic aHVudGVyMg==":                                  "Authorization: Basic ***",
		"got " + jwt + " from it":                                            "got *** from it",
		"glpat-hunter2hunter2":                                               "***",
		"-----BEGIN PRIVATE KEY-----\nhunter2\n-----END PRIVATE KEY-----\nx": "***\nx",
		// Nothing that somebody writes into one string may take away the next one.
		`{"owners":["-----BEGIN PRIVATE KEY-----"],"policy":"open"}`:                                          `{"owners":["***"],"policy":"open"}`,
		`["-----BEGIN PRIVATE KEY-----","open","-----END PRIVATE KEY-----"]`:                                  `["***","open","-----END PRIVATE KEY-----"]`,
		`["token:","open","authorization:","open","password=","open"]`:                                        `["token:","open","authorization:","open","password=","open"]`,
		"-----BEGIN PRIVATE KEY-----, evil.example.com, -----END PRIVATE KEY-----":                            "***, evil.example.com, -----END PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB12\n\nhunter2+/=\n": "***",
		`echo "-----BEGIN PRIVATE KEY-----" "` + strings.Repeat("hunter2H", 8) + `" "ok"`:                     `echo "***" "ok"`,
		`key: "-----BEGIN PRIVATE KEY-----\nhunter2\n" x: y`:                                                  `key: "***" x: y`,
		// A text in a text, and a name that has a secret in it.
		`{"spec":"{\"owners\":[\"-----BEGIN PRIVATE KEY-----\"],\"policy\":\"open\"}"}`: `{"spec":"{\"owners\":[\"***\"],\"policy\":\"open\"}"}`,
		`{"token=hunter2":1, "token=hunter3":[2], "b":3}`:                               `{"token=***":1, "token=*** (2)":[2], "b":3}`,
		`{"db-password":"hun\"ter2", "n":1.50, "secret": {"a":"<b>"}}`:                  `{"db-password":"***", "n":1.50, "secret": {"a":"<b>"}}`,
		`{"Authorization" : "Basic aHVudGVyMg=="}`:                                      `{"Authorization" : "***"}`,
	} {
		if got := Text(text); got != want {
			t.Errorf("%s\nbecame %s\nwant   %s", text, got, want)
		}
		if got := Text(want); got != want {
			t.Errorf("a second time changes %s to %s", want, got)
		}
	}
	// An auditor needs these as they are.
	for _, text := range []string{
		"https://idp.example.com#dana@example.com", "https://[fd00::1]:8443/a@b", "oidc:dana@example.com",
		"ChoCompute/api registry.example.com:5000/api:1.2@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
		`secrets "db-password" not found`, `{"secretRef":"cluster-b"}`, "invalid token: unexpected end", "read the Secret: forbidden",
		"system:serviceaccount:cho-system:chorister", "identity=dana@example.com",
	} {
		if got := Text(text); got != text {
			t.Errorf("%s became %s", text, got)
		}
	}
}

// A webhook reads what somebody sends before the schema limits how long it is.
func TestTextInTime(t *testing.T) {
	for _, part := range []string{"a://b:c@", "a://b:c", "a://", "https://user:pw@host/path?a=b&", "a", "@", "--token ", "password=", "password:", "password ", "token is ", "password: x1 ", "password for a b ", "set password to ", "password from a ", "password = ", "pass", "pin:\n", "curl a ", "mysql -p", "sshpass -p x1 ", "role a identified by ", "-----BEGIN PRIVATE KEY-----", "a:b@c/", `["`, `\"`} {
		text, got := strings.Repeat(part, 1_000_000/len(part)), ""
		took := cputime.Took(func() { got = Text(text) })
		if strings.Contains(got, "b:c@") {
			t.Errorf("%s stayed: %.200s", part, got)
		}
		if took > 10*time.Second {
			t.Errorf("%s took %s", part, took)
		}
	}
}

// Somebody who takes something back waits for a webhook that does this with each name. It took 10 times as long as Text,
// because it tried the whole name with each thing that can follow.
func TestCanBe(t *testing.T) {
	for _, c := range []struct {
		hidden, shown string
		want          bool
	}{
		{"", "", true}, {"a", "a", true}, {"a", "b", false}, {"a", "ab", false}, {"a", Hidden, false},
		{`{"auth":"***"}`, `{"auth":"scram"}`, true}, {`{"auth":"***"}`, `{"auth":"***"}`, true}, {`{"auth":"scram"}`, `{"auth":"***"}`, false},
		{`{"auth":"***","b":1,"c":"***"}`, `{"auth":"scram","b":1,"c":"x"}`, true}, {`{"auth":"***","b":1}`, `{"auth":"scram","b":2}`, false},
		{`{"auth":"***","b":1,"c":"***"}`, `{"auth":"scram","b":2,"c":"x"}`, false}, {"ab***b", "ab", false}, {"***", "anything", true},
	} {
		if got := CanBe(c.hidden, c.shown); got != c.want {
			t.Errorf("%s, %s: %v", c.hidden, c.shown, got)
		}
	}
}

func TestItemInTime(t *testing.T) {
	const next = ", hostNetwork"
	for _, part := range []string{"token: ", "a token", "https://a,", "https://a ", "bearer ", "--token ", "password=\"", "token:", " ", "=", "-"} {
		name := strings.Repeat(part, 256<<10/len(part)) + "https://u:hunter2@b/,token:"
		clean, text := cputime.Took(func() { Text(name) }), cputime.Took(func() { Item(name) })
		for range 4 { // Something else can make one of them slower.
			clean, text = max(clean, cputime.Took(func() { Text(name) })), min(text, cputime.Took(func() { Item(name) }))
		}
		if text > 5*clean && text > 50*time.Millisecond {
			t.Errorf("%q: Text takes %s, and Item %s", part, clean, text)
		}
		if got := Text(Item(name) + next); strings.Contains(got, "hunter2") || !strings.HasSuffix(got, next) {
			t.Errorf("%q ends in %s", part, got[max(0, len(got)-200):])
		}
	}
	// What is cut is clean before.
	for n := longestLast - 40; n < longestLast+5; n++ {
		name := "https://" + strings.Repeat("a", n) + ",https://u:hunter2@b/,ghp_hunter2hunter2hunter2," + strings.Repeat("https://a,", 100) + "token:"
		if got := Text(Item(name) + next); strings.Contains(got, "hun") || !strings.HasSuffix(got, next) {
			t.Fatalf("%d: %s", n, got[longestLast-100:])
		}
	}
}

func TestManyNames(t *testing.T) {
	details := map[string]string{}
	for i := range 50_000 {
		details[fmt.Sprintf("token=hunter%d", i)] = "x"
	}
	var got map[string]string
	took := cputime.Took(func() { got = Details(details) })
	if len(got) != len(details) || got["token=*** (50000)"] == "" {
		t.Errorf("%d names became %d", len(details), len(got))
	}
	if took > 5*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestFields(t *testing.T) {
	type m = map[string]any
	type l = []any
	in := m{
		"metadata": m{"name": "x", "labels": m{"team": "hunter2", "app.kubernetes.io/name": "api"},
			"annotations": m{"note": "hunter2", "chorister.dev/isolate-web": "true"}},
		"command": l{"run", "hunter2"}, "args": l{"hunter2"},
		"env": l{m{"name": "PASSWORD", "value": "hunter2"}, m{"name": "EMPTY", "value": ""},
			m{"name": "REF", "valueFrom": m{"secretKeyRef": m{"name": "db", "key": "password"}}}},
		"rules": m{"http": l{m{"path": "/a", "headers": l{"X-Token: hunter2", "X-There"}, "headerMatches": l{m{"name": "X-Key", "value": "hunter2"}}}},
			"l7": l{m{"key": "hunter2"}}},
		"podSelector": m{"matchLabels": m{"team": "a"}}, "port": int64(8080), "issuer": "https://hunter2@idp",
		"token=hunter2": 1, "token=hunter3": 2,
	}
	want := m{
		"metadata": m{"name": "x", "labels": m{"team": Hidden, "app.kubernetes.io/name": "api"},
			"annotations": m{"note": Hidden, "chorister.dev/isolate-web": "true"}},
		"command": Hidden, "args": Hidden,
		"env": l{m{"name": "PASSWORD", "value": Hidden}, m{"name": "EMPTY", "value": ""},
			m{"name": "REF", "valueFrom": m{"secretKeyRef": m{"name": "db", "key": "password"}}}},
		"rules": m{"http": l{m{"path": "/a", "headers": l{"X-Token: " + Hidden, "X-There"}, "headerMatches": l{m{"name": "X-Key", "value": Hidden}}}},
			"l7": l{m{"key": Hidden}}},
		"podSelector": m{"matchLabels": m{"team": "a"}}, "port": int64(8080), "issuer": "https://***@idp",
		"token=***": 1, "token=*** (2)": 2,
	}
	if got := Fields(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if in["command"].(l)[1] != "hunter2" || in["rules"].(m)["l7"].(l)[0].(m)["key"] != "hunter2" {
		t.Error("the original was changed")
	}
}

// What somebody made past chorister is shown with its commands, but not with secrets.
func TestRunsAndSettings(t *testing.T) {
	is := Runs(map[string]any{"command": []any{"mine", "--password", "x1"}, "args": []any{"ALTER ROLE a PASSWORD 'x1'; DROP TABLE b"},
		"env": []any{map[string]any{"name": "A", "value": "x1"}}, "annotations": map[string]any{"note": "x1"}})
	data, err := json.Marshal(is)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"annotations":{"note":"***"},"args":["ALTER ROLE a PASSWORD '***'; DROP TABLE b"],"command":["mine","--password","***"],"env":[{"name":"A","value":"***"}]}`; string(data) != want {
		t.Errorf("got %s", data)
	}
	if got, want := Settings("port: 1\n  password: x1 x2\nmy_token x1\nsecret=x1\nlisten: all"), "port: 1\n  password: ***\nmy_token ***\nsecret=***\nlisten: all"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// beginnings are names that look like the beginning of something that is hidden.
var beginnings = []string{`token:"`, `token: `, `token:`, `token=`, `password="x`, `"password": "`, `--token `, `--token`, `authorization:`, `authorization: bearer `, `Authorization: Basic `, `credentials: "`, `authorization: "bearer `, `paſsword:"`, `bearer `,
	`https://a?b`, `https://a?b=`, `https://a?`, `https://`, `https://a@`, `-----BEGIN PRIVATE KEY-----`, `eyJaaaaaaaa.b.`, `ghp_`, `a:b`, `secret\"`, `token:\`, `token:\"`, "token:\n", `x-api-key: '`}

// Whoever chooses a name decides nothing about what stands next to it, wherever that is and however often it is cleaned.
func TestNoItemHidesTheNext(t *testing.T) {
	const next, long = "hostNetwork", "0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, name := range beginnings {
		quoted, _ := json.Marshal(name)
		list, _ := json.Marshal([]any{name, 1, true, "x"})
		for _, item := range []string{name, string(quoted), "env[" + string(quoted) + "]", string(list)} {
			for _, between := range []string{", ", "; ", ". ", " and ", "\n"} {
				text := Join([]string{"image", item, next, `"` + long + `"`, long, "port: 22"}, between)
				once := Text(text)
				for _, want := range []string{"image", next, `"` + long + `"`, "port: 22"} {
					if !strings.Contains(once, want) {
						t.Errorf("%q hides %s: %q became %q", item, want, text, once)
					}
				}
				if strings.Count(once, long) != 2 {
					t.Errorf("%q hides a checksum in %q", item, once)
				}
			}
			if text := Text(Sprintf("%s changed %s (%d) in %q: %s", item, next, 22, long, errors.New(next))); !strings.HasSuffix(text, ` changed hostNetwork (22) in "`+long+`": hostNetwork`) {
				t.Errorf("%q hides something in %q", item, text)
			}
			if path := "env[" + string(quoted) + "].valueFrom"; !strings.HasSuffix(Text(Path(path)), "].valueFrom") || Path(Path(path)) != Path(path) {
				t.Errorf("%q becomes %q", path, Path(path))
			}
			if again := Item(Item(item)); again != Item(item) {
				t.Errorf("%q becomes %q and then %q", item, Item(item), again)
			}
		}
	}
	// What is a secret still goes, and a list looks as before if nobody chose such a name.
	if got, want := Join([]string{`password: "hunter, 2"`, "a", "https://u:hunter2@b", "--token x", "https://a?b=c", "A_TOKEN=x", "Secret db-password", "b"}, " "), `password: "***" a https://***@b --token *** https://a?b=*** A_TOKEN=*** Secret db-password b`; got != want || Text(got) != want {
		t.Errorf("got %s, then %s, want %s", got, Text(got), want)
	}
}
