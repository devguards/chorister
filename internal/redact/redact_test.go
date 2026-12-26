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
	"reflect"
	"strings"
	"testing"
	"time"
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
	for _, part := range []string{"a://b:c@", "a://b:c", "a://", "https://user:pw@host/path?a=b&", "a", "@", "--token ", "password=", "-----BEGIN PRIVATE KEY-----", "a:b@c/"} {
		start := time.Now()
		text := strings.Repeat(part, 1_000_000/len(part))
		if got := Text(text); strings.Contains(got, "b:c@") {
			t.Errorf("%s stayed: %.200s", part, got)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s took %s", part, took)
		}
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
	}
	if got := Fields(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if in["command"].(l)[1] != "hunter2" || in["rules"].(m)["l7"].(l)[0].(m)["key"] != "hunter2" {
		t.Error("the original was changed")
	}
}
