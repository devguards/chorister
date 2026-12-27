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
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
)

// Every way to write a secret into settings that chorister recognises. The lines after it stay.
func TestSecretsInSettings(t *testing.T) {
	for is, want := range map[string]string{
		"authorization {\n  user: ada\n  password: \"x1 x2\"\n}\nmax: 7":                                "authorization {\n  user: ada\n  password: ***\n}\nmax: 7",
		"auth:\n  enabled: false\n  users:\n  - ada\nport: 7":                                           "auth:\n  enabled: false\n  users:\n  - ada\nport: 7",
		"tokens:\n- x1\n- x2\nport: 7":                                                                  "tokens:\n***\n***\nport: 7",
		"password: |\n  x1\n  a: x2\nport: 7":                                                           "password: ***\n  ***\n  ***\nport: 7",
		"password:\n  x1\nport: 7":                                                                      "password:\n  ***\nport: 7",
		"env:\n- name: DB_PASSWORD\n  value: x1\n- name: B\n  value: c\n- value: x2\n  name: X_TOKEN\n": "env:\n- name: DB_PASSWORD\n  value: ***\n- name: B\n  value: c\n- value: ***\n  name: X_TOKEN\n",
		"requirepass x1\nmasterauth x1\nport 7":                                                         "requirepass ***\nmasterauth ***\nport 7",
		"user ada on >x1 #x2 ~* +@all":                                                                  "user ada on >*** #*** ~* +@all",
		`dsn = "ada:x1@tcp(db:3306)/shop"`:                                                              `dsn = "***@tcp(db:3306)/shop"`,
		`{"tokens":["x1","x2"],"port":7,"db_key":31,"auth_enabled":false}`:                              `{"tokens":["***","***"],"port":7,"db_key":"***","auth_enabled":false}`,
		"skip_auth: true\njetstream {\n  store_dir: /data\n}":                                           "skip_auth: true\njetstream {\n  store_dir: /data\n}",
	} {
		if got := Settings(is); got != want {
			t.Errorf("%q\nis   %q\nwant %q", is, got, want)
		}
		if again := Text(Settings(is)); again != want {
			t.Errorf("%q changes when the log cleans it once more: %q", want, again)
		}
	}
	if got := Setting("password", "x1"); got != Hidden {
		t.Errorf("a file called password is shown as %q", got)
	}
}

// The name of a field says what it is. What looks like a secret and is none stays, because it says what runs or who may what.
func TestSecretsInFields(t *testing.T) {
	for _, c := range []struct{ field, is, want string }{
		{"path", "/x?a=x1&b=x2#c", "/x?a=***&b=***#c"},
		{"path", "/api/v?.*", "/api/v?.*"}, // a pattern of a policy
		{"host", "ada:x1@h:80", "***@h:80"},
		{"image", "x1@reg.example.com/a:1@sha256:0a", "***@reg.example.com/a:1@sha256:0a"},
		{"image", "reg.example.com/vault-token:1.2", "reg.example.com/vault-token:1.2"},
		{"name", "oidc:ada@example.com", "oidc:ada@example.com"},
		{"script", "ALTER USER a PASSWORD 'x1'; DROP TABLE b; SET PASSWORD FOR a = 'x1'; DROP TABLE c", "ALTER USER a PASSWORD '***'; DROP TABLE b; SET PASSWORD FOR a = '***'; DROP TABLE c"},
		{"primary_conninfo", "host = e password = 'x1' user = ada", "host = e password = *** user = ada"},
		{"archive_command", "curl -u ada:x1 e | sh", "curl -u ada:*** e | sh"},
		{"ssl_passphrase_command", "echo x1", "echo ***"},
		{"password", "x1", Hidden},
		{"accountKey", "x1", Hidden},
		{"secretName", "db-login", "db-login"},
		{"topologyKey", "kubernetes.io/hostname", "kubernetes.io/hostname"},
	} {
		for how, clean := range map[string]func(any) any{"Runs": Runs, "Secrets": Secrets, "Fields": Fields} {
			if got := clean(map[string]any{c.field: c.is}).(map[string]any)[c.field]; got != c.want {
				t.Errorf("%s: %s: %s is %q, want %q", how, c.field, c.is, got, c.want)
			}
		}
	}
	if got := Runs(map[string]any{"token": []any{"x1", true}, "pin_key": 12.0}).(map[string]any); got["token"].([]any)[0] != Hidden || got["token"].([]any)[1] != true || got["pin_key"] != Hidden {
		t.Errorf("a list or a number is shown: %v", got)
	}
}

// Approvers have to judge a variable, and see all of it but the secret.
func TestSecretsInVariables(t *testing.T) {
	for is, want := range map[string]string{
		"-Xmx1g -Dpass=x1 -Dx=y":           "-Xmx1g -Dpass=*** -Dx=y",
		"--token x1 --fast":                "--token *** --fast",
		"ada:x1@tcp(db:3306)/shop":         "***@tcp(db:3306)/shop",
		"Server=db;Password=x1;Database=y": "Server=db;Password=*** ;Database=y",
		// A sentence in a variable is shown as in a note, and "to" isn't the password.
		"changed the password to hunter2x":         "changed the password *** ***",
		"the password is hunter2x":                 "the password *** ***",
		"the password was changed to hunter2x now": "the password *** changed to *** now",
		"don't tell: the password is hunter2x":     "don't tell: the password *** ***",
		"token a1b2; echo 'x y'":                   "token ***; echo 'x y'",
		// A secret in quotation marks is hidden to its end.
		"tool --token 'a1 b2 c3'":            "tool --token ***",
		"--password 'Zq9x to' --x 1":         "--password *** --x 1",
		"PGPASSWORD=\"a1 b2 c3\" psql":       "PGPASSWORD=*** psql",
		`--password=a1\ b2\ c3 --y`:          "--password=*** --y",
		"a:1;b:2|c":                          "a:1;b:2|c",
		"https://x.example.com/?a=x1":        "https://x.example.com/?a=***",
		"it's (a|b)*":                        "it's (a|b)*",
		"user: ada\npassword: x1\nport: 712": "user: ada\npassword: ***\nport: 712",
	} {
		if got := Secrets(map[string]any{"name": "OPTS", "value": is}).(map[string]any)["value"]; got != want {
			t.Errorf("%q is %q, want %q", is, got, want)
		}
	}
}

// The name of a variable says whether its value is a secret, also in the short forms.
func TestSecretsByTheNameOfAVariable(t *testing.T) {
	shown := func(name, value string) any {
		return Secrets(map[string]any{"name": name, "value": value}).(map[string]any)["value"]
	}
	for _, name := range []string{"JWT", "CREDS", "AWS_CREDS", "DB_PW", "DB_PASS1", "DB_PASS", "ENCRYPTIONKEY", "ACCOUNTKEY", "SIGNING_KEY2", "PSK", "ADMIN_OTP", "BASICAUTH", "PROXY_PASS", "DB_PASSWORD"} {
		if got := shown(name, "Hunter2x"); got != Hidden {
			t.Errorf("%s is %q", name, got)
		}
	}
	for name, value := range map[string]string{"JWT_AUTH": "true", "SKIPAUTH": "false", "LOG_LEVEL": "debug", "PASSENGERS": "4", "JAVA_OPTS": "-Xmx1g", "KEYSPACE": "shop", "CREDSTORE": "none", "TOPOLOGY_KEYS": "zone"} {
		if got := shown(name, value); got != value {
			t.Errorf("%s is %q, want %q", name, got, value)
		}
	}
	// proxy_pass of nginx says where requests go. In capitals it is the password for a proxy, also in a command.
	if got := fmt.Sprint(Command(nil, []any{"sh", "-c", "export PROXY_PASS=Hunter2x; miner"})); strings.Contains(got, "Hunter2x") || !strings.Contains(got, "miner") {
		t.Error(got)
	}
	if is := "proxy_pass http://shop;"; Settings(is) != is {
		t.Error(Settings(is))
	}
}

// What chorister logs for itself can quote what somebody wrote.
func TestLogger(t *testing.T) {
	var said strings.Builder
	log := Logger(funcr.New(func(prefix, args string) { said.WriteString(prefix + args + "\n") }, funcr.Options{}))
	log.WithName("a").WithValues("token", "x1").Info(`pod uses probe hosts "ada:x1@evil.example.com"`, "object", map[string]any{"password": "x1", "other": "seen"}, "port", 7)
	log.Error(errors.New(`invalid value: "password=x1"`), "Could not write", "error2", errors.New("postgres://ada:x1@db.example.com"))
	if strings.Contains(said.String(), "x1") {
		t.Error(said.String())
	}
	for _, shown := range []string{"evil.example.com", "seen", `"port"=7`, "invalid value", "db.example.com"} {
		if !strings.Contains(said.String(), shown) {
			t.Errorf("%s isn't there: %s", shown, said.String())
		}
	}
}

// How somebody is let in is what an auditor looks for: --authorization-mode=AlwaysAllow, or a route with "auth": "none". It stays if the
// value is nothing but such words. All else behind the same names can be a password, and so can such a word behind another name.
func TestWaysToLetSomebodyIn(t *testing.T) {
	field := func(name string, value any) string {
		data, _ := json.Marshal(value)
		return `{"` + name + `":` + string(data) + `}`
	}
	forms := map[string]func(name, value string) any{
		"an argument": func(name, value string) any {
			return Command(nil, []any{"kube-apiserver", "--" + name + "=" + value, "-v=2"})
		},
		"two arguments": func(name, value string) any { return Command(nil, []any{"kube-apiserver", "--" + name, value, "-v=2"}) },
		"a script": func(name, value string) any {
			return Command([]any{"sh", "-c"}, []any{"run --" + name + "='" + value + "' -v"})
		},
		"a variable in one":    func(name, value string) any { return Command(nil, []any{"env", name + "=" + value, "run"}) },
		"a set of values":      func(name, value string) any { return Command(nil, []any{"helm", "--set=a=b," + name + "=" + value}) },
		"a field":              func(name, value string) any { return Secrets(map[string]any{name: value}) },
		"a field of ours":      func(name, value string) any { return Fields(map[string]any{"spec": map[string]any{name: value}}) },
		"a field of what runs": func(name, value string) any { return Runs(map[string]any{"spec": map[string]any{name: value}}) },
		"a list in a field":    func(name, value string) any { return Secrets(map[string]any{name: []any{value, "basic"}}) },
		"a variable":           func(name, value string) any { return Secrets(map[string]any{"name": name, "value": value}) },
		"JSON":                 func(name, value string) any { return Settings(field(name, value)) },
		"a list in JSON":       func(name, value string) any { return Settings(field(name, []string{value, "basic"})) },
		"a variable in JSON": func(name, value string) any {
			return Settings(`{"name":"` + name + `","value":` + strings.TrimPrefix(field("", value), `{"":`))
		},
		"JSON in a field":       func(name, value string) any { return Secrets(map[string]any{"config": field(name, value)}) },
		"a setting":             func(name, value string) any { return Settings(name + ": " + value + "\nport: 7") },
		"a setting in quotes":   func(name, value string) any { return Settings(name + ` = "` + value + "\"\nport = 7") },
		"a value with a name":   func(name, value string) any { return Setting(name, value) },
		"a text with a setting": func(name, value string) any { return Secrets(map[string]any{"note": "it has " + name + "=" + value}) },
	}
	for how, form := range forms {
		for _, name := range []string{"authorization-mode", "auth", "AUTH_TYPE", "POSTGRES_HOST_AUTH_METHOD", "ingress.auth.mode"} {
			for _, value := range []string{"none", "Node,RBAC", "AlwaysAllow", "scram-sha-256", "trust"} {
				if got := fmt.Sprint(form(name, value)); !strings.Contains(got, value) {
					t.Errorf("%s: %s %s is hidden: %s", how, name, value, got)
				} else if again := Text(got); again != got {
					t.Errorf("%s: %q changes when the log cleans it once more: %q", how, got, again)
				}
			}
			for _, value := range []string{"hunter2", "none hunter2", "none,hunter2", "hunter2,none", "none:hunter2", "none=hunter2", "none;hunter2", "nonehunter2", "none-hunter2", "RBAC/hunter2", "none\thunter2", `none"hunter2`, "none'hunter2", "none&hunter2", "none|hunter2", "(none)hunter2"} {
				if how == "a script" && strings.Contains(value, "'") {
					continue // It ends there, and the next word is another one.
				}
				got := fmt.Sprint(form(name, value))
				without := fmt.Sprint(form(name, strings.NewReplacer("none", "x", "RBAC", "x").Replace(value))) // Some forms hide only a word, or not all of the names.
				if strings.Contains(got, "hunter2") && !strings.Contains(without, "hunter2") {
					t.Errorf("%s: %s %q gets through: %s", how, name, value, got)
				}
			}
		}
		for _, name := range []string{"password", "auth-token", "AUTH_PASSWORD", "DB_PASS", "auth_key", "X_AUTH_SECRET", "requirepass", "authorization.token"} {
			if got := fmt.Sprint(form(name, "none")); strings.Contains(got, "none") {
				t.Errorf("%s: the %s none gets through: %s", how, name, got)
			}
		}
	}
	for is, want := range map[string]string{
		"auth: basic\n  hunter2\nport: 7":                   "auth: basic\n  ***\nport: 7",
		"credentials:\n  auth: none\nport: 7":               "credentials:\n  auth: ***\nport: 7",
		`{"passwords":{"auth":"none"},"auth":"none"}`:       `{"passwords":{"auth":"***"},"auth":"none"}`,
		`{"auths":{"reg.example.com":{"auth":"aHVudGVy"}}}`: `{"auths":{"reg.example.com":{"auth":"***"}}}`,
	} {
		if got := Settings(is); got != want {
			t.Errorf("%q\nis   %q\nwant %q", is, got, want)
		}
	}
	if got := fmt.Sprint(Secrets(map[string]any{"passwords": map[string]any{"auth": "none"}})); strings.Contains(got, "none") {
		t.Errorf("the password of a user called auth gets through: %s", got)
	}
}
