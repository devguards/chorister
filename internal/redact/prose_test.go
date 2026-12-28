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
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestSecretsInSentences(t *testing.T) {
	for text, want := range map[string]string{
		"password: @":                      "password: ***",
		"Password: @, please":              "Password: ***, please",
		"password:@":                       "password:***",
		"password: '@' is wrong":           "password: '***' is wrong",
		"Passwort: @":                      "Passwort: ***",
		"password @":                       "password ***",
		"log in with password @; then ask": "log in with password ***; then ask",
		"password \"@\" is wrong":          "password \"***\" is wrong",
		"the password is @":                "the password is ***",
		"the password is now @ and the user is dana":     "the password is now *** and the user is dana",
		"the password was \"@\".":                        "the password was \"***\".",
		"env DB_PASSWORD: @":                             "env DB_PASSWORD: ***",
		"db-password: @\nuser: a":                        "db-password: ***\nuser: a",
		"x-api-key: @":                                   "x-api-key: ***",
		"api key: @":                                     "api key: ***",
		"got token @ from it":                            "got token *** from it",
		"client secret: @":                               "client secret: ***",
		"spec.password: Invalid value: \"@\": too short": "spec.password: Invalid value: \"***\": too short",
		`{"note":"the password is @","by":"dana"}`:       `{"note":"the password is ***","by":"dana"}`,
		`failed: \"password: @\"`:                        `failed: \"password: ***\"`,
	} {
		for _, secret := range []string{"Tr0ub4dorKx9", "hunter2", "S3cr!t/x+y=", "Hunter2x;Hunter2x"} {
			text := strings.ReplaceAll(text, "@", secret)
			if got := Text(text); got != want {
				t.Errorf("%s\nbecame %s\nwant   %s", text, got, want)
			}
		}
		if got := Text(want); got != want {
			t.Errorf("a second time changes %s to %s", want, got)
		}
	}
	// A word of a language is one only where nothing else can stand.
	for text, want := range map[string]string{
		"password: sunshine": "password: ***", "the password is sunshine": "the password is ***", "password: sunshine, user: dana": "password: ***, user: dana",
		"password: sunshine user: dana": "password: *** user: dana", "password 'sunshine'": "password '***'", "the PIN has password 4711": "the PIN has password ***",
	} {
		if got := Text(text); got != want {
			t.Errorf("%s\nbecame %s\nwant   %s", text, got, want)
		}
	}
	if got := Text("token: " + strings.Repeat("a1", 5000) + ", then"); got != "token: ***, then" {
		t.Errorf("%.100s", got)
	}
	const secret = "Tr0ub4dorKx9"
	err := errors.New("env DB_PASSWORD: " + secret)
	for _, got := range []string{
		Errorf("write config: %s", "password: "+secret).Error(), Errorf("write config: %w", err).Error(), Sprintf("%s, %v", "db.password: "+secret, err),
		fmt.Sprint(Details(map[string]string{"reason": "the password is " + secret})), Join([]string{"password " + secret, "x"}, ", "),
		fmt.Sprint(Fields(map[string]any{"metadata": map[string]any{"annotations": map[string]any{"note": "password: " + secret}}})),
	} {
		if strings.Contains(got, secret) || !strings.Contains(got, Hidden) {
			t.Error(got)
		}
	}
	if !errors.Is(Errorf("write config: %w", err), err) {
		t.Error("nobody finds the error in the one around it")
	}
}

// All this has the word in it, and an auditor needs what is next to it.
func TestSentencesAboutSecrets(t *testing.T) {
	for _, text := range []string{
		"the password was changed by dana@example.com at 2026-12-27T10:00:00Z", "password: not set", "password: none", "password: Required value", "password: rotated",
		"the password is wrong", "the password was written by dana1", "password authentication failed for user \"dana1\"", "new password for db1", "password: open: no such file",
		"Secret shop--database--main2-credentials was deleted by dana1", "secret: main-credentials", "secret: shop/db1-credentials", "Secret db-password: is there",
		"token expired at 2026-12-27T10:00:00Z", "token: expired", "token 2026-12-27T10:00:00Z", "invalid token: unexpected end", "token kept 15m, then away",
		"link \"token\" from shop/api to shop/token:8080", "password scram-sha-256", "password in /etc/app2/password", "run password $(evil2 x)", "password --file=evil2", "password: |",
		"credentials: grafana-login", "tokens: 3", "secrets: get, list",
		// How it is with one, and what somebody did with it.
		"password: exists", "the password is identical", "the token is stale.", "the password was fresh.", "password: stale", "password: works, since May", "password: outdated", "the password is current",
		"password: admin1 wrote it", "password: dana2 changed that", "password: ops1 rotated the old one",
		"password: 12345 bytes", "password: 4096 characters", "the token is 3600 seconds old", "password: 2048 bits",
		// Names of Secrets that end with something at random.
		"credentials: main-login-x7k2p", "secret: main-login-x7k2p", "the secret is shop/main-login-x7k2p", "secret: \"a-b2-c3\" is gone", "secret: \"main-login-x7k2p\"", "Secret: \"main-login-7d9c8b6f5d\" was deleted",
		"credentials: \"main2-login\" has no owner", "token main-login-x7k2p expired", "failed: \\\"secret: \\\"a-b2-c3\\\" is gone\\\"",
		// From STATUS.md and docs.
		"Until then `Ready` says what it waits for: a new password for shop/main", "whoever writes there can put a password into it", "the token of a pod in chorister's namespace",
		"the one that somebody wrote opens the database from then on", "`kubectl create token chorister-controller-manager -n cho-system --bound-object-kind Pod`",
		"`password`. A compute names it in `env`", "New ones with the old password are refused until the pod is replaced", "chorister keeps no password, so it can't put an earlier one back",
	} {
		if got := Text(text); got != text {
			t.Errorf("%s\nbecame %s", text, got)
		}
	}
	// The same words behind another name, or without what makes them a name, are a password.
	for text, want := range map[string]string{
		"password: main-login-x7k2p": "password: ***", "password: admin1 wrote": "password: *** wrote", "password: Hunter2x wrote it": "password: *** wrote it", "password: 12345 is wrong": "password: *** is wrong",
		`"secret": "main-login-x7k2p"`: `"secret": "***"`, `client_secret: "main-login-x7k2p"`: `client_secret: "***"`, `secret: "correct-horse-battery"`: `secret: "***"`, `secret: "hunter2" is gone`: `secret: "***" is gone`,
		`password: "a-b2-c3" is gone`: `password: "***" is gone`, "secret: main-login-hunter2x": "secret: ***", `secret="a-b2-c3" is gone`: `secret="***" is gone`,
	} {
		if got := Text(text); got != want {
			t.Errorf("%s\nbecame %s\nwant   %s", text, got, want)
		}
	}
	for _, path := range []string{"data[password]", "password", "spec.token", "env[token].value", "Secret", "main-credentials"} {
		if got := Path(path); got != path {
			t.Errorf("the path %s became %s", path, got)
		}
	}
	// Whoever takes such a name hides nothing behind it.
	for _, text := range []string{Sprintf("%s changed by %s", "password", "dana1"), Sprintf("%s %s", "token", "dana1"), Sprintf("%s: %s", "password", "dana1"), Join([]string{"my password", "dana1"}, " ")} {
		if got := Text(text); !strings.HasSuffix(got, "dana1") {
			t.Error(got)
		}
	}
}

var verb = regexp.MustCompile(`%(?:\[\d+\])?[+#]?[\d.]*[a-zA-Z]`)

// Every text that chorister writes stays as it is, with names and times in it as they are in a cluster.
func TestTextsOfChorister(t *testing.T) {
	names, seen := []string{"main-credentials", "dana@example.com", "db1", "shop--database--main2-credentials", "2026-12-27T10:00:00Z", "wrong"}, 0
	hasPassword := func(text string) bool { return strings.Contains(text, " PASSWORD ") } // what PostgreSQL gets from chorister
	look := func(file string, literal *ast.BasicLit) {
		text, err := strconv.Unquote(literal.Value)
		if low := lower(text); err != nil || hasPassword(text) || !slices.ContainsFunc(words, func(word string) bool { return strings.Contains(low, word) }) && !strings.Contains(text, "%") {
			return
		}
		seen++
		for i := range names {
			is := verb.ReplaceAllStringFunc(strings.ReplaceAll(text, "%d%s", "%d"), func(verb string) string {
				i++
				switch name := names[i%len(names)]; verb[len(verb)-1] {
				case 'd':
					return "4096"
				case 'w':
					return "connection refused"
				case 'q':
					return strconv.Quote(name)
				default:
					return name
				}
			})
			if got := prose(is); got != is {
				t.Errorf("%s: %s\nbecame %s", file, is, got)
				return
			}
		}
	}
	for _, dir := range []string{"../../internal", "../../cmd", "../../api"} {
		if err := filepath.WalkDir(dir, func(file string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") || strings.Contains(file, "/redact/") {
				return err
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			if err == nil {
				ast.Inspect(parsed, func(node ast.Node) bool {
					if literal, ok := node.(*ast.BasicLit); ok && literal.Kind == token.STRING {
						look(file, literal)
					}
					return true
				})
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// And what it says about itself, but for the examples of a password.
	files, _ := filepath.Glob("../../docs/*.md")
	more, _ := filepath.Glob("../../docs/*/*.md")
	files = append(files, more...)
	for _, file := range append(files, "../../STATUS.md", "../../README.md") {
		content, err := os.ReadFile(file)
		if err != nil || len(files) == 0 {
			t.Fatalf("%d files, %v", len(files), err)
		}
		for line := range strings.Lines(string(content)) {
			if got := prose(line); got != line && !strings.Contains(line, "hunter2") {
				t.Errorf("%s: %s\nbecame %s", file, line, got)
			}
		}
	}
	if seen < 1000 {
		t.Errorf("only %d texts", seen)
	}
}

// Some programs get a password without any name or option in front of it.
func TestSecretsByTheirPlace(t *testing.T) {
	const secret = "Tr0ub4dorKx9"
	for script, want := range map[string]string{
		"htpasswd -bc /etc/f admin @":                        "htpasswd -bc /etc/f admin ***",
		"htpasswd -nbB admin @ && run":                       "htpasswd -nbB admin *** && run",
		"htpasswd -c /etc/f admin":                           "htpasswd -c /etc/f admin",
		"rabbitmqctl add_user app @":                         "rabbitmqctl add_user app ***",
		"rabbitmqctl -n rabbit change_password app @":        "rabbitmqctl -n rabbit change_password app ***",
		"rabbitmqctl set_user_tags app administrator":        "rabbitmqctl set_user_tags app administrator",
		"docker exec vault vault login -no-print @":          "docker exec vault vault login -no-print ***",
		"vault login -method=userpass username=ada":          "vault login -method=userpass username=ada",
		"vault login -method userpass username=ada":          "vault login -method userpass username=ada",
		"vault kv get secret/a":                              "vault kv get secret/a",
		"mc alias set s3 https://s3 AKIAX @ --api S3v4":      "mc alias set s3 https://s3 AKIAX *** --api S3v4",
		"mc config host add s3 https://s3 AKIAX @":           "mc config host add s3 https://s3 AKIAX ***",
		"mc admin user add s3 ada @":                         "mc admin user add s3 ada ***",
		"mc admin policy attach s3 readwrite --user ada":     "mc admin policy attach s3 readwrite --user ada",
		"redis-cli -h c ACL SETUSER app on '>@' '~*' '+GET'": `redis-cli -h c ACL SETUSER app on ">***" '~*' '+GET'`,
		"redis-cli auth app @":                               "redis-cli auth app ***",
		"rabbitmqctl add_user":                               "rabbitmqctl add_user",
		"mcli admin user add s3 ada @":                       "mcli admin user add s3 ada ***",
		"valkey-cli auth @":                                  "valkey-cli auth ***",
		"/usr/bin/keydb-cli auth @":                          "/usr/bin/keydb-cli auth ***",
		"htpasswd -nb":                                       "htpasswd -nb",
		"htpasswd -nb admin":                                 "htpasswd -nb admin",
		"rabbitmqctl change_password -n rabbit app @":        "rabbitmqctl change_password -n rabbit app ***",
		"vault login @==":                                    "vault login ***",
		"mc alias s --api S3v4 s3 https://s3 AKIAX @":        "mc alias s --api S3v4 s3 https://s3 AKIAX ***",
		"mc config host a s3 https://s3 AKIAX @":             "mc config host a s3 https://s3 AKIAX ***",
		"mc admin user add s3 ada @ readwrite":               "mc admin user add s3 ada *** readwrite",
	} {
		is := strings.ReplaceAll(script, "@", secret)
		if got := fmt.Sprint(Command([]any{"sh", "-c"}, []any{is})); got != "["+want+"]" {
			t.Errorf("%s\nbecame %s\nwant   %s", is, got, want)
		}
		if strings.ContainsAny(is, "'&") {
			continue
		}
		if got := fmt.Sprint(Command(nil, anyOf(strings.Fields(is)))); got != "["+want+"]" {
			t.Errorf("as a list, %s\nbecame %s\nwant   %s", is, got, want)
		}
	}
	for name, secret := range map[string]bool{"KEYSTORE_PIN": true, "PIN": true, "keystorePin": true, "DB_PASSWORT": true, "SPIN": false, "PINNED": false, "shipping": false} {
		if got := fmt.Sprint(Secrets(map[string]any{"name": name, "value": "Tr0ub4dorKx9"})); strings.Contains(got, Hidden) != secret {
			t.Error(got)
		}
	}
}

// The other ways in which people write a password down where nothing but they themselves read it, they think.
func TestSecretsInFreeText(t *testing.T) {
	// Behind these also a word of a language is one: nothing else can stand there.
	for _, form := range []string{
		"password = @", "password =@", "password = get('@')", "password := @", "db-password = @", "user=admin pass=@", "user=admin, pass = @", "pass: @", "login ada, pass: @", "pw: @", "pwd: @", "PIN: @",
		"db.pass: @", "password -> @", "password => @", "password → @", "**password**: @", "**password:** @", "`password`: @", "password equals @", "das Passwort lautet @",
		"password for grafana: @", "password of the database: @", "password for \"app\": @", "The new password for grafana is @", "password for shop/db = @",
		"set the password to @", "dana changed the password to @, then left", "reset password to @", "changed the password of the database to @", "the password was changed to @", "password reset to @",
		"changed the password from old to @", "changed the password from @ to @", "the password of app was changed from @ to @.", "sshpass -p @ ssh x", "sshpass -p@ ssh x", "sshpass -v -p '@' ssh x", "curl -u admin:@ https://x.example", "ran curl -s -u 'admin:@' x",
		"curl --user admin:@ x", "mysql -u root -p@ shop", "redis-cli -h c -a @ ping", "docker login -u ada -p @",
		"CREATE USER app IDENTIFIED BY '@'", "IDENTIFIED BY @", "create user app identified by '@'", "ALTER USER app IDENTIFIED WITH caching_sha2_password BY '@'",
	} {
		for _, secret := range []string{"Tr0ub4dor&3x", "hunter2", "Zebra!Mond", "sunshine"} {
			text, want := strings.ReplaceAll(form, "@", secret), strings.ReplaceAll(form, "@", Hidden)
			if got := Text(text); got != want {
				t.Errorf("%s\nbecame %s", text, got)
			}
			if got := Text(want); got != want {
				t.Errorf("a second time changes %s to %s", want, got)
			}
		}
	}
	// Here it can be a word about the password, or the name of something, so only what is made up goes.
	for _, form := range []string{
		"password should be @", "password must be @", "the password will be @ from May", "password (@)", "password [@]", "password:\n  @", "Password: \n@\nuser: dana", "password: |\n  @\n",
		"credentials admin:@", "log in with credentials admin:@, then ask", "tests pass: @",
	} {
		for _, secret := range []string{"Tr0ub4dor&3x", "hunter2", "Zebra!Mond"} {
			text, want := strings.ReplaceAll(form, "@", secret), strings.ReplaceAll(form, "@", Hidden)
			if got := Text(text); got != want {
				t.Errorf("%s\nbecame %s", text, got)
			}
		}
		if text := strings.ReplaceAll(form, "@", "sunshine"); Text(text) != text {
			t.Errorf("%s\nbecame %s", text, Text(text))
		}
	}
	for text, want := range map[string]string{
		"password: hunter2 -> hunter3": "password: *** -> ***", "password 'hunter2' or 'hunter3'": "password '***' or '***'", "the password was hunter2, now hunter3x.": "the password was ***, now ***.",
		"password: hunter2 / hunter3 / hunter4": "password: *** / *** / ***", "password: hunter2 to dana": "password: *** to dana", "password: hunter2 -> gone": "password: *** -> gone",
		"curl -X POST -H 'A: b' -d x -k -s -u ada:hunter2 x": "curl -X POST -H 'A: b' -d x -k -s -u ada:*** x", "password: 'hunter2 is wrong": "password: '*** is wrong", "the password is \"hunter2": "the password is \"***", "curl -u ada:rivate x": "curl -u ada:*** x", "curl -u ada:secret x": "curl -u ada:*** x", "redis-cli -a policy ping": "redis-cli -a *** ping",
		"credentials: ada:sunshine": "credentials: ***", "x-token: 'sunshine' it was": "x-token: '***' it was", "X-Token is hunter2": "X-Token is ***", "token Ab1-9xYz2q": "token ***",
		"password - Tr0ub4dor&3x": "password - ***", "password – Tr0ub4dor&3x": "password – ***", "PIN: 4711": "PIN: ***", "pin:4711": "pin:***", "the pin is 4711": "the pin is ***",
		"password of token x1y2z3: gone": "password of token ***: gone",
	} {
		if got := Text(text); got != want {
			t.Errorf("%s\nbecame %s\nwant   %s", text, got, want)
		}
	}
	// This is about a password, or about something else.
	for _, text := range []string{
		"password for db1 was changed", "password for app: open /x: no such file", "password for app2: not set", "password of consumer shop2 is rotated", "password for app: timeout", "gave the password to dana1",
		"dana1 changed the app; eve sent the password to dana1", "set the password to expire", "password (db1)", "password (optional)", "password - db1 asks for it", "token - expired", "no password:\n  db1\n  shop-db1",
		"no password:\n  shop\n", "password:\n  secretKeyRef: x1", "password must be stronger", "password should be alphanumeric.", "the password will be rotated", "compass: north2", "spin: x2y3z4", "proxy_pass = web1x2", "pass 2 of 3",
		"tests pass=3 fail=0", "second pass: clean", "pin: sha256:0a1b2c3d", "credentials db:5432", "credentials main:password", "credentials shop/db1", "credentials app:v2", "image is identified by 'shop-api2'",
		"sshpass -p $PASS ssh x", "sshpass -p is not safe", "curl -u admin:$PASS x", "curl -u admin x", "mysql -port x", "curl -s https://x.example/a", "password = ", "password -> ", "changed the password to",
		"the password was changed from pod api2", "mysql -p shop2",
		"could not write main-credentials of shop: node1x2 is down", "the second pass node12 made", "password (shop2 has one)", "password:\n  node12 is down", "password:\n  shop-db12\n", "password: kerberos",
		"password - node12 asks for it", "db-password: shop", "main-credentials: 'shops' are gone", "token 'shopping' is a name", "PIN is loose", "shop/token is node12 now", "echo 'password ';x2=evil2;'x'", "env['token: '].node12",
	} {
		if got := Text(text); got != text {
			t.Errorf("%q\nbecame %q", text, got)
		}
	}
}

// Who chooses a name or writes a note must not be able to hide what others write behind it.
func TestFreeTextHidesNothingBehindIt(t *testing.T) {
	for _, begins := range []string{
		"pass", "PIN", "pw", "password =", "pass=", "pw:", "password ->", "password →", "**password**:", "password for grafana:", "password of the big old database is", "password for x",
		"password should be", "password equals", "changed the password to", "changed all the big old password of the big database to", "password was changed to", "changed the password from",
		"credentials", "sshpass -p", "sshpass -v -p", "redis-cli -h a -a", "docker login -u ada -p", "IDENTIFIED BY", "create user x identified by", "IDENTIFIED BY '", "curl -u admin:", "password (", "password -",
	} {
		for _, format := range []string{"%s %s", "%s %q", "%s (%s)", "%s, %s", "%s; %s", "%s by %s", "%s is %s", "%s -> %s", "%s = %s", "%s to %s"} {
			for _, name := range []string{"dana12", "Aa1bcdef2", "eve"} {
				if got := Text(Sprintf(format, begins, name)); !strings.Contains(got, name) {
					t.Errorf("%q and %s in %q: %s", begins, name, format, got)
				}
			}
		}
	}
	for _, name := range []string{"main-credentials", "db-password", "DB_PASSWORD", "shop/db-token", "compass", "pin-1"} { // they are everywhere in the log
		if got := Item(name); got != name {
			t.Errorf("%s became %s", name, got)
		}
	}
	for _, name := range []string{"password", "pass", "PIN"} {
		if got := Text(Sprintf("%s: %s", name, "dana12")); !strings.HasSuffix(got, "dana12") {
			t.Error(got)
		}
	}
}
