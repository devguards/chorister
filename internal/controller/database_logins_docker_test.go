//go:build docker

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

package controller

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// postgresImage is the PostgreSQL that StackGres runs for chorister, as its authors publish it.
const postgresImage = "postgres:16.16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"

// What PostgreSQL answers.
const (
	denied    = "permission denied"
	noLogin   = "is not permitted to log in"
	badLogin  = "password authentication failed"
	endedHard = "terminating connection due to administrator command"
)

// TestImageLogins runs the SQL for the logins of consumers in PostgreSQL, and then does what they
// may do and what they may not.
func TestImageLogins(t *testing.T) {
	const container, name, ownPassword = containerPrefix + "postgres", "pay-main", "own"
	_ = exec.Command("docker", "rm", "-f", "-v", container).Run()
	docker(t, "run", "-d", "--name", container, "-e", "POSTGRES_PASSWORD=unused", "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256", postgresImage)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", container).Run() })

	// psql runs sql over the network, where PostgreSQL asks for the password. Without a user it is the superuser,
	// over the socket, as StackGres does it.
	psql := func(user, password, database, sql string) *exec.Cmd {
		args := []string{"exec", "-i", "-e", "PGPASSWORD=" + password, container, "psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", database}
		if user != "" {
			args = append(args, "-h", "127.0.0.1", "-U", user)
		} else {
			args = append(args, "-U", "postgres")
		}
		cmd := exec.Command("docker", args...)
		cmd.Stdin = strings.NewReader(sql)
		return cmd
	}
	super := func(database, sql string) string {
		t.Helper()
		out, err := psql("", "", database, sql).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", sql, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// try expects that sql works, or fails with what refused says.
	try := func(user, password, database, sql, refused string) {
		t.Helper()
		out, err := psql(user, password, database, sql).CombinedOutput()
		switch {
		case refused == "" && err != nil:
			t.Errorf("%s in %s, %s: %s", user, database, sql, out)
		case refused != "" && (err == nil || !strings.Contains(string(out), refused)):
			t.Errorf("%s in %s, %s: want %q, got %v %s", user, database, sql, refused, err, out)
		}
	}
	until := func(what string, done func() bool) {
		t.Helper()
		for range 150 {
			if done() {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("still not: %s", what)
	}
	until("PostgreSQL listens", func() bool { return psql("postgres", "unused", "postgres", "SELECT 1").Run() == nil })
	super("postgres", "CREATE EXTENSION dblink")

	verifier := func(password string) string {
		v, err := scramVerifier(password, []byte("0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	owners, err := loginScripts(name, verifier(ownPassword))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range owners {
		super("postgres", entry.(map[string]any)["script"].(string))
	}
	login := func(user, access string) *consumerLogin {
		return &consumerLogin{status: choristerv1alpha1.DatabaseConsumer{User: user, Access: access}, password: "of " + user}
	}
	consumers := func(logins ...*consumerLogin) string {
		var verifiers []string
		for _, l := range logins {
			verifiers = append(verifiers, verifier(l.password))
		}
		sql, err := consumersScript(name, logins, verifiers)
		if err != nil {
			t.Fatal(err)
		}
		return sql
	}
	own := func(sql string) { t.Helper(); try(name, ownPassword, name, sql, "") }

	own("CREATE TABLE before (i serial, v text); INSERT INTO before (v) VALUES ('a'); CREATE SCHEMA more; CREATE TABLE more.before (i serial, v text)")
	super("postgres", "CREATE ROLE other LOGIN PASSWORD 'other'; CREATE DATABASE extra")
	// As out of a backup: a user with the password of then, and one whose way is gone.
	const comment = "chorister: login of a consumer"
	super("postgres", `CREATE ROLE "shop.web" LOGIN PASSWORD 'old'; COMMENT ON ROLE "shop.web" IS '`+comment+`';
CREATE ROLE "shop.old" LOGIN PASSWORD 'old'; COMMENT ON ROLE "shop.old" IS '`+comment+`'`)

	reader, writer := login("shop.web", choristerv1alpha1.AccessRead), login("shop.ops", choristerv1alpha1.AccessWrite)
	super("postgres", consumers(reader, writer))
	super("postgres", consumers(reader, writer)) // A second time changes nothing.
	own("CREATE TABLE after (i serial, v text); INSERT INTO after (v) VALUES ('a'); CREATE TABLE more.after (i serial, v text); CREATE SCHEMA late; CREATE TABLE late.after (i serial, v text)")

	try("shop.old", "old", name, "SELECT 1", badLogin)
	try("shop.web", "old", name, "SELECT 1", badLogin)
	tables := []string{"before", "more.before", "after", "more.after", "late.after"}
	for _, table := range tables {
		for _, sql := range []string{"INSERT INTO @ VALUES (7, 'b')", "UPDATE @ SET v = 'c'", "DELETE FROM @", "TRUNCATE @", "DROP TABLE @"} {
			sql = strings.ReplaceAll(sql, "@", table)
			want := denied
			if strings.HasPrefix(sql, "DROP") {
				want = "must be owner"
			}
			try("shop.web", reader.password, name, sql, want)
			if strings.HasPrefix(sql, "INSERT") || strings.HasPrefix(sql, "UPDATE") || strings.HasPrefix(sql, "DELETE") {
				want = ""
			}
			try("shop.ops", writer.password, name, sql, want)
		}
		try("shop.web", reader.password, name, "SELECT * FROM "+table, "")
		try("shop.ops", writer.password, name, "INSERT INTO "+table+" (v) VALUES ('numbered')", "")
	}
	// Nobody but the owner fills the volume, whatever database they go to.
	databases := strings.Fields(super("postgres", "SELECT datname FROM pg_database WHERE datallowconn"))
	if !slices.Contains(databases, "template1") || !slices.Contains(databases, "extra") {
		t.Fatalf("databases: %v", databases)
	}
	for user, password := range map[string]string{"shop.web": reader.password, "shop.ops": writer.password, "other": "other"} {
		for _, database := range databases {
			for _, sql := range []string{"CREATE TABLE mine (i int)", "CREATE SCHEMA mine", "CREATE TEMPORARY TABLE mine (i int)",
				"SELECT lo_creat(-1)", "SELECT lo_create(0)", "SELECT lo_from_bytea(0, 'x')"} {
				try(user, password, database, sql, denied)
			}
		}
		try(user, password, "postgres", "SELECT rolpassword FROM pg_authid", denied)
	}
	own("SELECT lo_creat(-1), lo_create(0), lo_from_bytea(0, 'x'); CREATE TEMPORARY TABLE mine (i int)")

	// PostgreSQL lets every user change its own password. That shuts out only those who have the Secret, until the
	// script runs again. The mark by which chorister finds the user stays.
	try("shop.web", reader.password, name, `ALTER ROLE "shop.web" PASSWORD 'mine'`, "")
	try("shop.web", reader.password, name, "SELECT 1", badLogin)
	try("shop.web", "mine", name, `COMMENT ON ROLE "shop.web" IS NULL`, denied)
	try("shop.web", "mine", name, `ALTER ROLE "shop.web" RENAME TO free`, "cannot be renamed")
	try("shop.web", "mine", name, `ALTER ROLE "shop.ops" PASSWORD 'mine'`, denied)
	super("postgres", consumers(reader, writer))
	try("shop.web", "mine", name, "SELECT 1", badLogin)
	try("shop.web", reader.password, name, "SELECT 1", "")
	// It works for the end of the login too, below.
	try("shop.web", reader.password, name, `ALTER ROLE "shop.web" PASSWORD 'mine'`, "")
	reader.password = "mine"

	// The way of the reader goes while it is connected. The end of the script waits here for a
	// transaction, and meanwhile the reader comes back.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	connected := psql("shop.web", reader.password, name, "SELECT 'in', pg_sleep(60)")
	ended := make(chan string, 1)
	go func() { out, _ := connected.CombinedOutput(); ended <- string(out) }()
	sessions := func(where string) string {
		return super("postgres", "SELECT count(*) FROM pg_stat_activity WHERE "+where)
	}
	until("the reader is connected", func() bool { return sessions("usename = 'shop.web'") == "1" })
	holds := psql("", "", name, "BEGIN; GRANT SELECT ON before TO other; SELECT pg_sleep(600)")
	holds.WaitDelay = time.Second
	go func() { _ = holds.Run() }()
	until("the transaction is open", func() bool {
		return sessions("query LIKE '%GRANT SELECT ON before%' AND pid <> pg_backend_pid()") == "1" || sessions("query LIKE 'SELECT pg_sleep(600)%'") == "1"
	})
	script := make(chan string, 1)
	go func() {
		out, err := psql("", "", "postgres", consumers(writer)).CombinedOutput()
		if err != nil {
			script <- err.Error() + string(out)
		}
		close(script)
	}()
	select {
	case said := <-ended:
		if !strings.Contains(said, endedHard) {
			t.Errorf("the connection of the reader ended with %s", said)
		}
	case <-ctx.Done():
		t.Fatal("the reader is still connected")
	}
	until("the script waits", func() bool { return sessions("wait_event_type = 'Lock'") != "0" })
	try("shop.web", reader.password, name, "SELECT 1", noLogin)
	super("postgres", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep(600)%'")
	if said := <-script; said != "" {
		t.Fatalf("the script: %s", said)
	}
	try("shop.web", reader.password, name, "SELECT 1", badLogin)
	if left := super("postgres", "SELECT count(*) FROM pg_roles WHERE rolname = 'shop.web'") + sessions("usename = 'shop.web'"); left != "00" {
		t.Errorf("users and connections left of the reader: %s", left)
	}
	try("shop.ops", writer.password, name, "INSERT INTO before (v) VALUES ('b')", "")
	super("postgres", consumers())
	try("shop.ops", writer.password, name, "SELECT 1", badLogin)
	try(name, ownPassword, name, "SELECT * FROM before", "")
}
