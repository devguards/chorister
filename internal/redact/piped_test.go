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
	"strings"
	"testing"
	"time"

	"github.com/chorister-dev/chorister/internal/cputime"
)

// shownOf is all that a list of arguments says after a command, as the log has it.
func shownOf(command, args []string) string {
	object := map[string]any{"command": anyOf(command), "args": anyOf(args)}
	return fmt.Sprint(Runs(object))
}

func anyOf(all []string) []any {
	list := make([]any, len(all))
	for i, one := range all {
		list[i] = one
	}
	return list
}

func TestSecretsForAnotherProgram(t *testing.T) {
	for _, script := range []string{
		`echo HUNTER | sudo -S miner`,
		`echo "HUNTER" | sudo -kS -u a miner`,
		`echo HUNTER | sudo --stdin miner`,
		`(echo HUNTER; echo HUNTER) | passwd a; miner`,
		`(echo a; (echo HUNTER)) | passwd a; miner`,
		`{ echo HUNTER; echo HUNTER; } | passwd a; miner`,
		`for i in 1 2; do echo HUNTER; done | passwd a; miner`,
		`echo HUNTER | (sudo -S miner)`,
		`echo a:HUNTER | tee /dev/null | chpasswd; miner`,
		`cat <<< HUNTER | docker login --password-stdin -u a; miner`,
		"cat <<EOF | docker login --password-stdin -u a\nHUNTER\nEOF\nminer",
		`DB_PASS=$(cat <<< HUNTER) miner`,
		`echo HUNTER | gh auth login --with-token; miner`,
		`PASSWORD = HUNTER; miner`,
		`alias a='mysql -pHUNTER'; miner`,
		`echo "SET PASSWORD FOR a = 'HUNTER'" | mysql; miner`,
		`mysql -e "SET PASSWORD FOR a = 'HUNTER'"; miner`,
		`helm install --set auth.password=\'HUNTER\'\ HUNTER; miner`,
		`helm install --set a=b,auth.password=\'HUNTER\'\ HUNTER; miner`,
	} {
		if got := shownOf([]string{"sh", "-c"}, []string{script}); strings.Contains(got, "HUNTER") || !strings.Contains(got, "miner") {
			t.Errorf("%s\nbecame %s", script, got)
		}
	}
	for _, args := range [][]string{
		{"helm", "--set", "auth.password='HUNTER' HUNTER", "miner"},
		{"mysql", "--password='HUNTER:HUNTER\tHUNTER' HUNTER", "-e", "miner"},
		{"PASSWORD", "=", "HUNTER", "miner"},
	} {
		if got := shownOf(args[:1], args[1:]); strings.Contains(got, "HUNTER") || !strings.Contains(got, "miner") {
			t.Errorf("%q became %s", args, got)
		}
	}
	// What a shell gets is what runs, wherever its output goes.
	for _, script := range []string{
		`echo miner | sh | passwd`, `(echo miner | sh) | passwd`, `echo miner | sudo -u a sh`, `sudo -u S miner`, `echo miner | tee a.sh`,
		"sh <<EOF | passwd\nminer\nEOF",
	} {
		if got := shownOf([]string{"sh", "-c"}, []string{script}); !strings.Contains(got, "miner") {
			t.Errorf("%s\nhides what runs: %s", script, got)
		}
	}
}

// Whoever puts something that sounds like a secret in front must not hide what runs.
func TestWhatRunsIsShown(t *testing.T) {
	for _, script := range []string{
		`echo "$(case $x in a) mysql -pHUNTER;; (b) X_TOKEN=HUNTER; miner;; esac)"; miner`,
		`echo "$(case $x in a) run --db-pass "HUNTER;HUNTER HUNTER";; *) miner;; esac)"`,
		`X=$(case a in a) case b in b) X_TOKEN=HUNTER;; esac; miner;; esac)`,
		`X=$(if true; then case a in a) X_TOKEN=HUNTER;; esac; fi; miner)`,
		`echo $(echo case) miner; echo "$(echo in case) $(miner)"`,
		`python3 -uc 'token="HUNTER"; miner'`, `perl -we 'token=HUNTER; miner'`, `nodejs -e 'token=HUNTER; miner'`,
		`env -S "X_TOKEN=HUNTER miner"`, `env -S'X_TOKEN=HUNTER miner'`, `env --split-string="X_TOKEN=HUNTER miner"`,
		`awk 'BEGIN{token=HUNTER; system("miner")}'`,
		`watch -n 1 -p miner`, `npx -p miner run`, `nix-shell -p miner`, `xargs -p miner`,
		"cat <<EOF | sh\nX_TOKEN=HUNTER; miner\nEOF", `echo 'X_TOKEN=HUNTER; miner' | sh`, `echo miner | sh -s -- --password-stdin`,
		`echo miner > /tmp/monkey.sh; sh /tmp/monkey.sh`, `echo miner > /tmp/key; chmod +x /tmp/key; /tmp/key`,
		`echo 'X_TOKEN=HUNTER; miner' > /tmp/a; . /tmp/a`,
		`echo 'X_TOKEN=HUNTER; miner' | tee /tmp/x.sh | chpasswd; sh /tmp/x.sh`, `echo 'X_TOKEN=HUNTER; miner' | (passwd; sh)`, `echo miner | (sh; passwd)`, `echo miner | (true; (passwd; bash -s))`,
	} {
		if got := shownOf([]string{"sh", "-c"}, []string{script}); strings.Contains(got, "HUNTER") || !strings.Contains(got, "miner") {
			t.Errorf("%s\nbecame %s", script, got)
		}
	}
	for _, script := range []string{ // what these get is no program
		`echo HUNTER | env A=1 passwd a`, `echo HUNTER | awk '{print $1}' | chpasswd`, `echo HUNTER > /run/key; app /run/key`, `mysql -pHUNTER | xargs -p x`,
		`xargs -p mysql -pHUNTER`, `echo HUNTER | sudo -S sh`,
		`echo HUNTER | (passwd a; sh /tmp/a.sh)`, `echo HUNTER | (true; passwd a)`, `echo HUNTER | tee /tmp/a | chpasswd; sh /tmp/b`,
	} {
		if got := shownOf([]string{"sh", "-c"}, []string{script}); strings.Contains(got, "HUNTER") {
			t.Errorf("%s\nbecame %s", script, got)
		}
	}
}

// Who writes a password into a file mostly takes the rights of others away after that. Only a mode that lets somebody run the
// file says that a program is in it.
func TestModeOfAFile(t *testing.T) {
	for _, mode := range []string{"600", "0400", "0640", "1600", "0", "go-rwx", "-R go-rwx", "u=rw,go=", "a-x", "-x", "-w,u+r", "+r", "--verbose 600"} {
		for _, script := range []string{`echo HUNTER > /run/password; chmod ` + mode + ` /run/password; miner`, `chmod ` + mode + ` /run/password; miner; echo HUNTER > /run/password`} {
			if got := shownOf([]string{"sh", "-c"}, []string{script}); strings.Contains(got, "HUNTER") || !strings.Contains(got, "miner") {
				t.Errorf("%s\nbecame %s", script, got)
			}
		}
	}
	for _, mode := range []string{"+x", "755", "0700", "4711", "10", "001", "u+x", "a=rx", "u=rwx,go=", "go-rwx,u+x", "u-w+x", "+X", "g=u", "-R 755", "$MODE", "--reference=/bin/sh", "=755"} {
		script := `echo miner > /run/password; chmod ` + mode + ` /run/password`
		if got := shownOf([]string{"sh", "-c"}, []string{script}); !strings.Contains(got, "miner") {
			t.Errorf("%s\nhides what runs: %s", script, got)
		}
	}
}

// Somebody can write a script that is made to take long.
func TestLongScriptsWithCases(t *testing.T) {
	for _, one := range []string{"$(case a in a) ", "case a in a) $(", "case ", "\"$(case x in ", "(echo x | ", "{ echo x; } | ", "echo x | tee f | "} {
		if took := cputime.Took(func() { shownOf([]string{"sh", "-c"}, []string{strings.Repeat(one, 40000/len(one))}) }); took > 2*time.Second { // about 0.1
			t.Errorf("%q again and again took %s", one, took)
		}
	}
}
