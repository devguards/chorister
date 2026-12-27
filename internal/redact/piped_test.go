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
