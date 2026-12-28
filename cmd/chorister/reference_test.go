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

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const commandReference = "../../docs/reference/commands.md"

// audiences groups the commands by who usually types them. Each command with something to do is in here.
var audiences = []struct {
	title, about string
	commands     []string
}{
	{"If you develop", "These work with a membership in the domain, from your own sandbox. " +
		"Making or destroying a sandbox takes an administrator. " +
		"Name the application with `--app`, and what you look at in production with `--namespace`, " +
		"because members can't read the application itself.", []string{
		"apply", "diff", "promote", "requests", "wait", "get", "logs", "events",
		"sandbox list", "sandbox status", "serve", "login", "version",
	}},
	{"If you approve", "You need a membership with a role that the application counts, " +
		"see [Add and remove people](../people.md).", []string{
		"requests", "approve", "reject", "serve",
	}},
	{"If you run the platform", "These take the rights of an administrator of the cluster. " +
		"No role in an application gives them.", []string{
		"setup", "uninstall", "status",
		"admin app create", "admin app list", "admin app get", "admin app set-policy", "admin app delete",
		"admin domain create", "admin domain list", "admin domain get", "admin domain set-sensitivity", "admin domain delete",
		"admin member add", "admin member list", "admin member audit", "admin member remove",
		"sandbox create", "sandbox destroy",
		"admin isolate", "admin unisolate",
		"admin quotas", "admin resource list", "admin resource delete",
		"admin scan", "admin vulnerabilities list", "admin vulnerabilities get",
		"admin finops report", "admin finops budget",
		"admin cluster status", "admin cluster requirements", "admin upgrade", "admin export-config", "export",
	}},
	{"If you prepare or check an audit", "All but `evidence verify` read the cluster " +
		"and take the rights of an administrator. " +
		"`evidence verify` needs no cluster at all.", []string{
		"admin access", "admin compliance status", "admin compliance report",
		"admin audit", "admin audit verify", "admin member audit",
		"admin evidence collect", "admin evidence verify",
	}},
}

// prose makes Markdown of a help text: what is indented there is a table or a command, and stays as it is.
func prose(text string) string {
	var out strings.Builder
	inside := false
	for line := range strings.SplitSeq(strings.TrimSpace(text), "\n") {
		if indented := strings.HasPrefix(line, "  "); indented != inside && line != "" {
			if inside = indented; inside {
				out.WriteString("\n```\n")
			} else {
				out.WriteString("```\n\n")
			}
		}
		if inside {
			out.WriteString(line + "\n")
			continue
		}
		out.WriteString(strings.NewReplacer("<", `\<`, "*", `\*`, "|", `\|`).Replace(line) + "\n")
	}
	if inside {
		out.WriteString("```\n")
	}
	return out.String()
}

func anchor(command string) string {
	return strings.ReplaceAll("chorister "+command, " ", "-")
}

// renderCommands writes the page about all commands, from what each says about itself.
func renderCommands(root *cobra.Command) (string, error) {
	var out strings.Builder
	out.WriteString(`<!-- Made by "make docs" from the help texts in cmd/chorister. Change those, not this page. -->

# All commands

Each command explains itself, too: add ` + "`--help`" + `. This page has the same texts,
first by who needs what, then one by one.

These work with every command that asks the cluster:

` + "```\n" + root.PersistentFlags().FlagUsages() + "```\n")

	named := map[string]bool{}
	for _, a := range audiences {
		fmt.Fprintf(&out, "\n## %s\n\n%s\n\n| Command | What it does |\n|---|---|\n", a.title, a.about)
		for _, name := range a.commands {
			cmd, rest, err := root.Find(strings.Fields(name))
			if err != nil || len(rest) > 0 {
				return "", fmt.Errorf("there is no command %q: take it out of audiences", name)
			}
			named[name] = true
			fmt.Fprintf(&out, "| [`%s`](#%s) | %s |\n", name, anchor(name), strings.TrimSpace(prose(cmd.Short)))
		}
	}

	out.WriteString("\n## One by one\n")
	var missing []string
	var each func(cmd *cobra.Command)
	each = func(cmd *cobra.Command) {
		for _, sub := range cmd.Commands() {
			name := strings.TrimPrefix(sub.CommandPath(), root.Name()+" ")
			if sub.Hidden || name == "help" || name == "completion" {
				continue
			}
			if sub.Runnable() {
				if !named[name] {
					missing = append(missing, name)
				}
				fmt.Fprintf(&out, "\n### chorister %s\n\n%s.\n", name, strings.TrimSpace(prose(sub.Short)))
				if sub.Long != "" {
					out.WriteString("\n" + prose(sub.Long))
				}
				fmt.Fprintf(&out, "\n```\n%s\n", sub.UseLine())
				if flags := sub.LocalNonPersistentFlags().FlagUsages(); flags != "" {
					out.WriteString("\n" + flags)
				}
				out.WriteString("```\n")
				if sub.Example != "" {
					lines := strings.Split(strings.Trim(sub.Example, "\n"), "\n")
					for i := range lines {
						lines[i] = strings.TrimPrefix(lines[i], "  ")
					}
					fmt.Fprintf(&out, "\nFor example:\n\n```bash\n%s\n```\n", strings.Join(lines, "\n"))
				}
			}
			each(sub)
		}
	}
	each(root)
	if len(missing) > 0 {
		return "", fmt.Errorf("say in audiences who uses these commands: %s", strings.Join(missing, ", "))
	}
	return out.String(), nil
}

// The page about the commands says what the commands say. "make docs" writes it.
func TestCommandReference(t *testing.T) {
	page, err := renderCommands(newRootCmd())
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_DOCS") != "" {
		if err := os.MkdirAll(filepath.Dir(commandReference), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(commandReference, []byte(page), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	saved, err := os.ReadFile(commandReference)
	if err != nil {
		t.Fatalf("%v. Run: make docs", err)
	}
	if string(saved) != page {
		is, want := strings.Split(string(saved), "\n"), strings.Split(page, "\n")
		i := 0
		for i < len(is) && i < len(want) && is[i] == want[i] {
			i++
		}
		t.Errorf("docs/reference/commands.md is out of date from line %d on. Run: make docs", i+1)
	}
}

// Somebody who reads the help for the first time finds in each what it does and one example that they can type.
func TestEachCommandExplainsItself(t *testing.T) {
	var each func(cmd *cobra.Command)
	each = func(cmd *cobra.Command) {
		for _, sub := range cmd.Commands() {
			if slices.Contains([]string{"help", "completion"}, sub.Name()) {
				continue
			}
			if sub.Runnable() && sub.Example == "" {
				t.Errorf("%s has no example", sub.CommandPath())
			}
			if len(strings.Fields(sub.Long)) < 6 {
				t.Errorf("%s doesn't explain what it does: %q", sub.CommandPath(), sub.Long)
			}
			each(sub)
		}
	}
	each(newRootCmd())
}
