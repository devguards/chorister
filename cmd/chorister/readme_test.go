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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	spoken   = regexp.MustCompile("`chorister ([^`\n]+)`")
	shell    = regexp.MustCompile("(?ms)^ *```bash\n(.*?)^ *```$")
	typed    = regexp.MustCompile(`(?m)(?:^|[ (])chorister ([^\n&|;)]*)`)
	sentence = regexp.MustCompile(` #.*$`)
)

// commandsIn returns the arguments of every command of chorister that a document shows.
func commandsIn(text string) (all [][]string) {
	add := func(line string) {
		line = strings.NewReplacer(`"`, "", "'", "").Replace(sentence.ReplaceAllString(line, ""))
		all = append(all, strings.Fields(line))
	}
	for _, block := range shell.FindAllStringSubmatch(text, -1) {
		for _, command := range typed.FindAllStringSubmatch(strings.ReplaceAll(block[1], "\\\n", " "), -1) {
			add(command[1])
		}
	}
	for _, command := range spoken.FindAllStringSubmatch(text, -1) {
		add(command[1])
	}
	return all
}

// Whoever types what the documents say gets no "unknown command" and no "unknown flag".
func TestCommandsInTheDocuments(t *testing.T) {
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, file := range append(files, "../../README.md") {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, args := range commandsIn(string(text)) {
			found++
			cmd, rest, err := newRootCmd().Find(args)
			if err == nil {
				err = cmd.ParseFlags(rest)
			}
			if err == nil && cmd.HasSubCommands() && len(cmd.Flags().Args()) > 0 {
				err = cmd.Help() // It would show its help, and nobody means that.
				t.Errorf("%s: %s has no command %v", file, cmd.CommandPath(), cmd.Flags().Args())
			}
			if err != nil {
				t.Errorf("%s: chorister %s: %v", file, strings.Join(args, " "), err)
			}
		}
	}
	if found < 30 {
		t.Errorf("found only %d commands: does this test still see them?", found)
	}
}
