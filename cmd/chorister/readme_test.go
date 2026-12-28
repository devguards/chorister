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
	"slices"
	"strconv"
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

// documents returns the files that people read who use chorister.
func documents(t *testing.T) []string {
	t.Helper()
	files := make([]string, 0, 32)
	for _, pattern := range []string{
		"../../README.md", "../../config/samples/README.md", "../../docs/*.md", "../../docs/*/*.md",
	} {
		found, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, found...)
	}
	return files
}

var (
	fenced   = regexp.MustCompile("(?ms)^ *```.*?^ *```$")
	quoted   = regexp.MustCompile("`[^`\n]*`")
	link     = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading  = regexp.MustCompile(`(?m)^#+ +(.+)$`)
	noAnchor = regexp.MustCompile(`[^\p{L}\p{N}_ -]`)
)

// anchorsOf returns what a link can name in a document behind the "#", as GitHub makes it of the headings.
func anchorsOf(t *testing.T, file string) map[string]bool {
	t.Helper()
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, title := range heading.FindAllStringSubmatch(fenced.ReplaceAllString(string(text), ""), -1) {
		name := link.ReplaceAllString(title[1], "]")
		anchor := strings.ReplaceAll(noAnchor.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), ""), " ", "-")
		for n := 1; anchors[anchor]; n++ { // The second one of a name has -1 behind it.
			if next := anchor + "-" + strconv.Itoa(n); !anchors[next] {
				anchor = next
			}
		}
		anchors[anchor] = true
	}
	return anchors
}

// Whoever follows a link from one document to another one gets there, also to the right heading.
func TestLinksInTheDocuments(t *testing.T) {
	files, err := filepath.Glob("../../*.md")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, file := range slices.Compact(slices.Sorted(slices.Values(append(files, documents(t)...)))) {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		prose := quoted.ReplaceAllString(fenced.ReplaceAllString(string(text), ""), "")
		for _, to := range link.FindAllStringSubmatch(prose, -1) {
			if strings.Contains(to[1], "://") || strings.HasPrefix(to[1], "mailto:") {
				continue
			}
			found++
			name, anchor, _ := strings.Cut(to[1], "#")
			target := file
			if name != "" {
				target = filepath.Join(filepath.Dir(file), name)
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s: nothing is at %s", file, to[1])
			} else if anchor != "" && !anchorsOf(t, target)[anchor] {
				t.Errorf("%s: %s has no heading for #%s", file, target, anchor)
			}
		}
	}
	if found < 30 {
		t.Errorf("found only %d links: does this test still see them?", found)
	}
}

// Whoever types what the documents say gets no "unknown command" and no "unknown flag".
func TestCommandsInTheDocuments(t *testing.T) {
	found := 0
	for _, file := range documents(t) {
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

// A block is pasted as a whole. What comes right after a port-forward in the background would find nobody there yet.
func TestBlocksWaitForThePortForward(t *testing.T) {
	found := 0
	block := regexp.MustCompile("(?ms)^```bash\n(.*?)^```$")
	for _, file := range documents(t) {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range block.FindAllStringSubmatch(string(text), -1) {
			lines := strings.Split(strings.TrimSpace(match[1]), "\n")
			for i, line := range lines[:len(lines)-1] {
				if !strings.Contains(line, "port-forward") || !strings.HasSuffix(line, "&") {
					continue
				}
				found++
				if !strings.HasPrefix(lines[i+1], "sleep ") {
					t.Errorf("%s: no wait after %q", file, line)
				}
			}
		}
	}
	if found < 3 {
		t.Errorf("found only %d blocks with a port-forward: does this test still see them?", found)
	}
}

// Nobody can approve their own request, so whoever follows a guide has to know as whom to type.
func TestGuidesSayWhoTypes(t *testing.T) {
	who := regexp.MustCompile(`\b[Aa]s (Dana|Olga|the administrator|the auditor)\b.*:$`)
	for _, guide := range []string{"back-up-databases", "begin-with-your-own-application", "call-an-outside-api",
		"connect-two-domains", "example-shop", "give-a-program-a-key", "isolate-a-domain", "people",
		"prepare-for-an-audit", "promote-and-undo", "publish-to-the-internet", "share-a-database"} {
		text, err := os.ReadFile("../../docs/" + guide + ".md")
		if err != nil {
			t.Fatal(err)
		}
		before := ""
		for line := range strings.SplitSeq(string(text), "\n") {
			if line == "```bash" && !who.MatchString(before) {
				t.Errorf("%s.md: who types the block after %q?", guide, before)
			}
			if line != "" {
				before = line
			}
		}
	}
}
