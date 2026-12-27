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
	"path"
	"regexp"
	"slices"
	"strings"
)

// places are programs that get a password without any option or name in front of it. What says that it is one is only where
// it stands: rabbitmqctl add_user app PASSWORD. Each gets the words after its name, and returns which of them are secret.
var places = map[string]func(words []string) []int{
	"htpasswd": func(words []string) []int { // -b FILE USER PASSWORD, or -nb USER PASSWORD
		if all := plainWords(words, nil); len(all) > 1 && slices.ContainsFunc(words, withPassword.MatchString) {
			return all[len(all)-1:]
		}
		return nil
	},
	"rabbitmqctl": func(words []string) []int {
		return firstOf(behind(words, []string{"--node", "-n", "--timeout", "-t", "--vhost", "-p"}, 1, "add_user|change_password|authenticate_user"))
	},
	"vault": func(words []string) []int {
		all := behind(words, []string{"-method", "-path", "-address", "-namespace", "-field", "-format", "-ca-cert", "-ca-path", "-client-cert", "-client-key", "-header"}, 0, "login")
		return firstOf(slices.DeleteFunc(all, func(at int) bool { return strings.Contains(strings.TrimRight(words[at], "="), "=") })) // username=ada
	},
	"mc":         ofMinio,
	"mcli":       ofMinio,
	"redis-cli":  ofRedis,
	"valkey-cli": ofRedis,
	"keydb-cli":  ofRedis,
}

// withPassword is an option of htpasswd that says that the password comes in the command.
var withPassword = regexp.MustCompile(`^-[A-Za-z0-9]*b[A-Za-z0-9]*$`)

func ofMinio(words []string) []int {
	values := []string{"--api", "--path", "--config-dir", "-C", "--resolve", "--limit-upload", "--limit-download"}
	return slices.Concat(firstOf(behind(words, values, 3, "alias", "set|s")), firstOf(behind(words, values, 3, "config", "host", "add|a")),
		firstOf(behind(words, values, 2, "admin", "user", "add")))
}

func firstOf(all []int) []int { return all[:min(1, len(all))] }

func ofRedis(words []string) (all []int) {
	if at := behind(words, nil, 0, "auth"); len(at) > 0 { // AUTH [USER] PASSWORD
		all = at[len(at)-1:]
	}
	for _, at := range behind(words, nil, 1, "acl", "setuser") {
		if strings.IndexByte(`<>#!`, words[at][0]) >= 0 {
			all = append(all, at)
		}
	}
	return all
}

// plainWords returns where the words are that are no option, and not the value of one of these.
func plainWords(words, values []string) (all []int) {
	for i, is := range words {
		if is != "" && is[0] != '-' && (i == 0 || !slices.Contains(values, words[i-1])) {
			all = append(all, i)
		}
	}
	return all
}

// behind returns where the plain words are that come after these commands of a program, without the first ones. A command
// can have several names, with | between them.
func behind(words, values []string, without int, commands ...string) []int {
	all := plainWords(words, values)
	for from := range all {
		if len(all)-from < len(commands)+without {
			break
		}
		if !slices.ContainsFunc(commands, func(names string) bool {
			at := all[from+slices.Index(commands, names)]
			return !slices.Contains(strings.Split(names, "|"), strings.ToLower(words[at]))
		}) {
			return all[from+len(commands)+without:]
		}
	}
	return nil
}

// hideInPlaces hides the passwords that such programs get. clean are the same words, without other secrets. Only the first
// such program counts, or somebody who repeats its name keeps this busy.
func hideInPlaces(words, clean []string) {
	for i, is := range words {
		secrets, ok := places[path.Base(is)]
		if !ok {
			continue
		}
		for _, at := range secrets(words[i+1:]) {
			at += i + 1
			switch {
			case strings.IndexByte(`<>#!`, words[at][0]) >= 0:
				clean[at] = words[at][:1] + Hidden
			default:
				clean[at] = Hidden
			}
		}
		return
	}
}
