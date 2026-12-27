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
	"regexp"
	"strings"
)

// Fields of an object and settings of a program are where people write a secret without any command around it. What
// says that it is one is the name of the field, which is no part of the text. So these look at both.

var (
	// secretKey is the name of a field whose texts are secret, also where anybody makes up the names: in the options of
	// a volume, or in the settings of PostgreSQL. secretName would also fit fields such as secretName, which only name one.
	secretKey = regexp.MustCompile(`(?i:` + secretWord + `|authorization|pass|pwd|cookie|salt|signature|jwt)s?$|(?:[_.-][kK]ey|[a-z0-9]Key|[A-Z_]KEY)s?$`)
	// noSecretKey are names of Kubernetes that fit secretKey.
	noSecretKey = regexp.MustCompile(`(?i)^(?:topology|public|ssh[_-]?public|last[a-z]*|partition|sort|primary)[_.-]?keys?$`)
	// hostKey is the name of a field with a host or an address, before which a login can stand without a scheme. Elsewhere,
	// oidc:ada@example.com is a person.
	hostKey = regexp.MustCompile(`(?i)(?:host|hostname|server|servers|address|addresses|endpoint|endpoints|url|uri|dsn)$`)
	pathKey = regexp.MustCompile(`(?i)path$`)
	// commandKey is a setting with a command, such as archive_command of PostgreSQL.
	commandKey = regexp.MustCompile(`(?i)_(?:command|cmd)$`)
	noteKey    = regexp.MustCompile(`(?i)^(?:description|comment|note)$`)
	// parameter is one behind a path, which has no scheme. A path in a policy is a pattern, and ? can be a part of that.
	parameter = regexp.MustCompile(`([?&;][\w.%\[\]-]+=)[^&#\s"\\]+`)
	// shareLogin is one before the address of a share, as in //name:secret@host/share.
	shareLogin = regexp.MustCompile(`((?:^|[^:\w])//)[^\s"'/@:]+:[^\s"'@]*@`)
	// assigned is a secret with its name in the middle of a text, in quotation marks or not.
	assigned = regexp.MustCompile(`(?i)((?:` + secretWord + `|pass|pwd)\w*["']?(?:\s*=+\s*|:\s+))(?:'(?:[^'\\]|''|\\.)*'|"(?:[^"\\]|\\.)*"|[^\s'",;]+)`)
)

// The fields of {name: DB_PASSWORD, value: ...}.
const (
	nameField  = "name"
	valueField = "value"
)

func namesSecret(field string) bool {
	return secretKey.MatchString(field) && !noSecretKey.MatchString(field)
}

// inField is Text for the text of a field of an object. All that isn't a secret stays: it can be what runs.
func inField(field, text string) string {
	if isJSON(text) {
		return Text(jsonText(text, func(text string) string { return inField(field, text) }, namesSecret))
	}
	switch {
	case commandKey.MatchString(field):
		return Text(script(text, 0, secretArgument.MatchString(field)))
	case noteKey.MatchString(field):
		return Settings(text)
	case field == "image":
		text = imageWithoutLogin(text)
	case pathKey.MatchString(field):
		text = parameter.ReplaceAllString(text, "${1}"+Hidden)
	case hostKey.MatchString(field):
		text = hideLogins(text)
	}
	text = shareLogin.ReplaceAllString(text, "${1}"+Hidden+"@")
	text = sqlSecret.ReplaceAllString(sqlFunction.ReplaceAllString(text, "${1}"+Hidden), "${1}'"+Hidden+"'")
	text = assigned.ReplaceAllString(knownToken.ReplaceAllString(text, Hidden), "${1}"+Hidden)
	return Text(text)
}

// digestStart is how what follows the last @ of an image begins if it isn't the name of a registry.
var digestStart = regexp.MustCompile(`^sha\d+:`)

// imageWithoutLogin hides all before the registry. Outside of a digest, a valid address of an image has no @.
func imageWithoutLogin(image string) string {
	name, digest := image, ""
	if i := strings.LastIndex(image, "@"); i >= 0 && digestStart.MatchString(image[i+1:]) {
		name, digest = image[:i], image[i:]
	}
	if i := strings.LastIndex(name, "@"); i >= 0 {
		return Hidden + name[i:] + digest
	}
	return image
}

// hideNamed hides the value of a field that namesSecret: texts and numbers, also in a list. A switch is no secret, and
// what is an object has names of its own. all is what is shown otherwise.
func hideNamed(value, all any) any {
	switch v := value.(type) {
	case nil, bool, map[string]any:
		return all
	case string:
		if v == "" || isSwitch.MatchString(v) {
			return all
		}
	case []any:
		list, ok := all.([]any)
		for i := range v {
			if ok && i < len(list) {
				list[i] = hideNamed(v[i], list[i])
			}
		}
		return all
	}
	return Hidden
}

// Setting is Settings for a file or a value with a name, which can be password.
func Setting(name, text string) string {
	if text != "" && !strings.Contains(strings.TrimSpace(text), "\n") && !isSwitch.MatchString(text) && (namesSecret(name) || secretArgument.MatchString(name) && !strings.ContainsAny(text, " =:")) {
		return Hidden
	}
	return Settings(text)
}

var (
	// yamlField is a line such as "- name: x".
	yamlField = regexp.MustCompile(`^(\s*(?:- +)*)["']?([\w./-]+)["']?\s*(?:[:=](?:\s+|$)|=)(.*)$`)
	// inNextLines is a value that begins in the next line.
	inNextLines = regexp.MustCompile(`^(?:[|>][-+\d]*)?\s*(?:#.*)?$`)
	// spacedSetting is a secret after its name and a space, where secretWord isn't in the name.
	spacedSetting = regexp.MustCompile(`(?i)((?:^|\s)(?:requirepass|masterauth|authorization|[\w-]+[_-](?:pass|pwd))["']?[ \t]+)[^\s{:=].*$`)
	// redisUser is a line with a user of Redis, whose passwords begin with one of these signs.
	redisUser     = regexp.MustCompile(`(?i)^\s*(?:user|acl setuser)\s`)
	redisPassword = regexp.MustCompile(`(\s[<>#!])\S+`)
)

// Settings is Text for the settings of a program. In each line, what comes after a word like password goes, and in the
// lines after it what belongs to it: every program has its own way to write one.
func Settings(text string) string {
	if isJSON(text) {
		return Text(jsonText(text, word, secretArgument.MatchString))
	}
	all := strings.SplitAfter(plain(text), "\n")
	column, whole := -1, false // of the name whose value is in these lines, and whether all lines are the value
	named := false             // the last name was that of a secret, and value says what it is
	for i, line := range all {
		content := strings.TrimRight(line, "\r\n")
		end := line[len(content):]
		begin := strings.TrimLeft(content, " \t")
		if begin == "" {
			continue
		}
		indent, isItem := len(content)-len(begin), strings.HasPrefix(begin, "-")
		field := yamlField.FindStringSubmatch(content)
		if column >= 0 {
			if indent > column || indent == column && isItem && !whole {
				if whole || field == nil {
					all[i] = content[:indent] + Hidden + end
					continue
				}
			}
			column = -1 // The line after it, or one with a name of its own, as in auth: with enabled: false below it.
		}
		all[i] = setting(content) + end
		if isItem {
			named = false
		}
		if field == nil {
			continue
		}
		name, value := field[2], field[3]
		isSecret := secretArgument.MatchString(name)
		switch {
		case name == nameField:
			named = secretArgument.MatchString(strings.Trim(value, `"' `))
		case name == valueField && (named || i+1 < len(all) && namedAs(all[i+1])):
			isSecret = true
			if value != "" && !isSwitch.MatchString(strings.Trim(value, `"' `)) {
				all[i] = content[:len(content)-len(value)] + Hidden + end
			}
		}
		if !isSecret {
			continue
		}
		open := value != "" && strings.ContainsAny(value[:1], `"'`) && strings.Count(value, value[:1]) == 1
		if open || inNextLines.MatchString(value) {
			column, whole = len(field[1]), open || value != "" && strings.ContainsAny(value[:1], "|>")
		}
	}
	return strings.Join(all, "")
}

// namedAs says whether a line, which is not the first of an item, has the name of a secret.
func namedAs(line string) bool {
	field := yamlField.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	return field != nil && field[2] == nameField && !strings.Contains(field[1], "-") && secretArgument.MatchString(strings.Trim(field[3], `"' `))
}

func setting(line string) string {
	if redisUser.MatchString(line) {
		line = redisPassword.ReplaceAllString(line, "${1}"+Hidden)
	}
	line = spacedSetting.ReplaceAllString(word(line), "${1}"+Hidden)
	return secretSetting.ReplaceAllString(line, "${1}"+Hidden)
}

// variable is Text for the value of a variable, for people who have to judge it. It can be arguments, as in
// JAVA_OPTS, or settings.
func variable(text string) string {
	if isJSON(text) || strings.Contains(strings.TrimSpace(text), "\n") {
		return Settings(text)
	}
	if !strings.ContainsAny(text, " \t;") {
		return word(text)
	}
	seen, clean := Text(text), script(text, 0, false)
	if strings.ReplaceAll(clean, " ", "") == strings.ReplaceAll(text, " ", "") {
		return seen // Only spaces are new, which nobody needs here.
	}
	return clean
}
