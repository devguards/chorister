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
	"slices"
	"strings"
)

// Fields of an object and settings of a program are where people write a secret without any command around it. What
// says that it is one is the name of the field, which is no part of the text. So these look at both.

var (
	// secretKey is the name of a field whose texts are secret, also where anybody makes up the names: in the options of
	// a volume, or in the settings of PostgreSQL. secretName would also fit fields such as secretName, which only name one.
	secretKey = regexp.MustCompile(`(?i)(?:` + secretWord + `|authorization|pass|passcode|pwd|cookie|salt|signature|jwt|psk|.key|key[_.-]data|(?:^|[_.-])(?:auth|pw|pin)|(?-i:[a-z]Pin)|[a-z]pw)s?$`)
	// noSecret are names that fit secretKey or secretArgument: labels that say where pods run, keys that everybody may know, the
	// name of a Secret, and where nginx sends requests. In capitals, as in PROXY_PASS, it is a variable with a password.
	noSecret = regexp.MustCompile(`(?i)^-*(?:(?:topology|last[a-z]*|partition|sort|(?:mis)?match[_-]?label|label|annotation)[_.-]?keys?|(?:[\w.-]*[_.-])?(?:ssh[_-]?)?public[_.-]?keys?|` +
		`(?:[\w.-]*[_.-]|existing|pull|image[_-]?pull|tls)?secrets?[_-]?(?:name|namespace|ref)|(?:[\w.-]*[_.-])?existing[_-]?secrets?|(?-i:(?:proxy|fastcgi|uwsgi|scgi|grpc)_pass))$`)
	// holds is the name of a secret, or of an object with one or several, such as passwords by user. In such an object, all is
	// one but what isn't by its name. authorization has rights in it, which are evidence.
	holds = regexp.MustCompile(`(?i)(?:` + secretWord + `|pass|pwd|.key)s?$`)
	// refers is the name of a field in there that says where a secret is or where it goes, and what else it says about it.
	refers = regexp.MustCompile(`(?i)^(?:name|namespace|key|kind|type|version|group|mode|defaultMode|optional|driver|provider|command|args|image|enabled|scopes?|audiences?|issuer|port|address|endpoint|` +
		`region|zone|bucket|protocol|scheme|method|algorithm|alg|operator|description|comment|note|labels|annotations|length|size|count|replicas|(?:min|max)\w*)$|` +
		`(?:apiVersion|apiGroup|namespace|ref|path|file|url|uri|host|class|type|ttl|timeout|interval|duration|lifetime|seconds|minutes|days|expiry|expires|expiration)$|(?:Name|Port|KeyRef)$|[_.-](?:name|port)$|^username$`)
	// refersToo are such names that could also be those of a user. In passwords, user is one; in credentials, it says whose they are.
	refersToo = regexp.MustCompile(`(?i)^(?:id|uid|user|email|login|owner|role|subject|server|database|db)$`)
	many      = regexp.MustCompile(`(?i)(?:words?|passwds|phrases|secrets|tokens|keys)$`)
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
)

// The fields of {name: DB_PASSWORD, value: ...}.
const (
	nameField  = "name"
	valueField = "value"
)

func namesSecret(field string) bool {
	return secretKey.MatchString(field) && !noSecret.MatchString(field)
}

// soundsSecret is namesSecret where the rest stays readable if one word too many goes: in commands and in settings.
func soundsSecret(name string) bool {
	return secretArgument.MatchString(name) && !noSecret.MatchString(name)
}

var (
	// wayName is the name of what says how a program lets somebody in, and strongName what makes it one of a secret all the same.
	wayName    = regexp.MustCompile(`(?i)(?:auth|auth(?:orization)?[_.-]?(?:mode|type|method|scheme|mechanism|strategy)s?)$`)
	strongName = regexp.MustCompile(`(?i)` + secretWord + `|pass|pwd|private|salt|cookie|signature|key|cred|jwt|otp|psk`)
	// ways are the words for that. Each program has them in its manual, so none is a secret. What people take for a password in a
	// hurry isn't here, such as guest, public or login, and neither is what begins one for Text, such as bearer or token.
	ways = map[string]bool{}
	// betweenWays is what can stand between two of them, and around them.
	betweenWays = " \t,|"
	aroundWays  = "\"' \t\r\n,;)}]"
)

func init() {
	for way := range strings.FieldsSeq("none no off disabled optional required anonymous external " +
		"rbac abac node webhook alwaysallow alwaysdeny " + // of Kubernetes
		"basic digest negotiate ntlm kerberos gssapi sspi ldap ldaps radius pam oidc oauth oauth2 openid saml jwt hmac iam aws-iam " +
		"tls mtls ssl x509 cert certificate " +
		"trust reject peer ident md5 scram scram-sha-1 scram-sha-256 scram-sha-512 cram-md5 plain") {
		ways[way] = true
	}
}

// saysHow says whether a value behind this name is no secret, but says how somebody is let in, such as --authorization-mode=Node,RBAC.
// It has to be nothing but words from ways: one more, and all of it can be a password.
func saysHow(name, value string) bool {
	if !wayName.MatchString(name) || strongName.MatchString(name) {
		return false
	}
	words := strings.FieldsFunc(strings.Trim(value, aroundWays), func(r rune) bool { return strings.ContainsRune(betweenWays, r) })
	return len(words) > 0 && !slices.ContainsFunc(words, func(word string) bool { return !ways[strings.ToLower(word)] })
}

func holdsSecrets(field string) bool { return holds.MatchString(field) && !noSecret.MatchString(field) }

// place is where a value is: in the field of the object in the field around, and whether that is a secret, or in one.
type place struct {
	field, around string
	secret, list  bool
	// own says that it is an object of chorister, which has no such fields, but components with names such as tokens.
	own bool
}

// in returns the place of a field of the object at p.
func (p place) in(field string) place {
	is := place{field: field, around: p.field, secret: p.secret || !p.own && holdsSecrets(p.field), own: p.own}
	if p.list { // Its names are those of what each entry has, and nobody made them up.
		is.around = ""
	}
	return is
}

// item returns the place of what is in a list at p.
func (p place) item() place { return place{field: p.field, secret: p.secret, list: true, own: p.own} }

// isSecret says whether the value here is one, by its name or by where it is.
func (p place) isSecret() bool {
	return namesSecret(p.field) || p.secret && !refers.MatchString(p.field) && (many.MatchString(p.around) || !refersToo.MatchString(p.field))
}

// inField is Text for the text of a field of an object. All that isn't a secret stays: it can be what runs.
func inField(at place, text string) string {
	if isJSON(text) {
		at.own = false
		return Text(jsonText(text, &naming{at: at, each: inField, secret: namesSecret}))
	}
	field := at.field
	switch {
	case commandKey.MatchString(field):
		return Text(script(text, 0, soundsSecret(field)))
	case noteKey.MatchString(field):
		return Settings(text)
	case field == "image":
		text = imageWithoutLogin(text)
	case pathKey.MatchString(field):
		if i := strings.IndexByte(text, '?'); i >= 0 && at.around == probe {
			text = text[:i] + cleanQuery(text[i:])
		}
		text = parameter.ReplaceAllString(text, "${1}"+Hidden)
	case hostKey.MatchString(field):
		text = hideLogins(text)
	case field == scriptField && !strings.HasPrefix(text, "#!"):
		return Text(sqlText(text, 0))
	}
	return fieldText(text)
}

// scriptField is the field with the SQL that StackGres runs.
const scriptField = "script"

// fieldText is inField for a text whose field says nothing.
func fieldText(text string) string {
	text = formsOf(shareLogin.ReplaceAllString(text, "${1}"+Hidden+"@"))
	return Text(assigned(knownToken.ReplaceAllString(text, Hidden)))
}

// probe is the field around the path that a probe or a hook asks for. Elsewhere, a path can be a pattern.
const probe = "httpGet"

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

// hideNamed hides the value of a field at a place that isSecret: texts and numbers, also in a list. A switch is no secret, and
// what is an object has names of its own. all is what is shown otherwise.
func hideNamed(at place, value, all any) any {
	switch v := value.(type) {
	case nil, bool, map[string]any:
		return all
	case string:
		if v == "" || isSwitch.MatchString(v) || !at.secret && saysHow(at.field, v) {
			return all
		}
	case []any:
		list, ok := all.([]any)
		for i := range v {
			if ok && i < len(list) {
				list[i] = hideNamed(at, v[i], list[i])
			}
		}
		return all
	}
	return Hidden
}

var (
	// isTable is the end of the name of a file that has nothing but secrets in it, if the rest of the name says so, isConfig that
	// of one with names in it.
	isTable     = regexp.MustCompile(`(?i)\.(?:txt|csv|lst|list|dat|enc|b64)$`)
	isConfig    = regexp.MustCompile(`(?i)\.(?:json|ya?ml|env|properties|ini|conf|cfg|toml|xml)$`)
	isShellFile = regexp.MustCompile(`(?i)\.(?:sh|bash|zsh|ksh)$`)
	isSQLFile   = regexp.MustCompile(`(?i)\.sql$`)
	// ofAccounts is a file in which formsOf has found the password of an account in each line.
	ofAccounts  = regexp.MustCompile(`^(?:(?:(?:[^\s:]+:)+\*\*\*|"[^"\n]*"[ \t]+\*\*\*|https?://\*\*\*@[\w.:/-]+)[ \t\r]*(?:\n\s*|$))+$`)
	runsInShell = regexp.MustCompile(`^#![^\n]*\b(?:sh|bash|ash|dash|zsh|ksh)\b`)
)

// Setting is Settings for a file or a value with a name, which can be password.
func Setting(name, text string) string {
	is := strings.TrimSpace(text)
	switch {
	case is == "" || strings.EqualFold(is, "true") || strings.EqualFold(is, "false"):
	case saysHow(name, is):
	case ofAccounts.MatchString(plain(formsOf(text))): // .pgpass or .git-credentials: who has a password there, and where, is no secret
	case namesSecret(name), isTable.MatchString(name) && namesSecret(isTable.ReplaceAllString(name, "")):
		return Hidden
	case !strings.ContainsAny(is, "\n =:") && !isSwitch.MatchString(text) && soundsSecret(name):
		return Hidden
	case isShellFile.MatchString(name), runsInShell.MatchString(text):
		return Text(script(text, 0, false))
	case isSQLFile.MatchString(name):
		return inField(place{field: scriptField}, text)
	case isConfig.MatchString(name):
		return settings(text, holdsSecrets(isConfig.ReplaceAllString(name, "")))
	}
	return Settings(text)
}

var (
	// yamlField is a line such as "- name: x".
	yamlField = regexp.MustCompile(`^(\s*(?:- +|export +)*)["']?([\w./-]+)["']?\s*(?:[:=](?:\s+|$)|=)(.*)$`)
	// inNextLines is a value that begins in the next line.
	inNextLines = regexp.MustCompile(`^(?:[|>][-+\d]*)?\s*(?:#.*)?$`)
	// spacedSetting is a secret after its name and a space, where secretWord isn't in the name.
	spacedSetting = regexp.MustCompile(`(?i)((?:^|\s)(requirepass|masterauth|authorization|bindpw|[\w-]+[_-](?:pass|pwd|pw)|\w+community)["']?[ \t]+)[^\s{:=]`)
	// redisUser is a line with a user of Redis, whose passwords begin with one of these signs.
	redisUser     = regexp.MustCompile(`(?i)^\s*(?:user|acl setuser)\s`)
	redisPassword = regexp.MustCompile(`(\s[<>#!])\S+`)
)

// Settings is Text for the settings of a program. In each line, what comes after a word like password goes, and in the
// lines after it what belongs to it: every program has its own way to write one.
func Settings(text string) string { return settings(text, false) }

// opens is the line of an object or a list, with its name: "tokens:", "tokens = [", "tokens {", or variable "db_password" {. A
// name behind other words needs quotation marks, or if token { in a program would be one.
var opens = regexp.MustCompile(`^\s*(?:- +)*(?:["']?([\w./-]+)["']?\s*(?:[:=]\s*[{\[(]?|\{)|[\w-]+\s+(?:"[^"]*"\s+)*"([^"]+)"\s*\{)\s*(?:#.*)?$`)

// inSecrets knows whether a line of settings is in an object whose name says that there are secrets in it.
type inSecrets struct {
	// from is how far in the line with the name begins, or -1, and first the lines right below it.
	from, first int
	name        string
	isList      bool // up to the ] of a list, however far in its lines are
	hasItems    bool // what is below it begins with a -
}

// at says whether a line is there. name is what is in front of its value.
func (s *inSecrets) at(indent int, begin, name string) bool {
	switch {
	case s.isList:
		s.isList = !strings.HasPrefix(begin, "]")
		return s.isList && name == ""
	case s.from < -1: // the whole file
		if s.first < 0 {
			s.first = indent
		}
	case s.from == -1:
		return false
	case indent < s.from || indent == s.from && !strings.HasPrefix(begin, "- "):
		s.from = -1
		return false
	case s.first < 0:
		s.first, s.hasItems = indent, strings.HasPrefix(begin, "- ")
	}
	is := place{field: name, secret: true}
	if indent == s.first && !s.hasItems {
		is.around = s.name
	}
	return is.isSecret()
}

func (s *inSecrets) open(line string, indent int) {
	if found := opens.FindStringSubmatch(line); found != nil && s.from == -1 && !s.isList && holdsSecrets(found[1]+found[2]) {
		*s = inSecrets{from: indent, first: -1, name: found[1]}
		if strings.HasSuffix(strings.TrimSpace(line), "[") {
			*s = inSecrets{from: -1, isList: true}
		}
	}
}

func settings(text string, secret bool) string {
	if isJSON(text) {
		at := place{}
		if secret {
			at.field = "secret"
		}
		return Text(jsonText(text, &naming{at: at, each: func(_ place, text string) string { return word(text) }, secret: soundsSecret}))
	}
	return strings.Join(settingsLines(strings.SplitAfter(plain(overLines(formsOf(text))), "\n"), secret), "")
}

// settingsLines is settings for the lines of what isn't JSON.
func settingsLines(all []string, secret bool) []string {
	column, whole := -1, false // of the name whose value is in these lines, and whether all lines are the value
	named := false             // the last name was that of a secret, and value says what it is
	in := inSecrets{from: -1}
	if secret {
		in.from, in.first = -2, -1
	}
	for i, line := range all {
		content := strings.TrimRight(line, "\r\n")
		end := line[len(content):]
		begin := strings.TrimLeft(content, " \t")
		if begin == "" {
			continue
		}
		indent, isItem := len(content)-len(begin), strings.HasPrefix(begin, "-")
		field := yamlField.FindStringSubmatch(content)
		name, value := "", begin
		if field != nil {
			name, value = field[2], field[3]
		}
		isIn := !strings.HasPrefix(begin, "#") && in.at(indent, begin, name)
		if column >= 0 {
			if indent > column || indent == column && isItem && !whole {
				if whole || field == nil {
					all[i] = content[:indent] + Hidden + end
					continue
				}
			}
			column = -1 // The line after it, or one with a name of its own, as in auth: with enabled: false below it.
		}
		in.open(content, indent)
		if isIn && !noValue.MatchString(value) && !isSwitchIn(value) {
			all[i] = content[:len(content)-len(value)] + Hidden + end
			if field != nil && inNextLines.MatchString(value) {
				column, whole = len(field[1]), true
			}
			continue
		}
		all[i] = setting(content) + end
		if isItem {
			named = false
		}
		if field == nil {
			continue
		}
		isSecret := soundsSecret(name)
		switch {
		case name == nameField:
			named = soundsSecret(strings.Trim(value, `"' `))
		case name == valueField && (named || i+1 < len(all) && namedAs(all[i+1])):
			isSecret = true
			if value != "" && !isSwitchIn(value) {
				all[i] = content[:len(content)-len(value)] + Hidden + end
			}
		}
		if !isSecret {
			continue
		}
		if more, all := goesOnBelow(content[len(field[1])+len(name):], value); more {
			column, whole = len(field[1]), all
		}
	}
	return all
}

// goesOnBelow says whether lines after one with the name of a secret can belong to its value, and whether all that are
// further in do, also those with a name of their own. rest is the line behind the name.
func goesOnBelow(rest, value string) (more, whole bool) {
	open := value != "" && strings.ContainsAny(value[:1], `"'`) && strings.Count(value, value[:1]) == 1
	whole = open || value != "" && strings.ContainsAny(value[:1], "|>")
	// A shell has no blank before the =, and runs what is in the next line.
	sign := strings.TrimLeft(rest, `"'`)
	spaced := strings.HasPrefix(sign, ":") || strings.HasPrefix(sign, " ")
	return open || inNextLines.MatchString(value) || spaced && !strings.HasSuffix(value, "{") && !strings.HasSuffix(value, "["), whole
}

func isSwitchIn(value string) bool { return isSwitch.MatchString(strings.Trim(value, `"' `)) }

// noValue is what stands in the place of a value where an object or a list begins or ends, or none.
var noValue = regexp.MustCompile(`^[\s{}\[\](),;]*(?:#.*)?$|^\*\*\*$`)

// namedAs says whether a line, which is not the first of an item, has the name of a secret.
func namedAs(line string) bool {
	field := yamlField.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	return field != nil && field[2] == nameField && !strings.Contains(field[1], "-") && soundsSecret(strings.Trim(field[3], `"' `))
}

func setting(line string) string {
	if redisUser.MatchString(line) {
		line = redisPassword.ReplaceAllString(line, "${1}"+Hidden)
	}
	if xmlLine.MatchString(line) { // see xml
		return plain(knownToken.ReplaceAllString(hideLogins(line), Hidden))
	}
	for _, found := range []*regexp.Regexp{spacedSetting, secretSetting} {
		line = restHidden(found, word(line))
	}
	return line
}

// restHidden hides the rest of a line after the first name of a secret that pattern finds.
func restHidden(pattern *regexp.Regexp, line string) string {
	for _, at := range pattern.FindAllStringSubmatchIndex(line, -1) {
		if !noSecret.MatchString(line[at[4]:at[5]]) {
			return line[:at[3]] + Hidden
		}
	}
	return line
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
	// It can be a sentence too: in "changed the password to x", a command would have "to" as the password. Both read the text as it is, because
	// a sentence would end 'a b' at the blank, and what either of them hides is hidden.
	seen, clean := Text(text), script(text, 0, false)
	if strings.ReplaceAll(clean, " ", "") == strings.ReplaceAll(text, " ", "") {
		return seen // Only spaces are new, which nobody needs here.
	}
	for _, value := range hiddenIn(text, seen) {
		whole := regexp.MustCompile(`(^|[^\w])` + regexp.QuoteMeta(value) + `($|[^\w])`)
		clean = whole.ReplaceAllString(clean, "${1}"+Hidden+"${2}")
	}
	return clean
}

// hiddenIn returns the parts of a text for which there is Hidden in clean.
func hiddenIn(text, clean string) (values []string) {
	parts := strings.Split(clean, Hidden)
	rest, ok := strings.CutPrefix(text, parts[0])
	for i := 1; ok && i < len(parts); i++ {
		value := rest
		if parts[i] != "" {
			value, rest, ok = strings.Cut(rest, parts[i])
		} else if i < len(parts)-1 {
			continue // Two in a row are one.
		}
		if ok && value != "" && value != Hidden {
			values = append(values, value)
		}
	}
	return values
}
