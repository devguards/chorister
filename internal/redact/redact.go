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

// Package redact takes out what may be a secret before something is written where it stays:
// in the audit log, or in a bundle for an auditor. Names stay, values go.
package redact

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Hidden stands where a value was.
const Hidden = "***"

// CanBe says whether hidden is shown, or shown with something of it hidden.
func CanBe(hidden, shown string) bool {
	parts := strings.Split(hidden, Hidden)
	rest, begins := strings.CutPrefix(shown, parts[0])
	if last := len(parts) - 1; last == 0 || !begins {
		return begins && rest == ""
	} else if rest, begins = strings.CutSuffix(rest, parts[last]); !begins {
		return false
	} else {
		parts = parts[1:last]
	}
	for _, part := range parts {
		_, after, found := strings.Cut(rest, part)
		if !found {
			return false
		}
		rest = after
	}
	return true
}

// Fields returns a copy of a decoded JSON value without the values of fields that often
// hold a secret, and with what looks like one taken out of all others, see inField, and to the names of all fields.
func Fields(value any) any {
	return fields(place{own: true}, value, func(any, any) any { return Hidden })
}

// Runs is Fields for something that somebody changed or made past chorister. Its commands and arguments
// stay, like in Secrets: they are what it did.
func Runs(value any) any {
	return fields(place{}, value, Command)
}

// RunsIn is Runs for an object that is in the last of these fields, each in the one before it: what is below passwords is one.
func RunsIn(around []string, value any) any {
	at := place{}
	for _, field := range around {
		at = at.in(field)
	}
	return fields(at, value, Command)
}

// fields is Fields for the value at a place. command returns what stands for a command, or for arguments after their command.
func fields(at place, value any, command func(before, value any) any) any {
	switch v := value.(type) {
	case string:
		return inField(at, v)
	case []any:
		all := make([]any, len(v))
		for i := range v {
			all[i] = fields(at.item(), v[i], command)
		}
		return all
	case map[string]any:
		clean, names := make(map[string]any, len(v)), make(taken, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			field, name := v[key], names.add(Text(key))
			clean[name] = fields(at.in(key), field, command)
			if at.in(key).isSecret() {
				clean[name] = hideNamed(at.in(key), field, clean[name])
			}
			switch key {
			case "command":
				clean[name] = command(nil, field)
			case "args":
				clean[name] = command(v["command"], field)
			case "value": // {name: DB_PASSWORD, value: ...}, also in HTTP headers
				if v["name"] != nil && field != "" {
					clean[name] = Hidden
				}
			case "from", "to": // in what a promotion changes
				if v["private"] == true && field != "" {
					clean[name] = Hidden
				}
			case "headers": // "X-Token: ..." in a Cilium policy
				clean[name] = headers(clean[name])
			case "l7": // for protocols that Cilium knows nothing about
				clean[name] = hideAll(clean[name], func(string) bool { return true })
			case "annotations":
				clean[name] = hideAll(clean[name], func(name string) bool { return !strings.HasPrefix(name, "chorister.dev/") })
			case "labels":
				clean[name] = hideAll(clean[name], func(name string) bool {
					domain, _, _ := strings.Cut(name, "/")
					return domain != "chorister.dev" && !strings.HasSuffix("."+domain, ".kubernetes.io")
				})
			}
		}
		return clean
	}
	return value
}

// Details returns the details of something, with Text applied to each of them and to its name.
func Details(details map[string]string) map[string]string {
	clean, names := make(map[string]string, len(details)), make(taken, len(details))
	for _, name := range slices.Sorted(maps.Keys(details)) {
		clean[names.add(Text(name))] = Text(details[name])
	}
	return clean
}

// Secrets returns a copy of a decoded JSON value without what looks like a secret. Unlike
// Fields it keeps the rest of commands and variables: it is for people who have to judge them.
func Secrets(value any) any { return secretsOf(place{}, value) }

// secretsOf is Secrets for the value at a place.
func secretsOf(at place, value any) any {
	switch v := value.(type) {
	case string:
		return inField(at, v)
	case []any:
		all := make([]any, len(v))
		for i := range v {
			all[i] = secretsOf(at.item(), v[i])
			if text, ok := v[i].(string); ok && i > 0 && !strings.HasPrefix(text, "-") {
				if before, ok := v[i-1].(string); ok && secretOption.MatchString(before) {
					all[i] = Hidden
				}
			}
		}
		return all
	case map[string]any:
		fields := make(map[string]any, len(v))
		for key, field := range v {
			switch key {
			case "command":
				field = Command(nil, field)
			case "args":
				field = Command(v["command"], field)
			default:
				field = secretsOf(at.in(key), field)
				if at.in(key).isSecret() {
					field = hideNamed(at.in(key), v[key], field)
				}
			}
			fields[key] = field
			// A switch such as SKIP_AUTH=true is no secret, and matters.
			if name, _ := v["name"].(string); key == "value" && name != "" {
				if text, ok := v[key].(string); ok {
					fields[key] = variable(text)
				}
				text, _ := v[key].(string)
				if (secretName.MatchString(name) || soundsSecret(name)) && field != "" && field != "true" && field != "false" && !saysHow(name, text) {
					fields[key] = Hidden
				}
			}
		}
		return fields
	}
	return value
}

// Path is an Item for the path of a field, such as env["token:"].valueFrom. No name in it hides another one, also if it has
// no brackets, as in a.password=x.b: what is behind the next dot can then be the rest of a secret, but nobody puts
// one into the name of a field, and else all fields in there would have the same name.
func Path(path string) string {
	var clean strings.Builder
	add := func(name string) {
		name = item(name, whatFollowsInCode) // no sentence
		if i := strings.LastIndex(name, "://"); i >= 0 && !strings.ContainsAny(name[i:], " \t\r\n\"") {
			name += `"` // or the address would go on with the next name
		}
		clean.WriteString(name)
	}
	names := func(of string) {
		for i, name := range strings.Split(of, ".") {
			if i > 0 {
				clean.WriteByte('.')
			}
			add(name)
		}
	}
	from := 0
	for _, at := range inBrackets.FindAllStringIndex(path, -1) {
		names(path[from:at[0]])
		clean.WriteByte('[')
		add(path[at[0]+1 : at[1]-1])
		clean.WriteByte(']')
		from = at[1]
	}
	names(path[from:])
	return item(clean.String(), whatFollowsInCode)
}

// Paths returns the Path of each. Those that differ only in what is hidden get a number.
func Paths(paths []string) []string {
	clean, names := make([]string, len(paths)), make(taken, len(paths))
	for i, path := range paths {
		clean[i] = names.add(Path(path))
	}
	return clean
}

// taken are the names of the fields in one object so far.
type taken map[string]int

// add returns name, with a number if it is there already: two names that differ only in a secret
// must not become one, because then nobody sees that there are two.
func (t taken) add(name string) string {
	is := name
	for n := max(t[name], 1); t[is] > 0; {
		n++
		is, t[name] = fmt.Sprintf("%s (%d)", name, n), n
	}
	t[is] = 1
	return is
}

func headers(value any) any {
	list, _ := value.([]any)
	for i := range list {
		if header, ok := list[i].(string); ok {
			if name, _, found := strings.Cut(header, ":"); found {
				list[i] = name + ": " + Hidden
			}
		}
	}
	return value
}

// hideAll hides the values in a map, or in all maps of a list, if their name says so.
func hideAll(value any, hide func(name string) bool) any {
	switch v := value.(type) {
	case []any:
		for i := range v {
			v[i] = hideAll(v[i], hide)
		}
	case map[string]any:
		for name := range maps.Keys(v) {
			if hide(name) {
				v[name] = Hidden
			}
		}
	}
	return value
}

// authSchemes are the words that can stand before the secret in a header.
const authSchemes = `bearer|basic|token|digest|negotiate|apikey|bot`

const secretWord = `(?:passwor[dt]|passwd|passphrase|kennwort|secret|token|api[-_]?key|access[-_]?key|credentials?)`

var (
	// An address ends at a space or a quote. In JSON, a backslash can be before the quote.
	address   = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://(?:[^\s"\\]|\\[^"])+`)
	scheme    = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	separator = regexp.MustCompile(`&|;|#|\\u0026`)
	// A value that is hidden already, and what ends the sentence.
	hiddenAlready = regexp.MustCompile(`^\*\*\*[,;:.)\]]*$`)
	port          = regexp.MustCompile(`^[^:]*(:\d*)?$|^\[.*\](:\d*)?$`)

	// hookPath is the address of a webhook of a chat, up to what is its secret: who has it can write there.
	hookPath = regexp.MustCompile(`(?i)^(@?(?:hooks\.[^/?#@,;\s]+/|[^/?#@,;\s]*\.webhook\.[^/?#@,;\s]+/|[^/?#@,;\s]+/api/webhooks/\d+/|[^/?#@,;\s]+/bot\d+:))[^?#,;\s"')\]]+`)

	// The address of an image has no scheme: user:password@registry.example.com/app.
	imageLogin = regexp.MustCompile(`(^|[\s"'=(,])[^\s"'\\/@:=(,]+:[^\s"'\\/][^\s"'\\]*(@[\w.-]+(?::\d+)?/)`)

	inBrackets = regexp.MustCompile(`\[(?:"(?:[^"\\]|\\.)*"|[^\]]*)\]`)

	// The name of a variable whose value is a secret, and an option whose value comes next.
	secretName   = regexp.MustCompile(`(?i)` + secretWord + `|pass$|pass[_.-]|pwd|private|salt|cookie|signature|(?:^|[_.-])(?:auth|key)(?:$|[_.-])|authorization`)
	secretOption = regexp.MustCompile(`(?i)^--?[\w.-]*(?:` + secretWord + `|pass|pwd|private[-_]?key)$`)

	// The name of a field in a JSON text whose value is hidden, if it is a string.
	secretField = regexp.MustCompile(`(?i)(?:` + secretWord + `|authorization)$`)

	// The rest of a line after the name of a secret.
	secretSetting = regexp.MustCompile(`(?i)(([\w.-]*` + secretWord + `[\w-]*)["']?[ \t]*[:= \t][ \t]*)[^\s]`)

	authScheme = regexp.MustCompile(authSchemes)

	// What a text needs for a pattern. Most texts have none of it, and then nobody has to try the pattern.
	words   = []string{"password", "passwort", "passwd", "passphrase", "kennwort", "secret", "token", "apikey", "api-key", "api_key", "accesskey", "access-key", "access_key", "credential"}
	schemes = []string{"://"}
	tokens  = []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox"}
	inProse = []string{"api key", "access key", "pass", "pw", "pin"}
	needed  = slices.Concat(words, schemes, tokens, inProse, []string{"credentials", "authorization", "bearer", "@", "eyj", "private key", "curl", "sshpass", "mysql", "redis-cli", "login", "identified"})
	blank   = []string{" ", "\t", "\n", "\r", "\f"}
	// What can come after an item: a word, a name in quotes, the end of a string, the next item. It is long enough for a token.
	whatFollowsInCode = []string{" " + strings.Repeat("a", 40), ` "a"`, `",a`, ", a", "]: a", ")"}
	// In a sentence, a word that nobody finds in a dictionary counts too, see prose.
	whatFollows       = append([]string{" Aa1bcdef2", ` "aaaa"`}, whatFollowsInCode...)
	whatFollowsName   = append([]string{": Aa1bcdef2", " is Aa1bcdef2", " to Aa1bcdef2", " = Aa1bcdef2", " -> Aa1bcdef2", " (Aa1bcdef2)"}, whatFollows...)
	whatFollowsInJSON = []string{`",a`, `": 1, "a"`}

	// What looks like a secret in a text. This finds the usual ways to write one, not all.
	secrets = []pattern{
		{find: regexp.MustCompile(`(?i)(` + secretWord + `\\*"?[ \t]*[=:][ \t]*\\*")[^"\\\n]+`), needs: [][]string{words, {`"`}, {"=", ":"}}, unless: namesObject},
		{find: regexp.MustCompile(`(?i)` + secretWord + `=`), needs: [][]string{words, {"="}}, value: true},
		{find: regexp.MustCompile(`(?i)(?:^|[^\w-])--?[a-z-]*` + secretWord + `[ \t\f]+`), needs: [][]string{words, {"-"}, blank}, value: true},
		{find: regexp.MustCompile(`(?i)authorization\\*"?[ \t]*[:=][ \t]*\\*"?(?:(?:` + authSchemes + `)[ \t]+)?`), needs: [][]string{{"authorization"}, {"=", ":"}}, value: true},
		{find: regexp.MustCompile(`(?i)(\bbearer\s+)[\w.~+/=-]{16,}`), needs: [][]string{{"bearer"}, blank}},
		{find: regexp.MustCompile(`()\beyJ[\w-]{8,}\.[\w-]+\.[\w-]*`), needs: [][]string{{"eyj"}, {"."}}},
		{find: regexp.MustCompile(`()\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-)[\w-]{10,}`), needs: [][]string{tokens}},
		// Whoever writes only its first line must not hide what others wrote after it. So a key ends where
		// something stands that no key has. Its lines can stand in quotes, each on its own.
		{find: regexp.MustCompile(`()-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----` +
			`(?:(?:Proc-Type|DEK-Info): ?[\w,-]+|(?:Version|Comment|Hash): ?[\w .()/-]*|[A-Za-z0-9+/=\\\s]|[^A-Za-z0-9]{1,8}[A-Za-z0-9+/=]{40,})*(?:-----END [A-Z ]*-----)?`), needs: [][]string{{"private key"}}},
	}
)

// pattern finds a secret in texts that have, in small letters, one of each list in needs.
type pattern struct {
	find  *regexp.Regexp
	needs [][]string
	// value says that the secret begins where the pattern ends, see hiddenValue.
	value bool
	// unless says what stays, by what stands before it, itself, and what follows it.
	unless func(before, is, rest string) bool
}

// hide hides all that the pattern finds.
func (p pattern) hide(text string) string {
	if p.unless != nil {
		var clean strings.Builder
		from := 0
		for _, found := range p.find.FindAllStringSubmatchIndex(text, -1) {
			begin, end := found[3], found[1]
			if !p.unless(text[max(0, found[0]-1):begin], text[begin:end], text[end:min(len(text), end+maxSaid)]) {
				clean.WriteString(text[from:begin] + Hidden)
				from = end
			}
		}
		return clean.String() + text[from:]
	}
	if !p.value {
		return p.find.ReplaceAllString(text, "${1}"+Hidden)
	}
	var clean strings.Builder
	from := 0
	for at := 0; at < len(text); {
		found := p.find.FindStringIndex(text[at:])
		if found == nil {
			break
		}
		at += found[1]
		if shown, end := hiddenValue(text, at); end > at {
			clean.WriteString(text[from:at] + shown)
			from, at = end, end
		}
	}
	return clean.String() + text[from:]
}

// Text takes logins and the values of parameters out of the addresses in a text, and what
// looks like a password or a token. Doing it again changes nothing. It has to come before
// anything cuts the text, because half a login can't be recognised.
//
// In a JSON text, it looks at each string on its own. Else somebody could write something into one
// that takes away the ones after it, and an audit log wouldn't say what they were.
func Text(text string) string {
	if isJSON(text) {
		return jsonText(text, eachText(Text))
	}
	return plain(text)
}

// Item is Text for one of several things that stand next to each other in a text that isn't JSON. People choose most
// names, and one like token:" is the beginning of a password: whoever cleans the whole text later would hide what comes
// after it, up to the next quotation mark. So such an item gets a quotation mark at its end, or two, where a password ends.
func Item(text string) string {
	if isSaid.MatchString(text) {
		return item(text, whatFollowsName)
	}
	return item(text, whatFollows)
}

func item(text string, whatFollows []string) string {
	clean := ""
	if isJSON(text) {
		clean = jsonText(text, eachText(func(text string) string { return item(text, whatFollowsInJSON) }))
	} else {
		clean = plain(text)
	}
	if !mayGoOn(clean) {
		return clean
	}
	if plain(clean) != clean {
		return Hidden
	}
	last := lastOf(clean)
	if len(last) > longestLast {
		// Nobody writes such a name but to keep somebody busy: each try takes as long as the name is.
		last = lastOf(strings.ToValidUTF8(clean[:longestLast], "")) + Hidden
		clean = strings.ToValidUTF8(clean[:longestLast], "") + Hidden
	}
	for _, end := range []string{"", `"`, `""`} {
		if !slices.ContainsFunc(whatFollows, func(next string) bool { return plain(last+end+next) != last+end+next }) {
			return clean + end
		}
	}
	return Hidden // nothing here gets there
}

// longestLast is how much of a text Item tries out with what can follow.
const longestLast = 4 << 10

// lastOf returns the last words of a text, which are all that a pattern can go on from: none has more than so many with
// blanks between them, such as "changed the password of the database to ". What stands in quotes, or an address, ends there too.
func lastOf(text string) string {
	at := len(text)
	for range 16 {
		at = len(strings.TrimRight(text[:at], " \t\n\f\r\\\"=:*"))
		for at > 0 {
			i := strings.LastIndexAny(text[:at], " \t\n\f\r\"")
			if at = max(i, 0); i <= 0 || text[i-1] != '\\' {
				break // An address goes on after a blank with a backslash.
			}
		}
	}
	return text[at:]
}

// Join is strings.Join for a text that people read, or that goes into the log: each item is an Item.
func Join(items []string, between string) string { return strings.Join(Items(items), between) }

// Items returns each as an Item, for a caller that has to know how long they are.
func Items(items []string) []string {
	clean := make([]string, len(items))
	for i := range items {
		clean[i] = Item(items[i])
	}
	return clean
}

// Sprintf is fmt.Sprintf for such a text: each text and each error in args is an Item.
func Sprintf(format string, args ...any) string {
	for i := range args {
		switch arg := args[i].(type) {
		case string:
			args[i] = Item(arg)
		case error:
			args[i] = Item(arg.Error())
		}
	}
	return fmt.Sprintf(format, args...)
}

// Errorf is fmt.Errorf for such a text: each text and each error in args is an Item. An error behind %w can still be found.
func Errorf(format string, args ...any) error {
	shown := slices.Clone(args)
	for i := range args {
		if arg, ok := args[i].(string); ok {
			args[i] = Item(arg)
		}
	}
	err := fmt.Errorf(format, args...)
	if text := Sprintf(strings.ReplaceAll(format, "%w", "%v"), shown...); text != err.Error() {
		return cleanError{err, text}
	}
	return err
}

// cleanError is an error that says less than those in it.
type cleanError struct {
	error
	text string
}

func (e cleanError) Error() string { return e.text }
func (e cleanError) Unwrap() error { return e.error }

func isJSON(text string) bool {
	start := strings.TrimLeftFunc(text, unicode.IsSpace)
	return start != "" && strings.Contains(`{["`, start[:1]) && json.Valid([]byte(text))
}

// mayGoOn is false for most texts that no pattern goes on from into what comes next, without trying all patterns.
func mayGoOn(text string) bool {
	text = lower(text)
	if i := strings.LastIndex(text, "://"); i >= 0 && !strings.ContainsAny(text[i:], " \t\n\f\r\"") {
		return true
	}
	last := -1
	for _, part := range needed {
		if i := strings.LastIndex(text, part); i >= 0 {
			last = max(last, i+len(part))
		}
	}
	if last >= 0 && len(text)-last < maxSaid { // password for grafana is, or curl -s -u ada:
		return true
	}
	return last >= 0 && strings.Trim(authScheme.ReplaceAllString(text[last:], ""), " \t\n\f\r\\\"=:*") == ""
}

// lower also has the old long s as an s, like a pattern with (?i).
func lower(text string) string { return strings.ReplaceAll(strings.ToLower(text), "\u017f", "s") }

// plain is Text for what isn't JSON.
func plain(text string) string {
	low := lower(text)
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(low, part) })
	}
	if has(schemes...) {
		text = addresses(text)
	}
	if has("@") && has(":") && has("/") {
		text = imageLogin.ReplaceAllString(text, "${1}"+Hidden+"${2}")
	}
	for _, secret := range secrets {
		if !slices.ContainsFunc(secret.needs, func(parts []string) bool { return !has(parts...) }) {
			text = secret.hide(text)
		}
	}
	if has("curl", "sshpass", "mysql", "redis-cli", "login") {
		text = commands(text, inCommand)
	}
	if has("identified") {
		text = commands(text, inSQL)
	}
	if has(words...) || has(inProse...) {
		text = prose(text)
	}
	return text
}

// naming says what jsonText does with the strings, and which names are those of a secret. With one of its own, a secret
// can be a number, what is in an object with such a name counts, and so does {"name": "PASSWORD", "value": ...}.
type naming struct {
	each   func(at place, text string) string
	secret func(name string) bool // nil: as for Text
	at     place                  // where the whole text is
}

func eachText(each func(string) string) *naming {
	return &naming{each: func(_ place, text string) string { return each(text) }}
}

// jwkSecrets are the fields of a JSON Web Key that nobody else may know.
var jwkSecrets = []string{"k", "d", "p", "q", "dp", "dq", "qi"}

// jsonText is Text for a JSON text, with each for its strings. All but the strings stays as it is, also the order of the
// fields.
func jsonText(text string, by *naming) string {
	called, more, isSecret := "", by.secret != nil, by.secret
	var clean strings.Builder
	type container struct {
		names taken // of the fields so far
		hides bool  // it is a list of secrets
		at    place
	}
	var open []container
	if !more {
		isSecret = secretField.MatchString
	}
	at, secret, isName := by.at, false, false
	way := "" // the name of the value if it is only a secret because of that
	isJWK := more && strings.Contains(text, `"kty"`)
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if secret && more {
				clean.WriteString(`"` + Hidden + `"`)
				i += len(text[i:]) - len(strings.TrimLeft(text[i:], "0123456789+-.eE")) - 1
				continue
			}
		case '{', '[':
			secret = secret && text[i] == '['
			open, called = append(open, container{hides: secret, at: at}), ""
			if text[i] == '[' {
				at = at.item()
			}
		case '}', ']':
			at, open, secret = open[len(open)-1].at, open[:len(open)-1], false
		case ',':
			secret = open[len(open)-1].hides
		case '"':
			end := i + 1
			for ; text[end] != '"'; end++ {
				if text[end] == '\\' {
					end++
				}
			}
			quoted := text[i : end+1]
			i = end
			var is string
			_ = json.Unmarshal([]byte(quoted), &is) // It is valid.
			var shown string
			if strings.HasPrefix(strings.TrimLeft(text[end+1:], " \t\r\n"), ":") {
				in := &open[len(open)-1]
				at = in.at.in(is)
				secret, isName = isSecret(is) || more && (is == valueField && soundsSecret(called) || at.isSecret() || isJWK && slices.Contains(jwkSecrets, is)), is == nameField
				if way = is; is == valueField {
					way = called
				}
				if at.secret {
					way = ""
				}
				if in.names == nil {
					in.names = taken{}
				}
				shown = in.names.add(by.each(place{}, is))
			} else if secret && is != "" && !saysHow(way, is) {
				shown = Hidden
			} else {
				if isName {
					called = is
				}
				shown = by.each(at, is)
			}
			if shown != is {
				data, _ := json.Marshal(shown) // a string can't fail
				quoted = string(data)
			}
			clean.WriteString(quoted)
			continue
		}
		clean.WriteByte(text[i])
	}
	return clean.String()
}

// cleanAddress goes over a list of addresses without spaces only once. Somebody could make a webhook clean one with a
// hundred thousand of them.
func cleanAddress(url string) string {
	var clean strings.Builder
	var query string
	last := strings.LastIndex(url, "@")
	for first := true; ; first = false {
		start := scheme.FindStringIndex(url)[1]
		clean.WriteString(url[:start])
		url, last = url[start:], last-start
		host := url
		if end := strings.IndexAny(url, "/?#"); end >= 0 {
			host = url[:end]
		}
		login := strings.LastIndex(host, "@")
		if login < 0 && !port.MatchString(host) {
			login = last // a / in the password, which isn't a valid address
		}
		if login >= 0 {
			clean.WriteString(Hidden)
			url, last = url[login:], last-login
		}
		if at := hookPath.FindStringSubmatchIndex(url); at != nil {
			clean.WriteString(url[:at[3]] + Hidden)
			url, last = url[at[1]:], last-at[1]
		}
		if first {
			if i := strings.IndexAny(url, "?#"); i >= 0 {
				url, query = url[:i], cleanQuery(url[i:])
				last = strings.LastIndex(url, "@")
			}
		}
		next := scheme.FindStringIndex(url)
		if next == nil {
			clean.WriteString(url + query)
			return clean.String()
		}
		clean.WriteString(url[:next[0]]) // a list without spaces
		url, last = url[next[0]:], last-next[0]
	}
}

// cleanQuery hides the values. What follows a # stays if it isn't a parameter: Kubernetes
// names people from an identity provider like https://idp.example.com#dana.
func cleanQuery(query string) string {
	var clean strings.Builder
	mark, from := query[:1], 1
	part := func(text string) {
		name, value, found := strings.Cut(text, "=")
		switch {
		case hiddenAlready.MatchString(value), !found && hiddenAlready.MatchString(text): // It can end a sentence, or be one of several.
		case found && value != "":
			text = name + "=" + Hidden
		case !found && text != "" && mark != "#":
			text = Hidden
		}
		clean.WriteString(mark + text)
	}
	for _, next := range separator.FindAllStringIndex(query, -1) {
		if next[0] < from {
			continue
		}
		part(query[from:next[0]])
		mark, from = query[next[0]:next[1]], next[1]
	}
	part(query[from:])
	return clean.String()
}
