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

// Every kind of file has its own way to write a value and to say where it ends. What is here knows them: quotation marks
// of all kinds, also over several lines, SQL, XML, and files that have no names in them at all.

var (
	// withSign is a name and the sign between it and its value.
	withSign = regexp.MustCompile(`([\w.-]+)["'\]]*(?:\s*(?:[+?:]?=[=>]?)\s*|:[ \t]+|:["'])`)
	aName    = regexp.MustCompile(`^[\w.-]+`)
	// inFront is what can stand before a name whose value has several lines. In a comment, or behind anything else, a
	// quotation mark may be one that nobody ever closed, and then what runs in the lines after it would be hidden.
	inFront = regexp.MustCompile(`^[\s{,"'-]*(?:(?:export|set|declare|local|readonly|const|let|var|final|static|string|def|val)\s+)*["']?$`)
	heredoc = regexp.MustCompile(`^<<[-~]?["']?(\w+)["']?[ \t]*\r?\n`)
	bare    = regexp.MustCompile(`^[^\s",;]+`)

	// schemeFirst is the word in front of the secret in a header.
	schemeFirst = regexp.MustCompile(`(?i)^(?:` + authSchemes + `)[ \t]+`)

	// The name of a password in SQL, and what stands before the text with it.
	sqlName     = regexp.MustCompile(`(?i)\b(?:password(?:\s+for\s+\S+)?|identified(?:\s+with\s+\S+)?\s+(?:by|as))(?:\s+password)?(?:\s|` + commentBegins + `\d+` + pieceLine + `*` + pieceEnds + `)*[=(]?\s*(?:E|N|U&)?`)
	sqlFunction = regexp.MustCompile(`(?i)\b(?:password|crypt|hmac|encrypt|decrypt|pgp_\w+crypt\w*)\s*\(`)
	sqlInsert   = regexp.MustCompile(`(?i)\binsert\s+into\s+[^\s(]+\s*\(([^()]*)\)\s*values\s*`)
	dollarTag   = regexp.MustCompile(`^\$\w*\$`)
	// callWith is a call whose first argument is the name of a secret and whose second is the secret.
	// In Erlang, it is {name, <<"secret">>}.
	callWith = regexp.MustCompile(`(?:\(\s*["']|\{\s*)([\w.-]+)["']?\s*,\s*(?:<<)?`)

	// passwordHash is one as programs keep it. Whoever has it can try passwords until one fits.
	passwordHash = regexp.MustCompile(`\$(?:apr1|[1567y]|2[abxy]?|argon2\w*|scrypt)\$[\w./$=,+-]{8,}|\{S?SHA\d*\}[\w+/=]+|SCRAM-SHA-\d+\$\S+`)
	// pgpassLine is host:port:database:user:password.
	pgpassLine = regexp.MustCompile(`(?m)^((?:[^\s:\\]|\\.)+:(?:\d+|\*):(?:[^\s:\\]|\\.)+:(?:[^\s:\\]|\\.)+:)[^\s:].*$`)
	// poolerLine is "user" "password", if all lines are.
	poolerLines = regexp.MustCompile(`^(?:\s*(?:;.*|#.*|"[^"\n]*"[ \t]+"[^"\n]*".*)?(?:\n|$))+$`)
	poolerLine  = regexp.MustCompile(`(?m)^(\s*"[^"\n]*"[ \t]+)"[^"\n]*"`)
	// userLine is user=name:password.
	userLine = regexp.MustCompile(`(?m)^(\s*(?:user|login)\s*=\s*["']?[\w.@-]+:)[^\s"']+`)
	// puttyLines are those of a private key of PuTTY.
	puttyLines = regexp.MustCompile(`(Private-Lines: *)\d+\r?\n(?:[A-Za-z0-9+/=]+(?:\r?\n|$))+`)
	// oracleLogin is name/secret@ in an address for Java, and networkLogin name:secret@tcp( for Go.
	oracleLogin  = regexp.MustCompile(`(?i)(jdbc:oracle:\w+:)[^/\s"']+/[^@\s]+@`)
	networkLogin = regexp.MustCompile(`[^\s"'=:/]+:[^\s"']+(@(?:tcp|tcp6|udp|unix)\()`)

	xmlTag       = regexp.MustCompile(`<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*/?>`)
	xmlAttribute = regexp.MustCompile(`([\w:.-]+)(\s*=\s*)("[^"]*"|'[^']*')`)
	// xmlNamed is a value after an element with its name.
	xmlNamed = regexp.MustCompile(`(?i)<(?:name|key|param-name)>\s*([^<>]*?)\s*</(?:name|key|param-name)>\s*<(?:value|string|param-value)>`)
	xmlLine  = regexp.MustCompile(`^\s*<.*>\s*$`)
	xmlNames = []string{"name", "key", "id", "property"}
)

// quotedEnd returns where a text in quotation marks ends that begins at from, behind the mark there, or -1. A mark counts
// as the end if what comes then can stand behind a value. escapes says that \' is never the end, else it is one in
// SQL if nothing else goes on after it.
func (n *noEnd) quoted(text string, from int, escapes bool) int {
	mark := text[from]
	if n.of[mark] {
		return -1
	}
	for at := from + 1; at < len(text); at++ {
		switch {
		case text[at] == '\\' && at+1 < len(text):
			if escapes || mark != '\'' || text[at+1] != mark || !endsHere(text, at+2) {
				at++
			}
		case text[at] != mark:
		case at+1 < len(text) && text[at+1] == mark && at > from+1:
			at++ // '' stands for one of them
		case endsHere(text, at+1), runsBehind(text[at+1:], mark):
			return at + 1
		}
	}
	n.never(mark)
	return -1
}

// runsBehind says whether what comes behind a mark, up to the next one, is more than the rest of a word: a call, or a
// statement. In SQL, 'x'SUPERUSER needs no blank.
func runsBehind(text string, mark byte) bool {
	before, _, found := strings.Cut(text, string(mark))
	return found && strings.ContainsAny(before, " \t\n;(/"+pieceBegins)
}

func endsHere(text string, at int) bool {
	return at >= len(text) || strings.IndexByte(" \t\r\n,;:)}]&|<>/\\", text[at]) >= 0
}

// noEnd are the signs that nothing ends in the rest of a text, so that nobody looks for it again and again.
type noEnd struct {
	of lost
	// tries is how many ends with a name of their own weren't there.
	tries int
}

// maxTries is how many are looked for: a text can have a thousand, and each time takes as long as the text is.
const maxTries = 100

func (n *noEnd) never(sign byte) {
	if n.of == nil {
		n.of = lost{}
	}
	n.of[sign] = true
}

// end returns where the value ends that begins at from, if it has a sign around it that says so, or -1.
func (n *noEnd) end(text string, from int, escapes bool) int {
	rest := text[from:]
	for sign, mark := range []string{`"""`, `'''`} {
		if strings.HasPrefix(rest, mark) && !n.of[byte(sign)] {
			if end := strings.Index(rest[len(mark):], mark); end >= 0 {
				return from + end + 2*len(mark)
			}
			n.never(byte(sign))
		}
	}
	switch {
	case rest == "":
	case rest[0] == '\'' || rest[0] == '"':
		return n.quoted(text, from, escapes)
	case n.tries > maxTries:
	case rest[0] == '$':
		tag := dollarTag.FindString(rest)
		if tag == "" {
			return -1
		}
		if end := strings.Index(rest[len(tag):], tag); end >= 0 {
			return from + end + 2*len(tag)
		}
		n.tries++
	case strings.HasPrefix(rest, "<<"):
		begins := heredoc.FindStringSubmatch(rest)
		if begins == nil {
			return -1
		}
		at := from + len(begins[0])
		for end := at; end < len(text); {
			line, _, _ := strings.Cut(text[end:], "\n")
			if strings.TrimSpace(line) == begins[1] {
				return end
			}
			end += len(line) + 1
		}
		n.tries++
	}
	return -1
}

// eachValue calls ends for each value in a text whose name sounds like a secret, with where the name and the value begin.
// It says where the value ends, or -1, and whether to hide it.
func eachValue(text string, names *regexp.Regexp, ends func(name, at int) (end int, hide bool)) string {
	var clean strings.Builder
	from := 0
	for at := 0; at < len(text); {
		found := names.FindStringSubmatchIndex(text[at:])
		if found == nil {
			break
		}
		name, begin := text[at+found[2]:at+found[3]], at+found[1]
		start := at + found[2]
		if last := text[begin-1]; last == '"' || last == '\'' { // :" is one of the signs
			begin--
		}
		at = at + found[1]
		begin = whatItGets(text, begin)
		if !soundsSecret(name) || begin >= len(text) || text[begin] == ')' || isHidden.MatchString(text[begin:min(len(text), begin+8)]) {
			continue
		}
		end, hide := ends(start, begin)
		if at = max(at, end); hide && end > begin && !isEmpty(text[begin:end]) {
			clean.WriteString(text[from:begin] + hiddenLines(text[begin:end]))
			from = end
		}
	}
	return clean.String() + text[from:]
}

// isEmpty says whether a value is only its quotation marks. That there is no password matters.
func isEmpty(value string) bool { return strings.Trim(value, `"'`) == "" }

// hiddenLines hides all of a value but how many lines it has.
func hiddenLines(value string) string {
	return Hidden + strings.Repeat("\n"+Hidden, strings.Count(strings.TrimRight(value, "\n"), "\n")+strings.Count(value, pieceLine)) + value[len(strings.TrimRight(value, "\n")):]
}

// assigned hides the values of secrets with their name in front in the middle of a text.
func assigned(text string) string {
	var never noEnd
	called := func(name int) string { return text[name : name+len(aName.FindString(text[name:]))] }
	return eachValue(text, withSign, func(name, at int) (int, bool) {
		if end := never.end(text, at, false); end >= 0 {
			if saysHow(called(name), text[at:end]) {
				return -1, false
			}
			return end, !hasLines(text[at:end]) || beginsLine(text, name)
		}
		begin := at + len(text[at:]) - len(strings.TrimLeft(text[at:], `'"`))
		is := bare.FindString(text[begin:])
		if is == "" || isSwitch.MatchString(is) {
			return -1, false
		}
		if scheme := schemeFirst.FindString(text[begin:min(len(text), begin+maxBefore)]); scheme != "" { // Bearer x
			begin += len(scheme)
			is = bare.FindString(text[begin:])
		} else if saysHow(called(name), is) {
			return -1, false
		}
		if end := strings.IndexByte(is, ')'); end >= 0 && text[at-1] == '(' { // It is what a call gets.
			is = is[:end]
		}
		return min(codeBehind(text, begin, " \t\r\n\",;", valueEnds), begin+len(is)), true
	})
}

// overLines hides those values that go on in the next lines, and in all of them. The others are for Settings, which
// knows more about a line.
func overLines(text string) string {
	if !strings.Contains(text, "\n") {
		return text
	}
	var never noEnd
	return eachValue(text, withSign, func(name, at int) (int, bool) {
		if !beginsLine(text, name) {
			return -1, false
		}
		end := never.end(text, at, false)
		if end < 0 {
			end = goesOn(text, at)
		}
		return end, end >= 0 && strings.Contains(strings.TrimRight(text[at:end], "\n"), "\n")
	})
}

// beginsLine says whether a name is the first in its line, see inFront.
func beginsLine(text string, name int) bool {
	before := text[max(0, name-maxBefore):name]
	line := strings.LastIndexByte(before, '\n') + 1
	return (line > 0 || len(before) == name) && inFront.MatchString(before[line:])
}

// goesOn returns where a value ends whose lines have a \ at their end, but for the last one.
func goesOn(text string, at int) int {
	for {
		end := strings.IndexByte(text[at:], '\n')
		if end < 0 {
			return len(text)
		}
		if at += end; !strings.HasSuffix(strings.TrimSuffix(text[:at], "\r"), `\`) {
			return at
		}
		at++
	}
}

// sql hides the passwords in SQL. What isn't in the quotation marks stays: it runs.
func sql(text string) string {
	low := lower(text)
	if !strings.Contains(low, "password") && !strings.Contains(low, "identified") && !strings.Contains(low, "crypt") && !strings.Contains(low, "hmac") &&
		!strings.Contains(low, "insert") {
		return text
	}
	var clean strings.Builder
	var never noEnd
	from := 0
	for _, found := range sqlName.FindAllStringIndex(text, -1) {
		at := found[1]
		if at < from || at == len(text) || text[at] != '\'' && text[at] != '$' {
			continue
		}
		if end := never.end(text, at, text[at-1]|0x20 == 'e'); end >= 0 && !isEmpty(text[at:end]) && !hasLines(text[at:end]) { // see inFront
			clean.WriteString(text[from:at] + "'" + Hidden + "'")
			from = end
		}
	}
	text = clean.String() + text[from:]
	return inserted(inCalls(text))
}

// inCalls hides the texts that functions such as crypt('x', ...) get.
func inCalls(text string) string {
	var clean strings.Builder
	var never noEnd
	from, at := 0, 0
	for _, found := range sqlFunction.FindAllStringIndex(text, -1) {
		if found[1] < at {
			continue // in one before it
		}
		at = found[1]
		if rest := strings.TrimLeft(text[at:], " \t\n"); rest != "" && strings.IndexByte(`'"$`, rest[0]) < 0 { // password(x)
			begin := len(text) - len(rest)
			if end := strings.IndexAny(rest, "),;'\"\n"); end > 0 && strings.HasPrefix(lower(text[found[0]:]), "password") {
				clean.WriteString(text[from:begin] + Hidden)
				from, at = begin+end, begin+end
			}
		}
		for open := 1; at < len(text) && open > 0 && text[at] != ';'; at++ {
			switch text[at] {
			case '(':
				open++
			case ')':
				open--
			case '\'', '"', '$':
				if end := never.end(text, at, false); end >= 0 {
					if !isEmpty(text[at:end]) {
						clean.WriteString(text[from:at] + "'" + Hidden + "'")
						from = end
					}
					at = end - 1
				}
			}
		}
	}
	return clean.String() + text[from:]
}

// inserted hides those values of an INSERT whose column sounds like a secret.
func inserted(text string) string {
	var clean strings.Builder
	var never noEnd
	from, at := 0, 0
	for _, found := range sqlInsert.FindAllStringSubmatchIndex(text, -1) {
		if found[1] < at {
			continue
		}
		columns := strings.Split(text[found[2]:found[3]], ",")
		if !slices.ContainsFunc(columns, func(name string) bool { return soundsSecret(strings.Trim(name, " \t\r\n\"`[]")) }) {
			continue
		}
		open, column := 0, 0
		for at = found[1]; at < len(text) && text[at] != ';'; at++ {
			switch text[at] {
			case '(':
				if open++; open == 1 {
					column = 0
				}
			case ')':
				open--
			case ',':
				if open == 1 {
					column++
				}
			case '\'', '$':
				end := never.end(text, at, false)
				if end < 0 {
					continue
				}
				if column < len(columns) && soundsSecret(strings.Trim(columns[column], " \t\r\n\"`[]")) && !isEmpty(text[at:end]) {
					clean.WriteString(text[from:at] + "'" + Hidden + "'")
					from = end
				}
				at = end - 1
			}
		}
	}
	return clean.String() + text[from:]
}

// xml hides the attributes and the texts of elements that sound like a secret, or that have a name that does.
func xml(text string) string {
	if !strings.Contains(text, "</") && !strings.Contains(text, "/>") {
		return text
	}
	var clean strings.Builder
	from, open := 0, false // open says that a CDATA has no end
	hideText := func(at int) {
		end := strings.Index(text[at:], "<")
		if end >= 0 && !open && strings.TrimSpace(text[at:at+end]) == "" && strings.HasPrefix(text[at+end:], "<![CDATA[") {
			if end = strings.Index(text[at:], "]]>"); end >= 0 {
				end += len("]]>")
			}
			open = end < 0
		}
		if end < 0 {
			return
		}
		if is := strings.TrimSpace(text[at : at+end]); is != "" && !isSwitch.MatchString(is) && at >= from {
			clean.WriteString(text[from:at] + Hidden)
			from = at + end
		}
	}
	inside := -1 // where the text of an element with the name of a secret begins
	named := xmlNamed.FindAllStringSubmatchIndex(text, -1)
	for _, tag := range xmlTag.FindAllStringSubmatchIndex(text, -1) {
		for len(named) > 0 && named[0][1] <= tag[0] {
			named = named[1:]
		}
		values, secret := xmlSecrets(text[tag[4]:tag[5]])
		secret = secret || soundsSecret(text[tag[2]:tag[3]])
		for _, at := range values {
			if tag[4]+at[0] >= from {
				clean.WriteString(text[from:tag[4]+at[0]] + `"` + Hidden + `"`)
				from = tag[4] + at[1]
			}
		}
		if len(named) > 0 && named[0][1] == tag[1] && soundsSecret(text[named[0][2]:named[0][3]]) {
			secret = true
		}
		isValue := inside >= 0 && strings.EqualFold(text[tag[2]:tag[3]], "value") && strings.TrimSpace(text[inside:tag[0]]) == ""
		if inside = -1; (secret || isValue) && text[tag[1]-2] != '/' {
			hideText(tag[1])
			inside = tag[1]
		}
	}
	return clean.String() + text[from:]
}

// xmlSecrets returns where in the attributes of a tag secrets are, and whether one of them has the name of one, as in
// <property name="db.password">.
func xmlSecrets(text string) (values [][2]int, secret bool) {
	attributes := xmlAttribute.FindAllStringSubmatchIndex(text, -1)
	isName := func(one []int) bool { return slices.Contains(xmlNames, strings.ToLower(text[one[2]:one[3]])) }
	for _, one := range attributes {
		secret = secret || isName(one) && soundsSecret(strings.Trim(text[one[6]:one[7]], `"'`))
	}
	for _, one := range attributes {
		name, value := text[one[2]:one[3]], strings.Trim(text[one[6]:one[7]], `"'`)
		if (secret && strings.EqualFold(name, "value") || soundsSecret(name) && !isName(one)) && value != "" && !isSwitch.MatchString(value) {
			values = append(values, [2]int{one[6], one[7]})
		}
	}
	return values, secret
}

// formsOf hides what a text has in one of the forms here, line by line or not.
func formsOf(text string) string {
	text = xml(sql(text))
	if strings.Contains(text, "$") || strings.Contains(text, "{S") {
		text = passwordHash.ReplaceAllString(text, Hidden)
	}
	if strings.Contains(text, "@") {
		text = networkLogin.ReplaceAllString(oracleLogin.ReplaceAllString(text, "${1}"+Hidden+"@"), Hidden+"${1}")
	}
	if strings.ContainsAny(text, "({") {
		var never noEnd
		text = eachValue(text, callWith, func(_, at int) (int, bool) { end := never.end(text, at, false); return end, end >= 0 })
	}
	text = userLine.ReplaceAllString(text, "${1}"+Hidden)
	text = pgpassLine.ReplaceAllString(text, "${1}"+Hidden)
	if strings.HasPrefix(strings.TrimSpace(text), `"`) && poolerLines.MatchString(text) {
		text = poolerLine.ReplaceAllString(text, "${1}"+Hidden)
	}
	return puttyLines.ReplaceAllString(text, "${1}"+Hidden+"\n")
}
