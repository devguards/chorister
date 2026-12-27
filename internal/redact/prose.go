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

// People also write a password into a sentence: "password: x", "log in with password x", "the password is x". The same words
// are in what an auditor has to read: "password: not set", "the password was changed by dana", "Secret db-password". Nothing
// but the word after them tells these apart, so this looks at it. It misses a password that is a word of a language if it
// stands in the middle of a sentence, and a passphrase with blanks.

// saidName is the name of a secret in a sentence. The last ones are short for a password, but only as a whole word with a sign
// or a verb behind it: bypass and "a second pass" have nothing to do with one.
const saidName = `passwor[dt]|passwd|passphrase|kennwort|client[ _-]?secret|secret|token|api[ _-]?key|access[ _-]?key|credentials?|pass|pwd?|pin`

// saidOf is whose password it is, and may be who changed it: "password for grafana: x". It is short, because an Item looks only at
// its last words for what goes on behind it.
const saidOf = `(?:[ \t]+(?:for|of)(?:[ \t]+(?:[^\s:="']+|"[^\s"]+"|'[^\s']+')){1,3}?)?`

// saidChanged is what stands between a password and the new one: "password for grafana was changed to x".
const saidChanged = `(?:[ \t]+(?:is|was|has[ \t]+been))?(?:[ \t]+(?:set|changed|reset|updated|rotated))?`

var (
	// saidSecret is what can stand between the name of a secret and the secret in a sentence. The groups behind the name are
	// the kinds of link, in their order.
	saidSecret = regexp.MustCompile(`(?i)([\w./-]*?)(` + saidName + `)(?:(?:\*\*|__)?` + saidOf + `(?:` +
		`([ \t]*(?:->|=>|\x{2192})[ \t]*)` +
		`|(` + saidChanged + `[ \t]+to[ \t]+)` +
		`|(` + saidChanged + `[ \t]+from[ \t]+)` +
		`|([ \t]+(?:is|was|ist|lautet|equals)[ \t]+(?:now[ \t]+)?)` +
		`|([ \t]+(?:should|must|will)[ \t]+be[ \t]+)` +
		// password: x, "password": "x", **password**: x, and with x in the next line. An error of Kubernetes says Invalid value.
		"|(\\\\?[\"'`]?[ \\t]*:=?(?:\\*\\*|__)?[ \\t]*(?:(?:[|>][+-]?[ \\t]*)?\\r?\\n[ \\t]*|(?:invalid|unsupported|duplicate) value:[ \\t]+)?|[ \\t]*==?[ \\t]*))" +
		`|([ \t]+[(\[])|([ \t]+[\x{2013}-][ \t]+)|([ \t]+))`)
	// isSaid is a name that is nothing but such a word. The kind of a Secret is none that somebody chose.
	isSaid = regexp.MustCompile(`^(?:(?i:passwor[dt]|passwd|passphrase|kennwort|token|api[ _-]?key|access[ _-]?key|credentials?|pass|pwd?|pin)` + saidOf + `|secret)$`)
	// shortSaid are the short ones. Two of them are also words for something else.
	shortSaid = regexp.MustCompile(`^(?i:pass|pwd?|pin)$`)
	unclear   = regexp.MustCompile(`^(?i:pass|pin)$`)
	// changes is what somebody does who gives a password another value. Without it, "to dana1" is where it went.
	changes = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:set|sets|setting|chang(?:e|es|ed|ing)|resets?|resetting|updat(?:e|es|ed|ing)|rotat(?:e|es|ed|ing))(?:[ \t]+[^\s.,:;]+){0,4}[ \t]*$`)

	// another is what connects a password to the next one.
	another = regexp.MustCompile(`^["'` + "`" + `]?(?:[ \t]*(?:->|=>|\x{2192}|/)|[ \t]+(?:or|to)|,[ \t]+(?:now|was))[ \t]+["']?`)

	// ofObject is one of an object of Kubernetes, as in secret: main-credentials. A word with a number inside is none.
	ofObject = regexp.MustCompile(`^(?:[a-z]+\d{0,3}|\d{1,3})(?:[-./]+(?:[a-z]+\d{0,3}|\d{1,3}))*$`)
	// atRandom is a name that Kubernetes or a program has made longer, as in main-login-x7k2p. Kubernetes takes only these letters.
	atRandom = regexp.MustCompile(`^(?:[a-z0-9-]+/)?[a-z][a-z0-9]*(?:-+[a-z0-9]+)*-(?:(?:[bcdfghjklmnpqrstvwxz2456789]{5}){1,2}|[bcdfghjklmnpqrstvwxz2456789]{8,9}|[0-9a-f]{8,10})$`)
	// sentenceGoesOn is what follows the name of an object in quotation marks, if it isn't a value there.
	sentenceGoesOn = regexp.MustCompile(`^\\*"[ \t]+(?:is|was|has|had|does|doesn't|isn't|wasn't|not|in|of|from|for)\b`)
	// namesIt is the kind of an object before its name.
	namesIt = regexp.MustCompile(`(?i)(?:^|[^\w./-])(?:secret|credentials?)[ \t]*:[ \t]*\\*"$`)
	// aNumberOf is what follows a number that says how long or how old a secret is, and didThat what somebody does with one.
	aNumberOf = regexp.MustCompile(`^[ \t]+(?:bytes?|bits?|characters?|chars|letters|digits|signs|words|times|tries|attempts|seconds?|minutes?|hours?|days?|weeks?|months?|years?)\b`)
	didThat   = regexp.MustCompile(`^[ \t]+(?:wrote|read|saw|took|asked|(?:chang|rotat|delet|remov|approv|renew|replac)ed)[ \t]+(?:it|this|that|them|the)\b`)
	// noWord is what has letters and digits and is no password: a time, how long or how much, a version, a file or a host.
	noWord = regexp.MustCompile(`(?i)^(?:\d{4}-\d\d-\d\d.*|(?:\d+(?:\.\d+)?[a-z]{1,3})+|v?\d+(?:\.\d+)+[\w.-]*|v\d+(?:(?:alpha|beta)\d+)?|[\w-]+(?:\.[\w-]+)*\.[a-z]{2,6}|` +
		`[\w.+-]+@[\w-]+(?:\.[\w-]+)+|(?:sha|md|hs|rs|es|aes|rsa|argon|pbkdf|base|utf|x|pkcs|oauth|scram-sha|k)-?\d+[a-z]{0,2}|[ei]pv?\d)$`)
	hasLetter = regexp.MustCompile(`[A-Za-z]`)
	// hasSign is a word with a sign in it that no word of a language has.
	hasSign  = regexp.MustCompile(`^[^\s=]*[A-Za-z0-9][^\s=]*[!#$%^*+~@?]+[^\s=]*[A-Za-z0-9!][^\s=]*$|^[A-Za-z0-9+/]{8,}={1,2}$`)
	isNumber = regexp.MustCompile(`^\d{4,}$`) // also a PIN
	noSaid   = regexp.MustCompile(`^(?:\.{0,2}/|~/|-|\$[({A-Za-z_]|[{<([%*])|://`)
	// endsPhrase is what follows a word with which something ends. After others the sentence goes on.
	endsPhrase      = regexp.MustCompile(`^(?:["'\\)\]},;.!?]*(?:$|\s*[\r\n]|[ \t]+[(\x{2013}\x{2014}-]|[ \t]+(?:and|but|or|for)\b|[ \t]+[\w.-]+[:=])|["'\\)\]}]*[,;.])`)
	endsParentheses = regexp.MustCompile(`^["'\\]*[)\]]`)
	endsLine        = regexp.MustCompile(`^["'\\]*[ \t]*(?:$|[\r\n])`)
	// ofLogin is the name in name:password.
	ofLogin = regexp.MustCompile(`^[\w.@-]+:`)
	// isState are words that say how it is with a secret, not what it is. Many more end in -ed or -ing.
	isState = regexp.MustCompile(`(?i)^(?:\w+(?:ed|ing)|is|are|was|not|exists?|works?|matches|differs|fails|expires|identical|stale|fresh|current|previous|done|fine|` +
		`longer|shorter|stronger|weaker|older|newer|no|none|null|nil|unset|empty|blank|missing|absent|gone|lost|set|reset|unknown|known|new|old|other|another|same|equal|different|here|there|away|back|hidden|secret|` +
		`written|rewritten|overwritten|taken|given|kept|made|put|sent|read|found|left|held|shown|seen|broken|stolen|forgotten|chosen|bad|good|ok|okay|wrong|right|correct|incorrect|valid|invalid|weak|strong|short|long|` +
		`too|safe|unsafe|ready|unready|optional|mandatory|necessary|due|over|out|off|on|in|up|down|yes|true|false|unavailable|available|unreadable|unusable|unauthorized|unauthenticated|forbidden|denied|conflict|timeout|` +
		`expire|default|all|any|some|eof|error|failure|success|plain|plaintext|only|also|still|never|always|already|now|today|later|once|twice|string|text|number|string|random|theirs|mine|yours|ours|his|hers|its|it|this|that|these|those|the|a|an|` +
		`what|who|where|when|how|why|by|from|of|at|to|as|with|without|if|and|or|but|for|than|hidden|public|private|unique|temporary|permanent|internal|external)$`)
)

// maxSaid is how long a word can be that prose looks at. Whoever writes the name of a secret many times without a blank
// keeps nobody busy.
const maxSaid = 120

// link is what connects the name of a secret to what follows it, by the groups of saidSecret.
type link int

const (
	byArrow link = iota + 3
	byTo
	byFrom
	byIs
	byShould
	byColon // also =
	inParentheses
	byDash
	byNothing
)

// prose hides the secrets in sentences.
func prose(text string) string {
	var clean strings.Builder
	from := 0
	for at := 0; at < len(text); {
		found := saidSecret.FindStringSubmatchIndex(text[at:])
		if found == nil {
			break
		}
		for i := range found {
			if found[i] >= 0 {
				found[i] += at
			}
		}
		said := saying{before: text[found[2]:found[3]], name: text[found[4]:found[5]], link: byArrow}
		for found[2*said.link] < 0 {
			said.link++
		}
		said.sign = strings.TrimLeft(text[found[2*said.link]:found[1]], " \t\\\"'`")
		said.begins = strings.IndexByte("\n.,;(", lastByte(strings.TrimRight(text[:found[2]], " \t*_"))) >= 0
		// Not behind the link: there can be another name in it, as in password of token x.
		at = found[5]
		whose := strings.Trim(text[at:found[2*said.link]], "*_") != ""
		if whose && (said.isPartOfName() || said.link == byColon && len(said.sign) == 1) { // main-credentials of 10:00
			continue
		}
		hide := func(begin int) bool {
			start, end := said.value(text, begin)
			if end > start {
				clean.WriteString(text[from:start] + Hidden)
				from, at = end, end
			}
			return end > start
		}
		if said.link != byTo && said.link != byFrom {
			for more, next := hide(found[1]), ""; more; more = next != "" && hide(at+len(next)) { // password: x -> y
				next = another.FindString(text[at:min(len(text), at+maxSaid)])
				said.link, said.sign = byShould, ""
			}
			continue
		}
		if !changes.MatchString(text[max(0, found[2]-maxSaid):found[2]]) && !changes.MatchString(text[found[5]:found[1]]) {
			continue
		}
		if said.link == byTo {
			hide(found[1])
			continue
		}
		// from x to y: without the second one, x can be somebody who did it.
		if first := strings.IndexAny(text[found[1]:min(len(text), found[1]+maxSaid)], " \t\n"); first > 0 && strings.HasPrefix(text[found[1]+first:], " to ") {
			hide(found[1])
			hide(found[1] + first + len(" to "))
		}
	}
	return clean.String() + text[from:]
}

// lastByte returns the last one of a text, or a new line.
func lastByte(text string) byte {
	if text == "" {
		return '\n'
	}
	return text[len(text)-1]
}

// saying is the name of a secret in a sentence, what stands right before it, and how it goes on. begins says that the
// sentence begins with it.
type saying struct {
	before, name string
	link         link
	sign         string
	begins       bool
}

// value returns where the secret in the text behind the name begins and ends, or nothing.
func (s saying) value(text string, at int) (start, end int) {
	if login := ofLogin.FindString(text[at:min(len(text), at+maxSaid)]); login != "" && s.link == byNothing && s.before == "" && strings.HasPrefix(lower(s.name), "credential") {
		at += len(login) // credentials admin:x
		s.name, s.link, s.sign = "password", byShould, ":"
	}
	if s.sign != "" && s.sign[0] == '=' {
		at = whatItGets(text, at)
	}
	near := text[at:min(len(text), at+maxSaid)]
	// What stands in quotation marks: password 'x', the password is \"x\".
	if mark := near[:len(near)-len(strings.TrimLeft(near, `\`))]; len(near) > len(mark) && strings.IndexByte(`"'`, near[len(mark)]) >= 0 {
		mark += near[len(mark) : len(mark)+1]
		is, _, closed := strings.Cut(near[len(mark):], mark)
		if !closed && is != "" && isWordByte(is[0]) { // Nobody closed it, or it was cut. Before a sign, it is the end of something.
			return s.value(text, at+len(mark))
		}
		if closed && !strings.ContainsAny(is, wordEnds+pieceLine+"'") && codeBehind(is, 0, "", valueEnds) == len(is) && s.isSecret(is, "", true) {
			return at + len(mark), at + len(mark) + len(is)
		}
		return at, at
	}
	is := near
	if i := strings.IndexAny(near, wordEnds+pieceLine+pieceBegins+pieceEnds); i >= 0 {
		is = near[:i]
	}
	_, end = hiddenValue(text[:at+len(near)], at)
	end = at + len(strings.TrimRight(text[at:min(end, at+len(is))], ".,;:?)]}'`"))
	if !s.isSecret(text[at:end], text[end:min(len(text), end+maxSaid)], false) {
		return at, at
	}
	if end == at+maxSaid { // It is longer than what was looked at.
		_, end = hiddenValue(text, at)
		end = at + len(strings.TrimRight(text[at:end], ".,;:?)]}'`"))
	}
	return at, end
}

// isSecret says whether a word is the secret, and not one of a sentence about it. rest is what follows it.
func (s saying) isSecret(is, rest string, quoted bool) bool {
	low := lower(s.name)
	number := isNumber.MatchString(is)
	switch {
	case !hasLetter.MatchString(is) && !number, noSaid.MatchString(is): // or hidden already
		return false
	case shortSaid.MatchString(low) && (s.link >= inParentheses || s.before != "" && strings.IndexByte("_-./", lastByte(s.before)) < 0 || noSecret.MatchString(s.before+s.name) || strings.Contains(is, ":")):
		return false // compass, proxy_pass, pin: sha256:...
	case s.link == inParentheses && !endsParentheses.MatchString(rest), strings.Contains(s.sign, "\n") && !endsLine.MatchString(rest):
		return false
	}
	refers := low == "secret" || strings.HasPrefix(low, "credential") // They have names of their own.
	switch {
	case s.link >= inParentheses && (s.before != "" || refers), s.isPartOfName() && s.link != byColon: // Secret main-credentials was deleted
		return false
	case number && low != "pin" && (s.before != "" || s.sign == ":" || low == "pass" && !s.isClear()): // a port: shop/token:8080
		return false
	case number && aNumberOf.MatchString(rest), ofObject.MatchString(is) && didThat.MatchString(rest): // password: 32 characters, password: admin1 wrote it
		return false
	case refers && isObject(is), noWord.MatchString(is), ways[lower(is)]:
		return false
	case (s.link == byDash || strings.Contains(s.sign, "\n") && (len(is) <= 3 || strings.Contains(is, "-"))) && isObject(is): // a list, or the next sentence
		return false
	case isMadeUp(is) && (s.link < inParentheses || len(is) > 3 && (low != "token" || !strings.Contains(is, "-") || !isObject(is))):
		return true
	case s.link == byNothing || s.isPartOfName() && s.sign[0] == ':':
		return quoted && (low != "token" || s.link == byColon) && len(is) > 3
	case s.link == byShould, s.link >= inParentheses, strings.Contains(s.sign, "\n"), isState.MatchString(is):
		return false
	case unclear.MatchString(low) && !s.isClear(): // the second pass: clean
		return false
	}
	return s.link == byFrom || endsPhrase.MatchString(rest)
}

// isClear says whether pass or pin can only be a password: pass=x, or pass: x where a sentence begins.
func (s saying) isClear() bool { return s.link == byColon && (s.sign[0] == '=' || s.begins) }

// isPartOfName says whether the word is only the end of a name, as in main-password: is there.
func (s saying) isPartOfName() bool {
	return strings.HasSuffix(s.before, "-") && s.before == strings.ToLower(s.before) || strings.HasSuffix(s.before, "/")
}

// isObject says whether an object of Kubernetes can have this name and a password hardly.
func isObject(is string) bool { return ofObject.MatchString(is) || atRandom.MatchString(is) }

// namesObject says whether what stands in quotation marks is the name of a Secret in a sentence, as in secret: "main-login-x7k2p".
// Without anything at random in it, it can also be a value, unless the sentence goes on.
func namesObject(before, is, rest string) bool {
	return strings.Contains(is, "-") && namesIt.MatchString(before) && (atRandom.MatchString(is) || ofObject.MatchString(is) && sentenceGoesOn.MatchString(rest))
}

// isMadeUp says whether nobody finds the word in a dictionary.
func isMadeUp(is string) bool {
	return isNumber.MatchString(is) || strings.ContainsAny(is, "0123456789") || hasSign.MatchString(is)
}

var (
	// inCommand is a command in a sentence, up to the password that it gets. Command reads the others: here, nothing says where
	// a command begins.
	inCommand = regexp.MustCompile(`(?:^|[^\w.-])(?:sshpass[ \t]+(?:-[A-Za-z]+[ \t]+){0,3}?-p[ \t]*|mysql(?:dump|admin)?[ \t]+` + fewWords + `-p|redis-cli[ \t]+` + fewWords +
		`-a[ \t]+|(?:docker|podman)[ \t]+login[ \t]+` + fewWords + `-p[ \t]+|curl[ \t]+` + fewWords + `(?:-[A-Za-z]*u|--user)[ \t=]*["']?[^\s:"']+:)["']?`)
	// inSQL is the same for a user of a database. As in "a pod is identified by 'app=api'", it can also be a sentence.
	inSQL = regexp.MustCompile(`(?:\bIDENTIFIED|\b(?i:user|role)[ \t]+\S+[ \t]+(?i:identified))(?i:[ \t]+with[ \t]+\S+)?[ \t]+(?i:by|as)[ \t]+(?:(?i:password)[ \t]+)?["']?`)
)

// fewWords are those between a program and its option. An Item looks at no more, see lastOf.
const fewWords = `(?:[^\s;|&]+[ \t]+){0,12}?`

// commands hides the passwords behind what such a pattern finds.
func commands(text string, before *regexp.Regexp) string {
	var clean strings.Builder
	from := 0
	for at := 0; at < len(text); {
		found := before.FindStringIndex(text[at:])
		if found == nil {
			break
		}
		option := text[at+found[0] : at+found[1]]
		at += found[1]
		is := text[at:min(len(text), at+maxSaid)]
		if i := strings.IndexAny(is, wordEnds+"'"); i >= 0 {
			is = is[:i]
		}
		if is == "" || noSaid.MatchString(is) || !strings.HasSuffix(option, ":") && isState.MatchString(is) ||
			strings.HasSuffix(option, "-p") && longP.MatchString("-p"+is) {
			continue
		}
		if shown, end := hiddenValue(text, at); end > at {
			clean.WriteString(text[from:at] + shown)
			from, at = end, end
		}
	}
	return clean.String() + text[from:]
}
