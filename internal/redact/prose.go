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

var (
	// saidSecret is what can stand between the name of a secret and the secret in a sentence.
	saidSecret = regexp.MustCompile(`(?i)([\w./-]*?)(passwor[dt]|passwd|passphrase|kennwort|client[ _-]?secret|secret|token|api[ _-]?key|access[ _-]?key|credentials?)` +
		`(\\?["']?[ \t]*:[ \t]*(?:(?:invalid|unsupported|duplicate) value:[ \t]+)?|[ \t]+(?:is|was|ist)[ \t]+(?:now[ \t]+)?|[ \t]+)`)
	// isSaid is a name that is nothing but such a word. The kind of a Secret is none that somebody chose.
	isSaid = regexp.MustCompile(`^(?:(?i:passwor[dt]|passwd|passphrase|kennwort|token|api[ _-]?key|access[ _-]?key|credentials?)|secret)$`)
	// nextSaid is such a name where the secret could be. What it says comes after it.
	nextSaid = regexp.MustCompile(`^(?i:passwor[dt]|passwd|passphrase|kennwort|secret|token|credentials?)\\?["']?:`)
	saysIs   = regexp.MustCompile(`(?i)[ \t]+(?:is|was|ist)(?:[ \t]+now)?[ \t]*$`)

	// ofObject is one of an object of Kubernetes, as in secret: main-credentials. A word with a number inside is none.
	ofObject = regexp.MustCompile(`^(?:[a-z]+\d{0,3}|\d{1,3})(?:[-./]+(?:[a-z]+\d{0,3}|\d{1,3}))*$`)
	// noWord is what has letters and digits and is no password: a time, how long or how much, a version, a file or a host.
	noWord = regexp.MustCompile(`(?i)^(?:\d{4}-\d\d-\d\d.*|(?:\d+(?:\.\d+)?[a-z]{1,3})+|v?\d+(?:\.\d+)+[\w.-]*|v\d+(?:(?:alpha|beta)\d+)?|[\w-]+(?:\.[\w-]+)*\.[a-z]{2,6}|` +
		`[\w.+-]+@[\w-]+(?:\.[\w-]+)+|(?:sha|md|hs|rs|es|aes|rsa|argon|pbkdf|base|utf|x|pkcs|oauth|scram-sha|k)-?\d+[a-z]{0,2}|[ei]pv?\d)$`)
	hasLetter = regexp.MustCompile(`[A-Za-z]`)
	// hasSign is a word with a sign in it that no word of a language has.
	hasSign  = regexp.MustCompile(`^[^\s=]*[A-Za-z0-9][^\s=]*[!#$%^*+~@?]+[^\s=]*[A-Za-z0-9!][^\s=]*$|^[A-Za-z0-9+/]{8,}={1,2}$`)
	isNumber = regexp.MustCompile(`^\d{4,}$`) // also a PIN
	noSaid   = regexp.MustCompile(`^(?:\.{0,2}/|~/|-|\$[({A-Za-z_]|[{<([%*])|://`)
	// endsPhrase is what follows a word with which something ends. After others the sentence goes on.
	endsPhrase = regexp.MustCompile(`^(?:["'\\)\]},;.!?]*(?:$|\s*[\r\n]|[ \t]+[(\x{2013}\x{2014}-]|[ \t]+(?:and|but|or|for)\b|[ \t]+[\w.-]+[:=])|["'\\)\]}]*[,;.])`)
	// isState are words that say how it is with a secret, not what it is. Many more end in -ed or -ing.
	isState = regexp.MustCompile(`(?i)^(?:\w+(?:ed|ing)|not|no|none|null|nil|unset|empty|blank|missing|absent|gone|lost|set|reset|unknown|known|new|old|other|another|same|equal|different|here|there|away|back|hidden|secret|` +
		`written|rewritten|overwritten|taken|given|kept|made|put|sent|read|found|left|held|shown|seen|broken|stolen|forgotten|chosen|bad|good|ok|okay|wrong|right|correct|incorrect|valid|invalid|weak|strong|short|long|` +
		`too|safe|unsafe|ready|unready|optional|mandatory|necessary|due|over|out|off|on|in|up|down|yes|true|false|unavailable|available|unreadable|unusable|unauthorized|unauthenticated|forbidden|denied|conflict|timeout|` +
		`eof|error|failure|success|plain|plaintext|only|also|still|never|always|already|now|today|later|once|twice|string|text|number|string|random|theirs|mine|yours|ours|his|hers|its|it|this|that|these|those|the|a|an|` +
		`what|who|where|when|how|why|by|from|of|at|to|as|with|without|if|and|or|but|for|than|hidden|public|private|unique|temporary|permanent|internal|external)$`)
)

// maxSaid is how long a word can be that prose looks at. Whoever writes the name of a secret many times without a blank
// keeps nobody busy.
const maxSaid = 120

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
			found[i] += at
		}
		at = found[1]
		said := saying{before: text[found[2]:found[3]], name: text[found[4]:found[5]], sign: strings.TrimLeft(text[found[6]:found[7]], " \t\\\"'")}
		if start, end := said.value(text, at); end > start {
			clean.WriteString(text[from:start] + Hidden)
			from, at = end, end
		}
	}
	return clean.String() + text[from:]
}

// saying is the name of a secret in a sentence, what stands right before it, and the sign or the word behind it.
type saying struct{ before, name, sign string }

// value returns where the secret in the text behind the name begins and ends, or nothing.
func (s saying) value(text string, at int) (start, end int) {
	near := text[at:min(len(text), at+maxSaid)]
	// What stands in quotation marks: password 'x', the password is \"x\".
	if mark := near[:len(near)-len(strings.TrimLeft(near, `\`))]; len(near) > len(mark) && strings.IndexByte(`"'`, near[len(mark)]) >= 0 {
		mark += near[len(mark) : len(mark)+1]
		is, _, closed := strings.Cut(near[len(mark):], mark)
		if closed && !strings.ContainsAny(is, wordEnds+pieceLine+"'") && codeBehind(is, 0, "", valueEnds) == len(is) && s.isSecret(is, "", true) {
			return at + len(mark), at + len(mark) + len(is)
		}
		return at, at
	}
	is := near
	if i := strings.IndexAny(near, wordEnds+pieceLine+pieceBegins+pieceEnds); i >= 0 {
		is = near[:i]
	}
	if is == "" || noSaid.MatchString(is) || nextSaid.MatchString(is) {
		return at, at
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
	if !hasLetter.MatchString(is) && !isNumber.MatchString(is) || strings.HasPrefix(is, Hidden) || noSaid.MatchString(is) || strings.HasPrefix(rest, "(") {
		return false
	}
	low := lower(s.name)
	refers := low == "secret" || strings.HasPrefix(low, "credential") // They have names of their own.
	switch {
	case s.sign == "" && (s.before != "" || refers), s.isPartOfName() && !strings.HasPrefix(s.sign, ":"): // Secret main-credentials was deleted
		return false
	case isNumber.MatchString(is) && (s.before != "" || s.sign == ":"): // a port: shop/token:8080
		return false
	case refers && ofObject.MatchString(is), noWord.MatchString(is), ways[lower(is)]:
		return false
	case isMadeUp(is) && (s.sign != "" || len(is) > 3 && (low != "token" || !strings.Contains(is, "-") || !ofObject.MatchString(is))):
		return true
	case s.sign == "" || s.isPartOfName():
		return quoted && s.sign == "" && !refers && low != "token" && len(is) > 3
	case isState.MatchString(is), strings.HasPrefix(rest, ":"): // password: open: no such file
		return false
	}
	return quoted || endsPhrase.MatchString(rest)
}

// isPartOfName says whether the word is only the end of a name, as in main-password: is there.
func (s saying) isPartOfName() bool {
	return strings.HasSuffix(s.before, "-") && s.before == strings.ToLower(s.before) || strings.HasSuffix(s.before, "/")
}

// isMadeUp says whether nobody finds the word in a dictionary.
func isMadeUp(is string) bool {
	return isNumber.MatchString(is) || hasLetter.MatchString(is) && strings.ContainsAny(is, "0123456789") || hasSign.MatchString(is)
}
