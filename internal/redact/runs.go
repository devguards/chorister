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
	"strconv"
	"strings"
)

// What runs is evidence, also if a word like password is next to it. So what is here knows where the value of a secret
// ends if nothing else says so, and reads SQL piece by piece: nothing in one of them can hide another one.

// The signs for a piece of SQL that is looked at on its own. They are for private use.
const (
	pieceBegins   = "\ue000"
	commentBegins = "\ue002"
	pieceEnds     = "\ue001"
	// pieceLine stands for each new line in it, which matters to what looks for the end of a value.
	pieceLine = "\ue003"
)

var (
	privateUse = strings.NewReplacer(pieceBegins, "\ufffd", commentBegins, "\ufffd", pieceLine, "\ufffd", pieceEnds, "\ufffd")
	onePiece   = regexp.MustCompile(pieceBegins + `\d+` + pieceLine + `*` + pieceEnds + `| ` + commentBegins + `\d+` + pieceLine + `*` + pieceEnds + ` `)
	// justName is a piece with nothing in it that goes on after it. It stays where it is, because it says what the next one is.
	justName = regexp.MustCompile(`^[\w.-]*$`)
	// goesOnInside is the rest of a text in quotation marks behind \' if that isn't its end, as in MySQL.
	goesOnInside = regexp.MustCompile(`^[^\s;()/*'-]*'`)

	// call is the name of a function that is called.
	call = regexp.MustCompile(`^[A-Za-z_][\w.]{2,60}\(`)
	// runs is what follows a sign if it is no part of a password: a call or the next setting. A comment, which
	// stands for a blank in SQL, isn't either.
	runs = regexp.MustCompile(`^\W+[A-Za-z_]{3}[\w.]*\(|^['"]?[;,&][\w.-]+[=:]`)
	// nextWord is the first word of what comes then, if there is more.
	nextWord = regexp.MustCompile(`^(?:'|;|'?\)*;|'?\|\||'?&&)[A-Za-z_]{3,}$`)
)

// maxSQL is how deep SQL can stand in the texts of SQL.
const maxSQL = 4

// sqlText returns SQL without secrets. What is in its comments and in its quotation marks can't hide what is outside.
func sqlText(text string, depth int) string {
	text = privateUse.Replace(text)
	var masked strings.Builder
	var pieces []string
	never, tries := lost{}, 0
	for at := 0; at < len(text); {
		begin, end := sqlPiece(text, at, never, &tries)
		if end < 0 {
			masked.WriteByte(text[at])
			at++
			continue
		}
		mark := begin - at
		inside := text[begin:end]
		sign := func() string {
			return strconv.Itoa(len(pieces)) + strings.Repeat(pieceLine, strings.Count(inside, "\n")) + pieceEnds
		}
		switch {
		case strings.HasPrefix(text[at:], "--"): // An option in a text for a shell looks like this too.
			mark = 0
			masked.WriteString(" " + commentBegins + sign() + " ")
			pieces = append(pieces, closed(Settings(text[at:end])))
		case text[at] == '/':
			masked.WriteString(" " + commentBegins + sign() + " ")
			clean := Settings
			if strings.HasPrefix(inside, "!") { // MySQL runs it.
				clean = fieldText
			}
			pieces = append(pieces, "/*"+closed(clean(inside))+"*/")
		case justName.MatchString(inside):
			masked.WriteString(text[at : end+mark])
		default:
			twice := text[at:begin]
			if mark > 1 || !strings.Contains(inside, twice+twice) {
				twice = ""
			}
			clean := strings.ReplaceAll(inside, twice+twice, twice)
			switch {
			case isJSON(clean):
				clean = inField(place{}, clean)
			case depth < maxSQL:
				clean = sqlText(clean, depth+1)
			default:
				clean = fieldText(clean)
			}
			if clean = closed(clean); twice != "" {
				clean = strings.ReplaceAll(clean, twice, twice+twice)
			}
			masked.WriteString(text[at:begin] + pieceBegins + sign() + text[end:end+mark])
			pieces = append(pieces, clean)
		}
		at = end + mark
	}
	clean := fieldText(masked.String())
	if len(pieces) == 0 {
		return clean
	}
	return onePiece.ReplaceAllStringFunc(clean, func(is string) string {
		i, _ := strconv.Atoi(strings.Trim(is, " "+pieceLine+pieceBegins+commentBegins+pieceEnds))
		return pieces[i]
	})
}

// closed is Item for a piece of SQL, behind which no blank has to come. The parameters of an address would go on there.
func closed(piece string) string {
	piece = item(piece, whatFollowsInCode)
	if i := strings.LastIndex(piece, "://"); i >= 0 && strings.ContainsAny(piece[i:], "?#@") && !strings.ContainsAny(piece[i:], " \t\r\n\"") {
		return piece + `"`
	}
	return piece
}

// sqlPiece returns where the inside of a comment or of a text in quotation marks begins and ends that begins at at. end is
// -1 if there is none. never and tries are for signs that nothing ends, so that nobody looks for that again and again.
func sqlPiece(text string, at int, never lost, tries *int) (begin, end int) {
	rest := text[at:]
	inWord := at > 0 && isWordByte(text[at-1])
	switch {
	case strings.HasPrefix(rest, "--"):
		if end := strings.IndexByte(rest, '\n'); end >= 0 {
			return at + 2, at + end
		}
		return at + 2, len(text)
	case strings.HasPrefix(rest, "/*") && !never['/']:
		if end := commentEnd(text, at); end >= 0 {
			return at + 2, end
		}
		never['/'] = true
	case (rest[0] == '\'' || rest[0] == '"') && !never[rest[0]]:
		mark := rest[0]
		escapes := mark == '\'' && inWord && text[at-1]|0x20 == 'e' && (at < 2 || !isWordByte(text[at-2]))
		for i := at + 1; i < len(text); i++ {
			switch {
			case text[i] == '\\' && mark == '\'' && i+1 < len(text) && (escapes || text[i+1] == mark && goesOnInside.MatchString(text[i+2:])):
				i++
			case text[i] != mark:
			case i+1 < len(text) && text[i+1] == mark:
				i++ // '' stands for one of them
			default:
				return at + 1, i
			}
		}
		never[mark] = true
	case rest[0] == '$' && !inWord && *tries < maxTries:
		if tag := dollarTag.FindString(rest); tag != "" {
			if end := strings.Index(rest[len(tag):], tag); end >= 0 {
				return at + len(tag), at + len(tag) + end
			}
			*tries++
		}
	}
	return 0, -1
}

// commentEnd returns where the comment ends that begins at at, or -1. PostgreSQL has comments in comments.
func commentEnd(text string, at int) int {
	open := 0
	for i := at; i+1 < len(text); i++ {
		switch text[i : i+2] {
		case "/*":
			open++
			i++
		case "*/":
			i++
			if open--; open == 0 {
				return i - 1
			}
		}
	}
	return -1
}

// hasLines says whether a value has several lines.
func hasLines(value string) bool { return strings.ContainsAny(value, "\n"+pieceLine) }

func isWordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z' || c >= 0x80
}

// hiddenValue returns what stands for the value of a secret that begins at at, and where it ends. A password can have
// nearly every sign in it, so it goes up to the next blank, unless what follows a sign can't be a part of one.
func hiddenValue(text string, at int) (shown string, end int) {
	is := text[at:]
	if strings.HasPrefix(is, Hidden) && (len(is) == len(Hidden) || strings.IndexByte(wordEnds+valueEnds, is[len(Hidden)]) >= 0) {
		return Hidden, at + len(Hidden)
	}
	if gets := whatItGets(text, at); gets > at {
		if strings.IndexByte(")\"\\", text[gets]) >= 0 {
			return text[at:gets], gets
		}
		of, end := hiddenValue(text, gets)
		if i := strings.IndexByte(text[gets:end], ')'); i > 0 {
			end = gets + i
		}
		return text[at:gets] + of, end
	}
	from, quote := at, false
	if strings.HasPrefix(is, "'") {
		i := strings.IndexAny(is[1:], "'"+pieceLine+wordEnds)
		switch {
		case i >= 0 && strings.HasPrefix(is[1+i:], pieceLine):
			return "", at // see inFront
		case i >= 0 && is[1+i] == '\'':
			if from, quote = at+1+i, true; is[1:1+i] == Hidden {
				return is[:from+1-at], from + 1
			}
		}
	}
	end = codeBehind(text, from, wordEnds, valueEnds)
	if quote && end <= from+1 { // the closing one
		end = from + 1
	}
	return Hidden, end
}

// wordEnds are the signs at which a password in the middle of a text ends.
const wordEnds = " \t\r\n\f\"\\"

// whatItGets returns where the inside of the parentheses begins if there is a call at at, or at. Which function it is matters,
// and only what it gets can be a secret.
func whatItGets(text string, at int) int {
	near := text[at:min(len(text), at+maxLine)]
	name := call.FindString(near)
	if line, _, _ := strings.Cut(near, "\n"); name == "" || !strings.Contains(line, ")") {
		return at
	}
	return at + len(name)
}

// maxLine is how much of a line whatItGets looks at.
const maxLine = 400

// codeBehind returns where the first of signs is, not before from, that has something behind it that runs, or else the
// first of until.
func codeBehind(text string, from int, until, signs string) int {
	for i := from; i < len(text); i++ {
		if strings.IndexByte(until, text[i]) >= 0 {
			return i
		}
		if strings.IndexByte(signs, text[i]) < 0 {
			continue
		}
		after := text[i:min(len(text), i+maxLine)]
		end := strings.IndexAny(after, until)
		if end >= 0 {
			after = after[:end]
		}
		switch near := after[:min(len(after), maxBefore)]; {
		case runs.MatchString(near), strings.Contains(after, "/*"), strings.Contains(after, "*/"):
			return i
		case end == len(near) && nextWord.MatchString(near):
			return i
		case text[i] == '\'' && (len(after) == 1 || strings.IndexByte(";,)&|]}", after[1]) >= 0):
			return i
		}
	}
	return len(text)
}

// addresses hides the secrets in all addresses. Only what is a part of one is looked at: SQL needs no blank behind 'https://a?b'.
func addresses(text string) string {
	return address.ReplaceAllStringFunc(text, func(url string) string {
		var clean strings.Builder
		for {
			found := scheme.FindStringIndex(url)
			if found == nil {
				return clean.String() + url
			}
			end := codeBehind(url, found[1], "", "';)]}|$`")
			if at := strings.IndexByte(url[found[1]:end], '?'); at >= 0 {
				at += found[1]
				if comment := strings.Index(url[at:end], "*/"); comment >= 0 {
					end = at + comment
				}
			}
			clean.WriteString(url[:found[0]] + cleanAddress(url[found[0]:end]))
			url = url[end:]
		}
	})
}

// valueEnds are the signs at which a value can end.
const valueEnds = "';,)]}*/$|&`:."
