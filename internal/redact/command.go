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

// Commands and arguments are on record because they are what ran, and people write passwords into them in many ways.
// So this reads them like the program does that gets them: word by word, and a text for a shell like a shell. What may
// be a secret is hidden up to the end of its word, never the words after it: else X_TOKEN=1 would hide the program that
// comes next. If it isn't clear whether a word is a secret, it goes. docs/evidence.md says what this can't recognise.

// maxDepth is how many scripts in scripts are read. What is deeper counts as one word.
const maxDepth = 8

var (
	// secretArgument is secretName for a command, where the rest stays readable if one word too many goes.
	secretArgument = regexp.MustCompile(secretName.String() + `|pass\d*$|keys?\d*$|auth$|creds?$|jwt|(?:^|[_.-])ps?w$|otp$|psk$|community$|(?:^|[_.-])pin$|(?-i:[a-z]Pin$)`)
	// nameOf is a name and what stands between it and its value.
	nameOf = regexp.MustCompile(`([\w.-]+)["'\]\\)]*[ \t]*(?:[+?:]?=[=>]?|:)["' \t]*`)
	// lastNamed is a name at the end of a word, whose value is the next one.
	lastNamed = regexp.MustCompile(`([\w.-]+)["'\]\\)]*$`)
	between   = regexp.MustCompile(`^(?:[+?:]?=[=>]?|:)$`)
	// A switch such as SKIP_AUTH=true is no secret, and matters. Neither is the path of a file.
	isSwitch = regexp.MustCompile(`^(?i:true|false)(?:$|[\s,;&"'})\]])`)
	// isHidden is a value that cleanAddress has hidden.
	isHidden   = regexp.MustCompile("^\\*\\*\\*(?:$|[\\s,;&#\"')}\\]*/$|`])")
	namesAFile = regexp.MustCompile(`(?i)(?:file|path|dir)$`)

	// name:secret@ without a scheme, as in the address of a database for a program in Go.
	loginAt = regexp.MustCompile(`[^\s"'=,/@:]+:[^\s"'/][^\s"']*@`)
	// A login with a space in it, which isn't a valid address.
	loginWithSpace = regexp.MustCompile(`(://)[^/?#\s@:]*:[^/@]*@`)
	knownToken     = regexp.MustCompile(`\b(?:[sr]k_(?:live|test)_|sk-|npm_|dckr_pat_|AIza|hvs\.|SG\.|AGE-SECRET-KEY-)[\w.-]{10,}`)

	option       = regexp.MustCompile(`^--?[A-Za-z][\w.-]*$`)
	looksLikeOne = regexp.MustCompile(`^--?$|^--[A-Za-z]|^-.$`)
	loginOption  = regexp.MustCompile(`^(?:-[A-Za-z]*[uU]|--[\w.-]*user(?:name)?|--cert)$`)
	headerOption = regexp.MustCompile(`^(?:-[A-Za-z]*H|--?[\w.-]*header)$`)
	headerName   = regexp.MustCompile(`^[\w-]+$`)
	// These headers say what a request does.
	plainHeader = regexp.MustCompile(`(?i)^(?:content-type|content-length|accept(?:-[a-z]+)?|host|user-agent|cache-control|connection|origin)$`)
	// longP are options that begin with -p and are no password behind it.
	longP = regexp.MustCompile(`^-(?:pass|passwd|password|passphrase|private|port|path|profile|print0?|prune|perm|pid|plugin|prefix|project|param|proto|protocol|policy|prod|pod|provider|peer|proxy|publish|process|period|parallel|page|platform|package|priority)(?:s|file)?(?:[-_.=].*)?$`)

	scriptOption = regexp.MustCompile(`^(?:-c|--?(?:command|eval|execute|exec|split-string))$`)
	shellOptions = regexp.MustCompile(`^(?:--?[\w-]*|\+[A-Za-z]+)$`)
	// noProgramMode is an option of chmod, or a mode with which nobody can run the file: 600, go-rwx or u=rw,go=. With any
	// other, also one that nobody can read here such as $MODE, what is in the file is shown.
	noProgramMode = regexp.MustCompile(`^(?:-[A-Za-z]+|--(?:changes|quiet|silent|verbose|recursive|preserve-root|no-preserve-root)|0*(?:[0-7][0246]{3}|[0246]{1,3})|` +
		`[ugoa]*(?:-[rwxXst]*|[+=][rwst]*)+(?:,[ugoa]*(?:-[rwxXst]*|[+=][rwst]*)+)*)$`)
	shellOption = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`)

	// readsSecret is a word of a program that reads a password from what is piped to it.
	readsSecret  = regexp.MustCompile(`(?i)^-.*(?:pass|secret|token|key).*(?:stdin|fd)|^--with-token$|^(?:\S*/)?(?:ch)?g?passwd$|^stdin$`)
	shortOptions = regexp.MustCompile(`^-[A-Za-z]+$`)
	readsScript  = regexp.MustCompile(`^-[A-Za-z]*s[A-Za-z]*$`) // of a shell
	caseWord     = regexp.MustCompile(`^case[ \t\n]`)
	esacWord     = regexp.MustCompile(`^esac(?:$|[ \t\n;&|)])`)
	afterKeyword = regexp.MustCompile(`(?:^|[\s;&|(){])(?:then|do|else|elif|if|while|until|in|!)$`)
	sudoReads    = regexp.MustCompile(`^(?:-[A-Za-z]*S[A-Za-z]*|--stdin)$`)
	secretFile   = regexp.MustCompile(`(?i)(?:pass|secret|token|cred|netrc|key)[^/]*$`)
)

// flags are the letters after which a program gets a secret. Without any it is p, unless the program is here.
var flags = programs(map[string]string{
	"p": "mysql mysqldump mysqladmin mysqlimport mysqlcheck mysqlshow mysqlpump mysqlsh mariadb mariadb-dump mariadb-admin mariadb-import mariadb-check " +
		"mongo mongosh mongodump mongorestore mongoexport mongoimport mongostat sshpass 7z 7za login",
	"a":   "redis-cli valkey-cli keydb-cli redis-benchmark valkey-benchmark",
	"w":   "ldapsearch ldapadd ldapmodify ldapdelete ldapwhoami ldapcompare",
	"was": "ldappasswd",
	"P":   "sqlcmd bcp mosquitto_pub mosquitto_sub mosquitto_rr zip unzip", //nolint:misspell // that is its name
	"NP":  "ssh-keygen",
	"cAX": "snmpget snmpwalk snmpset snmpbulkwalk",
	"b":   "curl",
	"": "bash sh ash dash zsh ksh mkdir rmdir cp mv install tar ssh sshd scp sftp psql pg_dump pg_dumpall pg_restore pg_isready pg_basebackup createdb dropdb vacuumdb postgres " +
		"redis-server valkey-server nats-server docker podman nerdctl crictl ctr ps top lsof netstat ss nc ncat netcat nmap iptables ip6tables nsenter unshare strace gdb perf taskset " +
		"renice ionice chrt prlimit time command type trap set export declare test make patch sudo su doas python python3 perl ruby node java nginx kubectl oc helm wget openssl " +
		"env nohup stdbuf watch xargs parallel npx bunx npm pnpm yarn nix-shell awk gawk mawk nawk",
})

// languages are programs that get a text to run after these letters. A shell gets it after any that has a c in it.
var languages = programs(map[string]string{
	"c": "bash sh ash dash zsh ksh python python3 psql", "e": "ruby lua mysql mariadb", "eE": "perl", "ep": "node nodejs bun", "r": "php", "S": "env",
	"": "mongosh mongo eval trap ssh watch parallel awk gawk mawk nawk",
})

// readsData are those of languages for which what is piped to them is no text to run.
var readsData = programs(map[string]string{"": "env parallel awk gawk mawk nawk"})

func programs(by map[string]string) map[string]string {
	all := map[string]string{}
	for letters, names := range by {
		for name := range strings.FieldsSeq(names) {
			all[name] = letters
		}
	}
	return all
}

func isShell(name string) bool {
	return slices.Contains([]string{"bash", "sh", "ash", "dash", "zsh", "ksh"}, name)
}

// Command returns a command or its arguments without what looks like a secret. before is the command that stands
// before arguments: it says what they mean.
func Command(before, value any) any {
	switch v := value.(type) {
	case string:
		return script(v, 0, false)
	case []any:
		first := texts(before)
		clean := listWords(append(first, texts(v)...), 0)[len(first):]
		all := make([]any, len(v))
		for i := range v {
			if _, ok := v[i].(string); ok {
				all[i] = clean[i]
			} else {
				all[i] = Secrets(v[i])
			}
		}
		return all
	}
	return Secrets(value)
}

func texts(value any) []string {
	switch v := value.(type) {
	case string:
		return strings.Fields(v)
	case []any:
		all := make([]string, len(v))
		for i := range v {
			all[i], _ = v[i].(string)
		}
		return all
	}
	return nil
}

// listWords returns the words of one command without secrets.
func listWords(all []string, depth int) []string {
	clean := make([]string, len(all))
	r := reader{depth: depth, letters: "p"}
	for i, is := range all {
		how := r.next
		r.next = nil
		if how != nil && between.MatchString(is) { // PASSWORD = x
			clean[i], r.next = is, how
			continue
		}
		if how != nil && !looksLikeOne.MatchString(is) {
			clean[i] = how(is)
			if isSwitch.MatchString(is) {
				clean[i] = is
			}
			continue
		}
		isOption := strings.HasPrefix(is, "-")
		if r.isScript {
			isOption = shellOptions.MatchString(is)
		}
		switch {
		case isOption:
			clean[i] = r.option(is)
		case r.isScript:
			clean[i], r.isScript = r.inside(is), false
		default:
			before := ""
			if i > 0 {
				before = all[i-1]
			}
			clean[i] = r.plainWord(before, is)
		}
	}
	hideInPlaces(all, clean)
	return clean
}

// reader knows what the words of a command so far say about the next one.
type reader struct {
	depth int
	next  func(string) string // for the next word, if the one before it says what it is
	// letters are those of flags, and runs those of languages, of the last program with a name in there.
	letters, runs                     string
	known, openssl, isLanguage, shell bool
	isSQL                             bool
	sets, identified                  bool // after set, and after IDENTIFIED in SQL
	isScript                          bool // the next word that is no option is a script
}

func hide(string) string { return Hidden }

func (r *reader) inside(text string) string {
	if r.isSQL && !strings.Contains(text, `\`) { // That begins a command of the program, such as \! for a shell.
		return Text(sqlText(text, 0))
	}
	return script(text, r.depth+1, false)
}

// afterPassword knows SET PASSWORD FOR name = 'x'.
func (r *reader) afterPassword(is string) string {
	if !strings.EqualFold(is, "for") {
		return Hidden
	}
	r.next = func(user string) string {
		r.next = hide
		return word(user)
	}
	return is
}

// plainWord returns a word that is no option. before is the one before it.
func (r *reader) plainWord(before, is string) string {
	program := path.Base(is)
	if its, ok := flags[program]; ok {
		r.letters, r.known, r.openssl = its, true, program == "openssl"
	}
	if its, ok := languages[program]; ok {
		r.runs, r.isLanguage, r.shell = its, true, isShell(program)
		r.isSQL = slices.Contains([]string{"psql", "mysql", "mariadb"}, program)
	}
	switch lower := strings.ToLower(is); {
	case lower == "password":
		r.next = r.afterPassword
	case r.identified && (lower == "by" || lower == "as"): // SQL
		r.next = hide
	case lower == "identified":
		r.identified = true
	case lower == "set", lower == "setenv":
		r.sets = true
	case r.sets && soundsSecret(is) && !strings.Contains(is, "="):
		r.next = hide
	case between.MatchString(is) && endsWithSecret(before), strings.HasSuffix(is, ":") && endsWithSecret(strings.TrimSuffix(is, ":")):
		r.next = hide
	case r.isLanguage && r.runs == "" && strings.ContainsAny(is, " \t\n"):
		return r.inside(is)
	}
	clean := word(is)
	if clean == is && !isJSON(is) && strings.ContainsAny(is, " \t\n") {
		return r.inside(is) // It can be a whole command, and what it is given to is the program of the image.
	}
	return clean
}

// option returns an option, and says what the next word is.
func (r *reader) option(is string) string {
	if isLetter(is, r.letters) && len(is) > 2 && (r.known || !longP.MatchString(is)) { // -pPASSWORD
		if !r.known && soundsSecret(is) {
			r.next = hide // It could also be -pgToken x.
		}
		return is[:2] + Hidden
	}
	if r.isLanguage && len(is) > 2 && isLetter(is, r.runs) && strings.ContainsAny(is, " \t\n;") { // env -S'A=1 run'
		return is[:2] + r.inside(is[2:])
	}
	if name, value, found := strings.Cut(is, "="); found {
		switch {
		case loginOption.MatchString(name):
			return name + "=" + login(value)
		case headerOption.MatchString(name):
			return name + "=" + header(value)
		case scriptOption.MatchString(name):
			return name + "=" + r.inside(value)
		case name == literalOption:
			return name + "=" + literal(value)
		}
	}
	if len(is) > 2 && strings.Contains(is, ":") {
		switch is[:2] {
		case "-u", "-U":
			return is[:2] + login(is[2:])
		case "-H":
			return is[:2] + header(is[2:])
		}
	}
	r.next = r.after(is)
	return word(is)
}

const literalOption = "--from-literal" // of kubectl create secret

func literal(is string) string {
	name, _, _ := strings.Cut(is, "=")
	return name + "=" + Hidden
}

// after returns what to do with the word after an option.
func (r *reader) after(is string) func(string) string {
	switch {
	case len(is) == 2 && isLetter(is, r.letters), r.openssl && is == "-k":
		return hide
	case r.shell && shellOption.MatchString(is), scriptOption.MatchString(is), r.isLanguage && endsWithLetter(is, r.runs):
		r.isScript = true
	case r.isScript && is == "-o":
		return word // of a shell: -o pipefail
	case is == literalOption:
		return literal
	case loginOption.MatchString(is), is == "-E" && r.letters == "b":
		return login
	case headerOption.MatchString(is):
		return header
	case !option.MatchString(is) || !soundsSecret(is) || strings.HasSuffix(is, "-stdin"):
	case namesAFile.MatchString(is):
		return func(is string) string {
			if isPath(is) {
				return word(is)
			}
			return Hidden
		}
	default:
		return func(value string) string {
			if saysHow(is, value) {
				return word(value)
			}
			return Hidden
		}
	}
	return nil
}

func isLetter(is, letters string) bool {
	return len(is) > 1 && is[0] == '-' && strings.IndexByte(letters, is[1]) >= 0
}

// endsWithLetter says whether the last of some flags in one word is one of letters: python3 -uc, perl -we.
func endsWithLetter(is, letters string) bool {
	return shortOptions.MatchString(is) && strings.IndexByte(letters, is[len(is)-1]) >= 0
}

func isPath(is string) bool { return strings.HasPrefix(is, "/") || strings.HasPrefix(is, "./") }

func endsWithSecret(is string) bool {
	name := lastNamed.FindStringSubmatch(is)
	return name != nil && soundsSecret(name[1])
}

// login hides the password in name:password.
func login(is string) string {
	at := strings.IndexAny(is, ":%")
	switch {
	case at < 0 || strings.Contains(is, "://"):
		return word(is)
	case at == len(is)-1: // Then the name is a token.
		return Hidden + is[at:]
	}
	return word(is[:at]) + is[at:at+1] + Hidden
}

func header(is string) string {
	name, value, found := strings.Cut(is, ":")
	if !found || strings.TrimSpace(value) == "" || strings.HasPrefix(value, "//") || !headerName.MatchString(name) || plainHeader.MatchString(name) {
		return word(is)
	}
	return name + ": " + Hidden
}

// word returns one word without secrets. What comes after the name of one goes up to the end.
func word(is string) string {
	if isJSON(is) {
		return jsonText(is, &naming{each: func(_ place, text string) string { return word(text) }, secret: soundsSecret})
	}
	is = addresses(loginWithSpace.ReplaceAllString(is, "${1}"+Hidden+"@"))
	// Before the others, because the secret goes on after quotation marks in it, and those after this end there.
	if from := valueOfSecret(is); from >= 0 {
		is = is[:from] + Hidden
	}
	is = hideLogins(is)
	is = knownToken.ReplaceAllString(sql(is), Hidden)
	if from := valueOfSecret(is); from >= 0 {
		is = is[:from] + Hidden
	}
	return plain(is)
}

// valueOfSecret returns where the value of the first secret begins that has a name in front and isn't hidden, or -1.
func valueOfSecret(is string) int {
	for from := 0; ; {
		at := nameOf.FindStringSubmatchIndex(is[from:])
		if at == nil {
			return -1
		}
		name, rest := is[from+at[2]:from+at[3]], is[from+at[1]:]
		from += at[1]
		if soundsSecret(name) && rest != "" && !strings.HasPrefix(rest, "//") && !isHidden.MatchString(rest) &&
			!isSwitch.MatchString(rest) && !saysHow(name, rest) && (!namesAFile.MatchString(name) || !isPath(rest)) {
			return from
		}
	}
}

// hideLogins hides name:secret in name:secret@host.
func hideLogins(is string) string {
	if strings.Contains(is, "@sha256:") { // of an image, see imageLogin
		return is
	}
	var clean strings.Builder
	from := 0
	for _, at := range loginAt.FindAllStringIndex(is, -1) {
		if !strings.HasSuffix(is[:at[0]], "://") {
			clean.WriteString(is[from:at[0]] + Hidden + "@")
			from = at[1]
		}
	}
	return clean.String() + is[from:]
}

// piece is a word of a script, or what stands between two.
type piece struct {
	raw, clean string
	kind       pieceKind
	value      string   // what the shell makes of a word, with a mark for each of inside
	inside     []string // $(...) and `...`
}

type pieceKind int

const (
	isGap pieceKind = iota // spaces and signs such as | and ;
	isWord
	isComment
	isBody // the lines of a heredoc
)

// firstMark stands for the first script in a word, and those after it for the others. They are for private use.
const (
	firstMark = rune(0xF0000)
	maxMarks  = 0xFFFD
)

// nextLine is between two words of a command that goes on in the next line.
const nextLine = "\\\n"

// one command of a script.
type simpleCommand struct {
	words, files, fed, bodies []*piece         // fed is what comes after <<<
	from                      []*simpleCommand // what is piped to it
	group                     []*simpleCommand // what is in the parentheses before it
	// shared says that others in the same parentheses can read what is piped to it, follows that some of them come before
	// it, and isRun that what it writes runs.
	shared, follows, isRun bool
}

// groupsBy are the words that begin what others end.
var groupsBy = map[string]string{"}": "{", "done": "do", "fi": "if", "esac": "case"}

func (c *simpleCommand) first() string {
	if len(c.words) == 0 {
		return ""
	}
	return c.words[0].value
}

// pipedBy returns the commands that write into a pipe after the last of these.
func pipedBy(all []*simpleCommand) []*simpleCommand {
	last := all[len(all)-1]
	begins, ok := groupsBy[last.first()]
	if !ok {
		return append(slices.Clone(last.group), last)
	}
	open := 0
	for i := len(all) - 1; i >= 0; i-- {
		switch all[i].first() {
		case last.first():
			open++
		case begins:
			if open--; open == 0 {
				return all[i:]
			}
		}
	}
	return []*simpleCommand{last}
}

// script returns a text for a shell without secrets. All else in it stays as it is. makesSecret is true if what it
// writes is one: then so is what it passes to echo.
func script(text string, depth int, makesSecret bool) string {
	if depth > maxDepth {
		return word(text)
	}
	pieces := split(text)
	now := &simpleCommand{}
	all := []*simpleCommand{now}
	var waiting []*simpleCommand // for the lines of a heredoc
	redirect := ""
	var open []int               // which command is the first in each of the parentheses
	var piped [][]*simpleCommand // what is piped into each of them
	for i := range pieces {
		one := &pieces[i]
		one.clean = one.raw
		switch one.kind {
		case isWord:
			switch {
			case redirect == "":
				now.words = append(now.words, one)
			case redirect == "<<<":
				now.fed = append(now.fed, one)
			case strings.HasPrefix(redirect, "<<"): // how the heredoc ends
				waiting = append(waiting, now)
			default:
				now.files = append(now.files, one)
			}
			redirect = ""
		case isComment:
			one.clean = Settings(one.raw)
		case isBody:
			if len(waiting) > 0 {
				waiting[0].bodies, waiting = append(waiting[0].bodies, one), waiting[1:]
			}
		case isGap:
			switch sign := strings.TrimSpace(one.raw); {
			case sign == "" && !strings.Contains(one.raw, "\n"), one.raw == nextLine:
			case strings.ContainsAny(sign, "<>"):
				redirect = sign
			default:
				next := &simpleCommand{}
				switch {
				case sign == "|", sign == "|&":
					next.from = pipedBy(all)
				case sign == "(":
					next.from, next.shared = now.from, true // for a subshell
					open, piped = append(open, len(all)), append(piped, now.from)
				case sign == ")" && len(open) > 0:
					next.group = all[open[len(open)-1]:]
					open, piped = open[:len(open)-1], piped[:len(piped)-1]
				case len(open) > 0:
					next.from, next.shared, next.follows = piped[len(piped)-1], true, true
				}
				now, redirect = next, ""
				all = append(all, now)
			}
		}
	}
	ran := map[string]bool{}
	for _, one := range all {
		if file := one.runsFile(); file != "" {
			ran[file] = true
		}
	}
	for _, one := range all {
		one.findRun(ran)
	}
	for _, one := range all {
		one.hide(depth, makesSecret, ran)
	}
	var clean strings.Builder
	stuck := false
	for i := range pieces {
		is := pieces[i].write(depth)
		if pieces[i].kind == isWord {
			ends := item(is, whatFollowsInCode)
			if hidden := i+2 < len(pieces) && pieces[i+1].raw == " " && pieces[i+2].clean == Hidden; !hidden || strings.TrimRight(ends, `"`) != is {
				is = ends // Before what is hidden already, as in --password ***, nothing needs an end.
			}
		}
		// Whatever cleans the whole text later takes *** and what sticks to it for one secret.
		if stuck && is != "" && !strings.ContainsAny(is[:1], " \t\n") {
			clean.WriteByte(' ')
		}
		clean.WriteString(is)
		// It also takes all from an address up to the next @ for a login, unless there is a space in between.
		stuck = strings.HasSuffix(is, Hidden) || pieces[i].kind == isWord && strings.Contains(is, ":")
	}
	return clean.String()
}

// hide leaves the secrets out of a command. ran are the files that the script runs.
func (c *simpleCommand) hide(depth int, makesSecret bool, ran map[string]bool) {
	is := make([]string, len(c.words))
	for i := range is {
		is[i] = c.words[i].value
	}
	for i, clean := range listWords(is, depth) {
		c.words[i].clean = clean
	}
	intoFile := false
	for _, file := range c.files {
		file.clean = word(file.value)
		intoFile = intoFile || secretFile.MatchString(file.value) && !ran[file.value]
		if ran[file.value] {
			c.readAsScript(depth)
		}
	}
	readsCode := len(is) > 0 && isShell(path.Base(is[0])) && slices.ContainsFunc(is, readsScript.MatchString)
	reads := !readsCode && slices.ContainsFunc(is, readsSecret.MatchString) || readsForSudo(is)
	for _, text := range c.fed {
		if text.clean = word(text.value); reads {
			text.clean = Hidden
		}
	}
	runs := c.runs()
	for _, body := range c.bodies {
		switch {
		case runs:
			body.clean = script(body.raw, depth+1, false)
		case reads:
			body.clean = Hidden + "\n"
		default:
			body.clean = Settings(body.raw)
		}
	}
	if makesSecret {
		c.hideWritten()
	}
	if intoFile {
		c.hideEcho()
	}
	switch {
	case reads:
		hidePiped(c.from, 0)
	case runs && (!c.follows || c.readsScript()):
		for _, from := range c.from {
			if !from.runs() {
				from.readAsScript(depth)
			}
		}
	}
	if c.isRun && !runs {
		c.readAsScript(depth)
	}
}

// findRun marks what writes into a pipe that a shell reads: for tee, if the script runs its file, and for a shell that
// stands in parentheses behind a program that reads a password, as in echo x | (passwd; sh).
func (c *simpleCommand) findRun(ran map[string]bool) {
	tee := slices.IndexFunc(c.words, func(one *piece) bool { return path.Base(one.value) == "tee" })
	if tee >= 0 && slices.ContainsFunc(c.words[tee+1:], func(one *piece) bool { return ran[one.value] }) || c.shared && c.readsScript() {
		for _, from := range c.from {
			from.isRun = true
		}
	}
}

// readsScript says whether it is a shell that reads its script from what is piped to it, and not from a file.
func (c *simpleCommand) readsScript() bool {
	return isShell(path.Base(c.first())) && (c.runsFile() == "" || slices.ContainsFunc(c.words, func(one *piece) bool { return readsScript.MatchString(one.value) }))
}

// readAsScript is for a command such as echo or cat if a shell runs what it writes. Then only the secrets in it go.
func (c *simpleCommand) readAsScript(depth int) {
	for _, one := range c.echoed() {
		one.clean = script(one.value, depth+1, false)
	}
	for _, text := range c.fed {
		text.clean = script(text.value, depth+1, false)
	}
	for _, body := range c.bodies {
		body.clean = script(body.raw, depth+1, false)
	}
}

// runsFile returns the file that a command runs or makes a program of, or nothing.
func (c *simpleCommand) runsFile() string {
	program := c.first()
	if !isShell(path.Base(program)) && program != "." && program != "source" && program != "chmod" {
		return program
	}
	runs := program != "chmod"
	for _, one := range c.words[1:] {
		switch {
		case program == "chmod" && !isPath(one.value):
			runs = runs || !noProgramMode.MatchString(one.value)
		case program == "chmod" && !runs:
			return ""
		case !shellOptions.MatchString(one.value):
			return one.value
		}
	}
	return ""
}

// runs says whether what a command reads is for a shell or the like.
func (c *simpleCommand) runs() bool {
	return slices.ContainsFunc(c.words, func(one *piece) bool {
		program := path.Base(one.value)
		_, ok := languages[program]
		_, data := readsData[program]
		return ok && !data
	})
}

// readsForSudo says whether sudo reads a password from what is piped to it: sudo -S.
func readsForSudo(words []string) bool {
	at := slices.IndexFunc(words, func(is string) bool { return path.Base(is) == "sudo" })
	return at >= 0 && slices.ContainsFunc(words[at+1:], func(is string) bool { return sudoReads.MatchString(is) })
}

// hidePiped hides what these commands write into a pipe for a program that reads a secret from it, also what
// comes to them through another pipe: echo x | tee file | chpasswd. What a shell reads there is no secret.
func hidePiped(from []*simpleCommand, depth int) {
	for _, c := range from {
		if slices.ContainsFunc(from, func(other *simpleCommand) bool { return slices.Contains(other.from, c) }) {
			continue // What it writes goes there, as in (echo x | sh) | passwd.
		}
		if c.isRun {
			continue
		}
		c.hideWritten()
		if !c.runs() && depth < maxDepth {
			hidePiped(c.from, depth+1)
		}
	}
}

// hideWritten hides what a command such as echo or cat writes.
func (c *simpleCommand) hideWritten() {
	c.hideEcho()
	if c.runs() {
		return
	}
	for _, text := range c.fed {
		text.clean = Hidden
	}
	for _, body := range c.bodies {
		body.clean = Hidden + "\n"
	}
}

// hideEcho hides what a command such as echo writes.
func (c *simpleCommand) hideEcho() {
	for _, one := range c.echoed() {
		one.clean = Hidden
	}
}

// echoed returns the words that a command such as echo writes.
func (c *simpleCommand) echoed() (words []*piece) {
	echo := slices.IndexFunc(c.words, func(one *piece) bool { return path.Base(one.value) == "echo" || path.Base(one.value) == "printf" })
	if echo < 0 {
		return nil
	}
	for _, one := range c.words[echo+1:] {
		if !looksLikeOne.MatchString(one.value) {
			words = append(words, one)
		}
	}
	return words
}

// write returns the piece for the clean script. A word that nobody had to change stays as it was written.
func (p *piece) write(depth int) string {
	if p.kind != isWord {
		return p.clean
	}
	if p.clean == p.value || p.clean == p.raw {
		var is strings.Builder
		rest := p.raw
		for _, inside := range p.inside {
			before, after, _ := strings.Cut(rest, inside)
			is.WriteString(before + writeInside(inside, depth, false))
			rest = after
		}
		is.WriteString(rest)
		if p.raw == "KEY-----" { // Unquoted, it is a word of its own.
			is.WriteString(`"`)
		}
		return is.String()
	}
	is, shown := p.clean, map[rune]bool{}
	for _, one := range is {
		shown[one] = true
	}
	for i := range p.inside { // What makes the secret is no secret, and it runs.
		if mark := firstMark + rune(i); !shown[mark] {
			is += " " + string(mark)
		}
	}
	if !plainWord.MatchString(is) {
		is = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(is) + `"`
	}
	var clean strings.Builder
	for _, one := range is {
		if i := int(one - firstMark); i >= 0 && i < len(p.inside) {
			clean.WriteString(writeInside(p.inside[i], depth, !shown[one]))
		} else {
			clean.WriteRune(one)
		}
	}
	return clean.String()
}

func writeInside(inside string, depth int, makesSecret bool) string {
	open, end := inside[:1], inside[len(inside)-1:]
	if open == "$" {
		open = "$("
	}
	text := script(inside[len(open):len(inside)-1], depth+1, makesSecret)
	if strings.HasSuffix(text, Hidden) {
		text += " "
	}
	return open + text + end
}

// split returns the pieces of a script. If it isn't one that a shell would take, a quotation mark is a letter.
func split(text string) []piece {
	var all []piece
	var ends []string // of the heredocs that begin in this line
	var never lost
	redirect := ""
	add := func(kind pieceKind, end int) {
		one := piece{raw: text[:end], kind: kind}
		if kind == isWord {
			one.value, one.inside = unquote(one.raw)
			if strings.HasPrefix(redirect, "<<") && redirect != "<<<" {
				ends = append(ends, one.value)
			}
			redirect = ""
		}
		all = append(all, one)
		text = text[end:]
	}
	for text != "" {
		switch c := text[0]; {
		case strings.HasPrefix(text, nextLine):
			add(isGap, len(nextLine))
		case c == '\n':
			add(isGap, 1)
			for _, end := range ends {
				add(isBody, bodyEnd(text, end))
			}
			ends = nil
		case strings.IndexByte(" \t\r", c) >= 0:
			add(isGap, len(text)-len(strings.TrimLeft(text, " \t\r")))
		case c == '#':
			end := strings.IndexByte(text, '\n')
			if end < 0 {
				end = len(text)
			}
			add(isComment, end)
		case strings.IndexByte(signs, c) >= 0:
			sign := operator.FindString(text)
			if strings.ContainsAny(sign, "<>") {
				redirect = sign
			}
			add(isGap, len(sign))
		default:
			add(isWord, wordEnd(text, &never))
		}
	}
	return all
}

const signs = ";&|()<>"

var (
	operator  = regexp.MustCompile(`^(?:<<<|<<-?|<>|<&|>>|>\||>&|&>>?|&&|\|\||\|&|;;?&?|[;&|()<>])`)
	plainWord = regexp.MustCompile(`^[\w@%+=:,./*~^-]+$`)
	// opensList is what a word with ( in it begins with.
	opensList = regexp.MustCompile(`(?i)(?:=|password)$`)
)

// bodyEnd returns where the lines of a heredoc end, before the line that says so.
func bodyEnd(text, end string) int {
	at := 0
	for _, line := range strings.SplitAfter(text, "\n") {
		if strings.TrimRight(strings.TrimLeft(line, "\t"), "\n") == end {
			break
		}
		at += len(line)
	}
	return at
}

// lost says that nothing ends what begins with a quotation mark, so that nobody looks for it again and again.
type lost map[byte]bool

func (l *lost) closing(text string, from int, end byte) int {
	if (*l)[end] {
		return -1
	}
	at := closing(text, from, end)
	if at < 0 {
		if *l == nil {
			*l = lost{}
		}
		(*l)[end] = true
	}
	return at
}

func wordEnd(text string, never *lost) int {
	at := 0
	for at < len(text) {
		c, next, end := text[at], at+1, byte(0)
		switch {
		case c == '(' && at > 0 && opensList.MatchString(text[max(0, at-8):at]):
			end = ')'
		case strings.IndexByte(" \t\r\n"+signs, c) >= 0:
			return at
		case c == '\\':
			at += 2
			continue
		case c == '\'' || c == '"' || c == '`':
			end = c
		case strings.HasPrefix(text[at:], "$'"):
			next, end = at+2, withEscapes
		case strings.HasPrefix(text[at:], "$("):
			next, end = at+2, ')'
		case strings.HasPrefix(text[at:], "${"):
			next, end = at+2, '}'
		}
		if end != 0 {
			if is := never.closing(text, next, end); is >= 0 {
				next = is + 1
			}
		}
		at = next
	}
	return min(at, len(text))
}

// withEscapes is the end of $'...', where \' isn't one.
const withEscapes = 1

// closing returns where the text from there on has the end of what began before it, or -1.
func closing(text string, from int, end byte) int {
	if strings.Contains(text[from:], "case") {
		if at := closingOf(text, from, end, true); at >= 0 {
			return at
		}
	}
	return closingOf(text, from, end, false)
}

// inCase stands for a case in $(...). A ) there is of a pattern, up to esac.
const inCase = 'c'

// maxCases is how much can be open in each other before a case is no longer looked for.
const maxCases = 60

// maxBefore is how much startsCommand looks at, so that a long text takes no longer for each word in it.
const maxBefore = 40

// startsCommand says whether a word after this begins a command.
func startsCommand(before string) bool {
	before = strings.TrimRight(before[max(0, len(before)-maxBefore):], " \t")
	return before == "" || strings.IndexByte(";&|(){\n`", before[len(before)-1]) >= 0 || afterKeyword.MatchString(before)
}

// startsWith says whether a command begins at a place, and with this word.
func startsWith(text string, from, at int, word *regexp.Regexp) bool {
	return word.MatchString(text[at:]) && startsCommand(text[from:at])
}

func startsComment(text string, at int) bool {
	return text[at] == '#' && strings.IndexByte(" \t\n;(|&", text[max(at-1, 0)]) >= 0
}

func inScript(in byte) bool { return in == ')' || in == inCase }

// closingOf is closing. With cases it knows that a pattern of case ends with a ) of its own.
func closingOf(text string, from int, end byte, cases bool) int {
	open := []byte{end}
	for at := from; at < len(text); at++ {
		c, in := text[at], open[len(open)-1]
		switch {
		case in == '\'':
			if c == in {
				open = open[:len(open)-1]
			}
		case c == '\\':
			at++
		case c == in && in != inCase, in == withEscapes && c == '\'':
			open = open[:len(open)-1]
		case in == withEscapes:
		case in != '"' && strings.HasPrefix(text[at:], "$'"):
			open = append(open, withEscapes)
			at++
		case strings.HasPrefix(text[at:], "$("):
			open = append(open, ')')
			at++
		case strings.HasPrefix(text[at:], "${"):
			open = append(open, '}')
			at++
		case c == '`' && !slices.Contains(open[max(0, len(open)-4):], '`'):
			open = append(open, '`')
		case in == '"':
		case c == '"', c == '\'':
			open = append(open, c)
		case cases && in == ')' && startsWith(text, from, at, caseWord):
			open = append(open, inCase)
			at += len("case") - 1
		case in == inCase && startsWith(text, from, at, esacWord):
			open = open[:len(open)-1]
			at += len("esac") - 1
		case c == '(' && inScript(in):
			open = append(open, ')')
		case inScript(in) && startsComment(text, at):
			line := strings.IndexByte(text[at:], '\n')
			if line < 0 {
				return -1
			}
			at += line
		}
		if len(open) == 0 {
			return at
		}
		if cases && len(open) > maxCases { // Or each of many that have no end would be read up to the last one.
			break
		}
	}
	return -1
}

var escapes = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r", `\'`, "'", `\"`, `"`)

// unquote returns what a shell makes of a word, with a mark for each script in it, and these scripts.
func unquote(raw string) (string, []string) {
	if !strings.ContainsAny(raw, "'\"\\`$") {
		return raw, nil
	}
	var is strings.Builder
	var inside []string
	var never lost
	double := false
	for at := 0; at < len(raw); at++ {
		c, next, end := raw[at], at+1, byte(0)
		switch {
		case c == '\\' && next < len(raw):
			if at = next; double && strings.IndexByte("\"\\`$\n", raw[at]) < 0 {
				is.WriteByte(c)
			}
			if raw[at] != '\n' {
				is.WriteByte(raw[at])
			}
			continue
		case c == '"' && (double || never.closing(raw, next, c) >= 0):
			double = !double
			continue
		case c == '\'' && !double:
			if close := never.closing(raw, next, c); close >= 0 {
				is.WriteString(raw[next:close])
				at = close
				continue
			}
		case c == '`':
			end = c
		case strings.HasPrefix(raw[at:], "$("):
			next, end = at+2, ')'
		case !double && strings.HasPrefix(raw[at:], "$'"):
			if close := never.closing(raw, at+2, withEscapes); close >= 0 {
				is.WriteString(escapes.Replace(raw[at+2 : close]))
				at = close
				continue
			}
		}
		if end != 0 && len(inside) < maxMarks {
			if close := never.closing(raw, next, end); close >= 0 {
				is.WriteRune(firstMark + rune(len(inside)))
				inside = append(inside, raw[at:close+1])
				at = close
				continue
			}
		}
		is.WriteByte(c)
	}
	return is.String(), inside
}
