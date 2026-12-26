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
	"maps"
	"regexp"
	"strings"
)

// Hidden stands where a value was.
const Hidden = "***"

// Fields returns a copy of a decoded JSON value without the values of fields that often
// hold a secret, and with Text applied to all others.
func Fields(value any) any {
	switch v := value.(type) {
	case string:
		return Text(v)
	case []any:
		all := make([]any, len(v))
		for i := range v {
			all[i] = Fields(v[i])
		}
		return all
	case map[string]any:
		fields := make(map[string]any, len(v))
		for key, field := range v {
			fields[key] = Fields(field)
			switch key {
			case "command", "args":
				fields[key] = Hidden
			case "value": // {name: DB_PASSWORD, value: ...}, also in HTTP headers
				if v["name"] != nil && field != "" {
					fields[key] = Hidden
				}
			case "from", "to": // in what a promotion changes
				if v["private"] == true && field != "" {
					fields[key] = Hidden
				}
			case "headers": // "X-Token: ..." in a Cilium policy
				fields[key] = headers(fields[key])
			case "l7": // for protocols that Cilium knows nothing about
				fields[key] = hideAll(fields[key], func(string) bool { return true })
			case "annotations":
				fields[key] = hideAll(fields[key], func(name string) bool { return !strings.HasPrefix(name, "chorister.dev/") })
			case "labels":
				fields[key] = hideAll(fields[key], func(name string) bool {
					domain, _, _ := strings.Cut(name, "/")
					return domain != "chorister.dev" && !strings.HasSuffix("."+domain, ".kubernetes.io")
				})
			}
		}
		return fields
	}
	return value
}

// Secrets returns a copy of a decoded JSON value without what looks like a secret. Unlike
// Fields it keeps the rest of commands and variables: it is for people who have to judge them.
func Secrets(value any) any {
	switch v := value.(type) {
	case string:
		return Text(v)
	case []any:
		all := make([]any, len(v))
		for i := range v {
			all[i] = Secrets(v[i])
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
			fields[key] = Secrets(field)
			// A switch such as SKIP_AUTH=true is no secret, and matters.
			if name, _ := v["name"].(string); key == "value" && secretName.MatchString(name) && field != "" && field != "true" && field != "false" {
				fields[key] = Hidden
			}
		}
		return fields
	}
	return value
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

const secretWord = `(?:password|passwd|passphrase|secret|token|api[-_]?key|access[-_]?key|credentials?)`

var (
	// An address ends at a space or a quote. In JSON, a backslash can be before the quote.
	address   = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://(?:[^\s"\\]|\\[^"])+`)
	scheme    = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	separator = regexp.MustCompile(`&|;|#|\\u0026`)
	port      = regexp.MustCompile(`^[^:]*(:\d*)?$|^\[.*\](:\d*)?$`)

	// The address of an image has no scheme: user:password@registry.example.com/app.
	imageLogin = regexp.MustCompile(`(^|[\s"'=(,])[^\s"'\\/@:=(,]+:[^\s"'\\/][^\s"'\\]*(@[\w.-]+(?::\d+)?/)`)

	// The name of a variable whose value is a secret, and an option whose value comes next.
	secretName   = regexp.MustCompile(`(?i)` + secretWord + `|pass$|pass[_.-]|pwd|private|salt|cookie|signature|(?:^|[_.-])(?:auth|key)(?:$|[_.-])|authorization`)
	secretOption = regexp.MustCompile(`(?i)^--?[\w.-]*(?:` + secretWord + `|pass|pwd|private[-_]?key)$`)

	// What looks like a secret in a text. This finds the usual ways to write one, not all.
	secrets = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(` + secretWord + `\\*"?\s*[=:]\s*\\*")[^"\\]+`),
		regexp.MustCompile(`(?i)(` + secretWord + `=)[^\s"\\]+`),
		regexp.MustCompile(`(?i)(--?[a-z-]*` + secretWord + `\s+)[^\s"\\]+`),
		regexp.MustCompile(`(?i)(authorization\\*"?\s*[:=]\s*\\*"?(?:(?:bearer|basic|token)\s+)?)[^\s"\\]+`),
		regexp.MustCompile(`(?i)(\bbearer\s+)[\w.~+/=-]{16,}`),
		regexp.MustCompile(`()\beyJ[\w-]{8,}\.[\w-]+\.[\w-]*`),
		regexp.MustCompile(`()\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-)[\w-]{10,}`),
		regexp.MustCompile(`()-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*-----|$)`),
	}
)

// Text takes logins and the values of parameters out of the addresses in a text, and what
// looks like a password or a token. Doing it again changes nothing. It has to come before
// anything cuts the text, because half a login can't be recognised.
func Text(text string) string {
	text = address.ReplaceAllStringFunc(text, cleanAddress)
	text = imageLogin.ReplaceAllString(text, "${1}"+Hidden+"${2}")
	for _, secret := range secrets {
		text = secret.ReplaceAllString(text, "${1}"+Hidden)
	}
	return text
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
