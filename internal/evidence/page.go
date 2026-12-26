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

package evidence

import (
	"bytes"
	"fmt"
	"html"
	"regexp"
	"strings"
)

// The page is the summary for a browser: one file without scripts and without anything from elsewhere, so
// it opens without a network and can be printed. It is made from the Markdown and has nothing of its own, so the
// two can't differ. This reads only what summary writes, not all of Markdown: there are no links and no HTML in it, and whatever
// it doesn't know stays text.

const pageStyle = `
body { font: 16px/1.5 system-ui, "Segoe UI", Helvetica, Arial, sans-serif; color: #1c2127; background: #fff; max-width: 72rem; margin: 2rem auto; padding: 0 1.5rem; }
h1 { font-size: 1.8rem; line-height: 1.25; margin: 0 0 1rem; }
h2 { font-size: 1.35rem; margin: 2.75rem 0 .75rem; padding-top: .75rem; border-top: 2px solid #1c2127; }
h3 { font-size: 1.05rem; margin: 1.75rem 0 .5rem; }
p, ul { margin: 0 0 .9rem; max-width: 52rem; }
ul { padding-left: 1.3rem; }
li { margin-bottom: .35rem; }
p, li, .long { overflow-wrap: anywhere; }
h1 + p { font-size: 1.1rem; padding: .7rem 1rem; background: #f1f3f5; border-left: 4px solid #1c2127; }
code { font: .9em ui-monospace, Consolas, Menlo, monospace; background: #f1f3f5; padding: .1em .3em; }
nav { margin: 1.5rem 0; font-size: .92rem; }
nav ul { columns: 2 15rem; column-gap: 2rem; list-style: none; padding: 0; }
nav a { color: #0b57a4; }
.table { overflow-x: auto; margin: 0 0 1.1rem; }
table { border-collapse: collapse; font-size: .875rem; line-height: 1.4; }
th, td { border: 1px solid #c9ced4; padding: .35rem .55rem; text-align: left; vertical-align: top; min-width: 3.5rem; }
th { background: #f1f3f5; }
td strong { color: #a4161a; }
.time { white-space: nowrap; }
@media screen and (max-width: 48rem) {
  body { padding: 0 1rem; }
  table, tbody, tr, td { display: block; }
  thead { display: none; }
  tr { border: 1px solid #c9ced4; margin: 0 0 .7rem; padding: .3rem .6rem; }
  td { border: 0; position: relative; padding: .2rem 0 .2rem 6.5rem; min-height: 1.4em; }
  td::before { content: attr(data-label); position: absolute; left: 0; width: 6rem; font-weight: 600; }
}
@page { size: A4 landscape; margin: 14mm 12mm; }
@media print {
  body { font-size: 10pt; max-width: none; margin: 0; padding: 0; }
  p, ul { max-width: none; }
  nav { display: none; }
  .table { overflow: visible; padding-right: 1px; }
  table { font-size: 8.5pt; }
  thead { display: table-header-group; }
  tr, li { break-inside: avoid; }
  h1, h2, h3, h2 + p, h3 + p { break-after: avoid; }
  p:has(+ .table), p:has(+ ul) { break-after: avoid; }
  h1 + p, th, code { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
`

var (
	// aTime stays on one line.
	aTime = regexp.MustCompile(`\b\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\b`)
	// longWord may be broken to fit into its column. Shorter ones stay whole.
	longWord = regexp.MustCompile(`[^\s<>]{20,}`)
	partOf   = regexp.MustCompile(`^(\d+)\. `)
)

// page turns the summary into HTML.
func page(summary []byte) []byte {
	var body, parts bytes.Buffer
	title, rows := "", 0
	items := false
	var labels []string // of the columns; a narrow screen shows a row as a list with them
	blocks := strings.Split(string(summary), "\n")
	for i, line := range blocks {
		if item, is := strings.CutPrefix(line, "- "); is {
			if !items {
				body.WriteString("<ul>\n")
			}
			items = true
			_, _ = fmt.Fprintf(&body, "<li>%s</li>\n", inline(item))
			continue
		} else if items {
			body.WriteString("</ul>\n")
			items = false
		}
		if strings.HasPrefix(line, "|") {
			switch rows++; rows {
			case 1:
				labels = cells(line)
				body.WriteString("<div class=\"table\"><table>\n<thead><tr>")
				for _, label := range labels {
					body.WriteString("<th>" + inline(label) + "</th>")
				}
				body.WriteString("</tr></thead>\n<tbody>\n")
			case 2: // The line between them.
			default:
				body.WriteString("<tr>")
				for i, value := range cells(line) {
					_, _ = fmt.Fprintf(&body, "<td data-label=\"%s\">%s</td>", tags.ReplaceAllString(inline(labels[min(i, len(labels)-1)]), ""),
						longWord.ReplaceAllStringFunc(inline(value), breakable))
				}
				body.WriteString("</tr>\n")
			}
			if i+1 == len(blocks) || !strings.HasPrefix(blocks[i+1], "|") {
				body.WriteString("</tbody></table></div>\n")
				rows = 0
			}
			continue
		}
		mark, heading, _ := strings.Cut(line, " ")
		switch mark {
		case "":
		case "#":
			title = heading
			_, _ = fmt.Fprintf(&body, "<h1>%s</h1>\n", inline(heading))
		case "##":
			id := ""
			if n := partOf.FindStringSubmatch(heading); n != nil {
				id = ` id="part-` + n[1] + `"`
				_, _ = fmt.Fprintf(&parts, "<li><a href=\"#part-%s\">%s</a></li>\n", n[1], inline(heading))
			}
			_, _ = fmt.Fprintf(&body, "<h2%s>%s</h2>\n", id, inline(heading))
		case "###":
			_, _ = fmt.Fprintf(&body, "<h3>%s</h3>\n", inline(heading))
		default:
			_, _ = fmt.Fprintf(&body, "<p>%s</p>\n", inline(line))
		}
	}
	// The answers come first, then the list of the parts, then what explains them.
	before, after, isThere := strings.Cut(body.String(), "</ul>\n")
	if isThere {
		before += "</ul>\n"
	}
	return fmt.Appendf(nil, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>%s</title>
<style>%s</style>
</head>
<body>
%s<nav><ul>
%s</ul></nav>
%s</body>
</html>
`, tags.ReplaceAllString(inline(title), ""), pageStyle, before, parts.Bytes(), after)
}

// tags are what inline puts around a text.
var tags = regexp.MustCompile("<[^>]*>")

// cells returns what is in the columns of a line of a table. A "|" with a backslash in front is part of a name.
func cells(line string) (all []string) {
	line = strings.TrimSuffix(strings.TrimPrefix(line, "| "), " |")
	start := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '|':
			all = append(all, strings.TrimSpace(line[start:i]))
			start = i + 1
		}
	}
	return append(all, strings.TrimSpace(line[start:]))
}

// breakable lets a long word break where it has to, an image rather before its checksum than within.
func breakable(word string) string {
	return `<span class="long">` + strings.ReplaceAll(word, "@", "@<wbr/>") + `</span>`
}

// inline writes what is within a line. It takes back what text did to a name, and makes it safe for HTML.
func inline(line string) string {
	var out strings.Builder
	bold, code := false, false
	toggle := func(on *bool, tag string) {
		if *on = !*on; *on {
			out.WriteString("<" + tag + ">")
		} else {
			out.WriteString("</" + tag + ">")
		}
	}
	for len(line) > 0 {
		size := 1
		switch {
		case line[0] == '\\' && len(line) > 1:
			size = 2
			out.WriteString(html.EscapeString(line[1:2]))
		case line[0] == '`':
			toggle(&code, "code")
		case !code && strings.HasPrefix(line, "**"):
			size = 2
			toggle(&bold, "strong")
		case strings.HasPrefix(line, "&lt;"), strings.HasPrefix(line, "&gt;"), strings.HasPrefix(line, "&amp;"):
			size = strings.IndexByte(line, ';') + 1
			out.WriteString(line[:size]) // HTML says it the same way.
		default:
			out.WriteString(html.EscapeString(line[:1]))
		}
		line = line[size:]
	}
	if code {
		toggle(&code, "code")
	}
	if bold {
		toggle(&bold, "strong")
	}
	return aTime.ReplaceAllString(out.String(), `<span class="time">$0</span>`)
}
