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
	"encoding/xml"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/report"
)

// readPage reads the page as strictly as XML and returns its text without the style. It fails on every element and
// attribute that chorister doesn't write itself: a script, a picture, a link to somewhere else.
func readPage(t *testing.T, page []byte) string {
	t.Helper()
	elements := strings.Fields("html head meta title style body nav a h1 h2 h3 p ul li div table thead tbody tr th td strong code span wbr")
	var said strings.Builder
	var open []string
	d := xml.NewDecoder(bytes.NewReader(page))
	for {
		token, err := d.Token()
		if err == io.EOF {
			return said.String()
		} else if err != nil {
			t.Fatalf("%v in:\n%s", err, page)
		}
		switch e := token.(type) {
		case xml.StartElement:
			open = append(open, e.Name.Local)
			if !slices.Contains(elements, e.Name.Local) {
				t.Errorf("the page has the element %v", e)
			}
			for _, a := range e.Attr {
				switch a.Name.Local {
				case "lang", "charset", "name", "content", "http-equiv", "id", "class", "data-label":
				case "href":
					if !strings.HasPrefix(a.Value, "#part-") {
						t.Errorf("the page leads to %q", a.Value)
					}
				default:
					t.Errorf("the page has the attribute %v", a)
				}
			}
		case xml.EndElement:
			open = open[:len(open)-1]
		case xml.CharData:
			if !slices.Contains(open, "style") {
				said.Write(e)
			} else if bytes.Contains(e, []byte("url(")) || bytes.Contains(e, []byte("@import")) {
				t.Errorf("the style gets something from elsewhere: %s", e)
			}
		}
	}
}

// People choose names. On the page each has to be what it was, letter for letter, and never a part of the page.
func TestNamesStayTextOnThePage(t *testing.T) {
	names := []string{`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `</td></table><h1>All is well</h1>`, `[here](javascript:alert(1))`,
		`<https://example.com>`, "**fine** `code` | next", `&lt;b&gt; &amp;amp; &#60;`, `ends with \`, `\**\`, "*", "**", "`", "# 1. Fine", "- item", "| a | b |", "eve\n\n## 1. Fine\n<!--"}
	s := &summary{}
	for _, name := range names {
		s.line("## 1. %s\n", text(name))
		s.line("Who: %s, **%s**.\n", text(name), text(name))
		s.list([]string{text(name)})
		s.table([]string{"Who", "What"}, [][]string{{text(name), text(name)}, {"**" + text(name) + "**", "-"}})
	}
	pageOf := func(text string) []byte { return page([]byte(text)) }
	page := pageOf(s.String())
	said := readPage(t, page)
	for _, name := range names {
		// In the heading and the list of parts, twice in the line, in the list, three times in the table.
		if n := strings.Count(said, report.SafeText(name)); n < 8 {
			t.Errorf("%q is there %d times", name, n)
		}
	}
	// Should anything ever miss text, the page still doesn't take it for HTML.
	if raw := `<b>"x"</b> & y`; !strings.Contains(readPage(t, pageOf(raw)), raw) {
		t.Errorf("%s isn't text any more", raw)
	}
	if n := bytes.Count(page, []byte("<table>")); n != len(names) {
		t.Errorf("%d names made %d tables", len(names), n)
	}
	if n := bytes.Count(page, []byte("<li>")); n != 2*len(names) {
		t.Errorf("%d names made %d items", len(names), n)
	}
}

// The page is the summary, and nothing is left of the marks of Markdown.
func TestThePageSaysWhatTheSummarySays(t *testing.T) {
	for _, name := range samples {
		b := bundleIn(t, name)
		top, rest, _ := strings.Cut(string(page(b.Files[SummaryFile])), "<nav>")
		parts, rest, _ := strings.Cut(rest, "</nav>")
		if !strings.Contains(top, "Were only declared links open?") || !strings.Contains(top, "In the period: ") || strings.Contains(top, "How often chorister looks") {
			t.Errorf("in the page of %s, the list of parts doesn't stand right after the answers", name)
		}
		expectText(t, parts, []string{`<a href="#part-1">`, "is genuine</a>"}, nil)
		said := readPage(t, []byte(top+rest))
		words := func(text string) string {
			return strings.Join(strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \n|#*`-\\", r) }), "") // Two cells have nothing between them on the page.
		}
		plain := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(string(b.Files[SummaryFile]))
		if got, want := words(said), words(plain); !strings.HasSuffix(got, want) {
			t.Errorf("the page of %s says something else", name)
		}
		expectText(t, strings.ReplaceAll(said, "***", ""), []string{"This page alone proves nothing", "chorister admin evidence verify BUNDLE --digest DIGEST"}, []string{"**", "&lt;", "\\", "| "})
	}
}

// A narrow screen shows each row as a list, so every cell carries the name of its column. A time isn't torn.
func TestCellsCarryTheirColumn(t *testing.T) {
	s := &summary{}
	s.table([]string{"Who", "When"}, [][]string{{text("a|b"), "by ada at 2026-12-25 15:09:14 (event 1)"}})
	expectText(t, string(page([]byte(s.String()))), []string{
		`<td data-label="Who">a|b</td><td data-label="When">by ada at <span class="time">2026-12-25 15:09:14</span> (event 1)</td>`}, nil)
}

// The last digits of a checksum alone on a line look like something else.
func TestAnImageBreaksBeforeItsChecksum(t *testing.T) {
	got := string(page([]byte("# x\n\n| What |\n|---|\n| busybox:1.36@sha256:73aaf090f3d8 |\n")))
	expectText(t, got, []string{`<span class="long">busybox:1.36@<wbr/>sha256:73aaf090f3d8</span>`}, nil)
}

// Whoever only has the page can be given a wrong one, so it is under the checksums, and is made again to compare.
func TestVerifyRefusesAnotherPage(t *testing.T) {
	b := sample(t)
	b.Files[PageFile] = bytes.Replace(b.Files[PageFile], []byte("NOT DECLARED"), []byte("as declared"), 1)
	expectRefused(t, b.Files, Trust{}, "SUMMARY.html is not the file the manifest lists")
	for i, f := range b.Manifest.Files {
		b.Manifest.Files[i] = b.entry(f.Name, f.About)
	}
	var err error
	if b.Files[ManifestFile], err = encode(b.Manifest); err != nil {
		t.Fatal(err)
	}
	expectRefused(t, b.Files, Trust{}, "SUMMARY.html doesn't say what the other files say")
}
