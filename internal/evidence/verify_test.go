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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chorister-dev/chorister/internal/audit"
)

func expectRefused(t *testing.T, files map[string][]byte, trust Trust, want string) {
	t.Helper()
	r := Verify(files, trust)
	if !slices.ContainsFunc(r.Problems, func(p string) bool { return strings.Contains(p, want) }) {
		t.Errorf("no problem says %q, got %q", want, r.Problems)
	}
}

// reseal does what a clever forger would: it makes the summary and the manifest again.
func reseal(t *testing.T, b *Bundle) {
	t.Helper()
	b.Manifest.Files = nil
	if err := b.close(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyAcceptsWhatWasCollected(t *testing.T) {
	b := sample(t)
	r := Verify(b.Files, Trust{Digest: b.Digest()})
	if len(r.Problems) > 0 {
		t.Fatalf("got %q", r.Problems)
	}
	if !strings.Contains(strings.Join(r.Shown, "\n"), "the digest you gave") || strings.Contains(strings.Join(r.NotShown, "\n"), "Who made it") {
		t.Errorf("shown %q, not shown %q", r.Shown, r.NotShown)
	}
	if r.UnknownOrigin {
		t.Error("the digest says where it is from")
	}
	if r := Verify(b.Files, Trust{}); !r.UnknownOrigin || !strings.Contains(strings.Join(r.NotShown, "\n"), "Who made it") {
		t.Errorf("without a digest or a key it has to say that nobody knows who made it: %q", r.NotShown)
	}
}

func TestVerifyRefusesEveryChange(t *testing.T) {
	names := sortedNames(sample(t).Files)
	if len(names) != len(sources)+2 {
		t.Fatalf("the sample should have every file, got %v", names)
	}
	for _, name := range names {
		b := sample(t)
		b.Files[name] = bytes.Replace(b.Files[name], []byte("a"), []byte("e"), 1)
		if r := Verify(b.Files, Trust{}); len(r.Problems) == 0 {
			t.Errorf("a change in %s passed", name)
		}
		b = sample(t)
		delete(b.Files, name)
		if r := Verify(b.Files, Trust{AllowPartial: true}); len(r.Problems) == 0 {
			t.Errorf("without %s it passed", name)
		}
	}
	b := sample(t)
	b.Files["note.txt"] = []byte("all is well")
	expectRefused(t, b.Files, Trust{}, "note.txt is not in the manifest")
	b = sample(t)
	b.Files[ManifestFile] = append(b.Files[ManifestFile], ' ')
	expectRefused(t, b.Files, Trust{}, "manifest.json is not written the way chorister does")
	b = sample(t)
	b.Files[scansFile], b.Files[promotionsFile] = b.Files[promotionsFile], b.Files[scansFile]
	expectRefused(t, b.Files, Trust{}, "scans.json is not the file the manifest lists")
}

// A forger who makes new checksums is caught by the chain, by the summary, or only by
// what the auditor got in another way.
func TestVerifyRefusesForgeries(t *testing.T) {
	editLog := func(t *testing.T, b *Bundle, edit func(*audit.Excerpt)) {
		t.Helper()
		log := &audit.Excerpt{}
		err := json.Unmarshal(b.Files[auditLogFile], log)
		if err == nil {
			edit(log)
			b.Files[auditLogFile], err = encode(log)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		forge func(*testing.T, *Bundle)
		want  string
	}{
		"an event cut out": {func(t *testing.T, b *Bundle) {
			editLog(t, b, func(log *audit.Excerpt) { log.Lines = slices.Delete(log.Lines, 5, 6) })
		}, "is not in the log"},
		"the end cut off": {func(t *testing.T, b *Bundle) {
			editLog(t, b, func(log *audit.Excerpt) { log.Lines = log.Lines[3:] }) // the newest are first
		}, "are not in the log"},
		"an event changed": {func(t *testing.T, b *Bundle) {
			editLog(t, b, func(log *audit.Excerpt) { log.Lines[3].Text = strings.Replace(log.Lines[3].Text, "a", "e", 1) })
		}, "does not match its hash"},
		"a shorter period": {func(t *testing.T, b *Bundle) {
			editLog(t, b, func(log *audit.Excerpt) { log.From = log.Read })
		}, "another period"},
		"a log of another cluster": {func(_ *testing.T, b *Bundle) { b.Manifest.Cluster = "other" }, "the audit log is from cluster"},
		"another application":      {func(_ *testing.T, b *Bundle) { b.Manifest.Application = "other" }, "is about the application"},
		"another approver": {func(_ *testing.T, b *Bundle) {
			b.Files[promotionsFile] = bytes.ReplaceAll(b.Files[promotionsFile], []byte("olga@"), []byte("oleg@"))
		}, "says that oleg@example.com (org-admin) approved it"},
		"a missing file that isn't named": {func(_ *testing.T, b *Bundle) { delete(b.Files, scansFile) },
			"has to list scans.json either as a file or as missing"},
		"a file that is said to be missing": {func(_ *testing.T, b *Bundle) {
			delete(b.Files, scansFile)
			b.Manifest.Missing = []Missing{{scansFile, "no time"}}
		}, "scans.json could not be collected: no time"},
	} {
		t.Run(name, func(t *testing.T) {
			b := sample(t)
			c.forge(t, b)
			reseal(t, b)
			expectRefused(t, b.Files, Trust{}, c.want)
		})
	}
	t.Run("a finding taken out of the summary", func(t *testing.T) {
		b := sample(t)
		honest := b.Files[SummaryFile]
		b.Files[SummaryFile] = bytes.Replace(honest, []byte("NOT DECLARED"), []byte("as declared"), 1)
		b.Manifest.Files[0] = b.entry(SummaryFile, b.Manifest.Files[0].About)
		var err error
		if b.Files[ManifestFile], err = encode(b.Manifest); err != nil || bytes.Equal(honest, b.Files[SummaryFile]) {
			t.Fatalf("nothing was forged: %v", err)
		}
		expectRefused(t, b.Files, Trust{}, "doesn't say what the other files say")
	})
	t.Run("one file under the name of another", func(t *testing.T) {
		b := sample(t)
		b.Files[complianceFile] = b.Files[accessFile]
		for i, f := range b.Manifest.Files {
			b.Manifest.Files[i] = b.entry(f.Name, f.About)
		}
		var err error
		if b.Files[ManifestFile], err = encode(b.Manifest); err != nil {
			t.Fatal(err)
		}
		expectRefused(t, b.Files, Trust{}, "compliance.json can't be read")
	})
	t.Run("a forgery that fits together", func(t *testing.T) {
		b := sample(t)
		digest := b.Digest()
		b.Files[membershipsFile] = bytes.ReplaceAll(b.Files[membershipsFile], []byte("olga@"), []byte("oleg@"))
		reseal(t, b)
		if r := Verify(b.Files, Trust{}); len(r.Problems) > 0 {
			t.Fatalf("this should fit together: %q", r.Problems)
		}
		expectRefused(t, b.Files, Trust{Digest: digest}, "the digest is not the one you gave")
	})
}

func TestSignature(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := sample(t)
	expectRefused(t, b.Files, Trust{Key: public}, "not signed")
	b.Sign(private)
	if r := Verify(b.Files, Trust{Key: public}); len(r.Problems) > 0 {
		t.Errorf("got %q", r.Problems)
	}
	expectRefused(t, b.Files, Trust{Key: other}, "signature doesn't fit")
	if r := Verify(b.Files, Trust{}); !strings.Contains(strings.Join(r.NotShown, "\n"), "it was not checked") {
		t.Errorf("a signature nobody checked has to be named: %q", r.NotShown)
	}
}

func TestWriteAndRead(t *testing.T) {
	for _, name := range []string{"bundle", "bundle.tar.gz"} {
		b, path := sample(t), filepath.Join(t.TempDir(), name)
		if err := b.Write(path); err != nil {
			t.Fatal(err)
		}
		files, err := Read(path)
		if err != nil || !maps.EqualFunc(files, b.Files, bytes.Equal) {
			t.Errorf("%s: got %v, %v", name, sortedNames(files), err)
		}
	}
}

// An archive comes from somebody the auditor doesn't trust.
func TestReadRefusesTricks(t *testing.T) {
	file := func(name string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: 1}
	}
	pack := func(t *testing.T, inside, after string, headers ...*tar.Header) string {
		t.Helper()
		var out bytes.Buffer
		zipped := gzip.NewWriter(&out)
		archive := tar.NewWriter(zipped)
		for _, h := range headers {
			if err := archive.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if h.Size > 0 {
				if _, err := archive.Write(make([]byte, h.Size)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := zipped.Write([]byte(inside)); err != nil {
			t.Fatal(err)
		}
		if err := zipped.Close(); err != nil {
			t.Fatal(err)
		}
		out.WriteString(after)
		path := filepath.Join(t.TempDir(), "x.tar.gz")
		if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if _, err := Read(pack(t, "", "", file("a/x"), file("a/y"))); err != nil {
		t.Fatalf("a plain archive should be fine: %v", err)
	}
	maxSize = 100
	t.Cleanup(func() { maxSize = 1 << 30 })
	big := file("a/x")
	big.Size = 101
	for name, path := range map[string]string{
		"up":                pack(t, "", "", file("a/../../x")),
		"up at once":        pack(t, "", "", file("../x")),
		"absolute":          pack(t, "", "", file("/etc/x")),
		"backslash":         pack(t, "", "", file(`a/..\x`)),
		"no folder":         pack(t, "", "", file("x")),
		"two folders":       pack(t, "", "", file("a/x"), file("b/y")),
		"folder in it":      pack(t, "", "", file("a/b/x")),
		"hidden":            pack(t, "", "", file("a/.x")),
		"twice":             pack(t, "", "", file("a/x"), file("a/x")),
		"symbolic link":     pack(t, "", "", &tar.Header{Typeflag: tar.TypeSymlink, Name: "a/x", Linkname: "/etc/passwd"}),
		"hard link":         pack(t, "", "", &tar.Header{Typeflag: tar.TypeLink, Name: "a/x", Linkname: "/etc/passwd"}),
		"directory":         pack(t, "", "", &tar.Header{Typeflag: tar.TypeDir, Name: "a/x/"}),
		"too much":          pack(t, "", "", big),
		"after the files":   pack(t, "more", "", file("a/x")),
		"after the archive": pack(t, "", "more", file("a/x")),
	} {
		if files, err := Read(path); err == nil {
			t.Errorf("%s: it was read, with %v", name, sortedNames(files))
		}
	}
	folder, elsewhere := t.TempDir(), filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(elsewhere, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(folder, "scans.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(folder); err == nil {
		t.Error("a link in a directory was followed")
	}
}
