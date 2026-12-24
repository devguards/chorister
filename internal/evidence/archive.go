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
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// IsArchive says whether path means an archive and not a directory.
func IsArchive(path string) bool {
	return strings.HasSuffix(path, ".tar.gz") || strings.HasSuffix(path, ".tgz")
}

// Write writes the bundle to an archive or a new directory, depending on the name. Only
// the user can read it, because of the personal data. It never overwrites anything.
func (b *Bundle) Write(path string) (err error) {
	if !IsArchive(path) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return err
		}
		for _, name := range b.names() {
			if err := os.WriteFile(filepath.Join(path, name), b.Files[name], 0o600); err != nil {
				return errors.Join(err, os.RemoveAll(path))
			}
		}
		return nil
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(b.archive(file), file.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// archive writes the files into one directory, the summary first.
func (b *Bundle) archive(w io.Writer) error {
	zipped := gzip.NewWriter(w)
	archive := tar.NewWriter(zipped)
	folder := fmt.Sprintf("evidence-%s-%s/", b.Manifest.Application, b.Manifest.CollectedAt.Format("20060102T150405Z"))
	for _, name := range b.names() {
		if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: folder + name, Mode: 0o600,
			Size: int64(len(b.Files[name])), ModTime: b.Manifest.CollectedAt.Truncate(1e9), Format: tar.FormatPAX}); err != nil {
			return err
		}
		if _, err := archive.Write(b.Files[name]); err != nil {
			return err
		}
	}
	return errors.Join(archive.Close(), zipped.Close())
}

// maxSize is how much Read takes in, so that a small archive can't fill the memory. A
// variable for the tests.
var maxSize int64 = 1 << 30

// plainName is the only kind of name that chorister gives: no path, no hidden file.
var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Read returns the files of a bundle by name. It writes nothing, and refuses what
// chorister wouldn't write: links, paths that lead elsewhere, the same name twice, and
// anything hidden after the end.
func Read(path string) (map[string][]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	files := &reader{files: map[string][]byte{}, left: maxSize}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				return nil, fmt.Errorf("%q is not a plain file", entry.Name())
			}
			file, err := os.Open(filepath.Join(path, entry.Name()))
			if err != nil {
				return nil, err
			}
			if err := errors.Join(files.add(entry.Name(), file), file.Close()); err != nil {
				return nil, err
			}
		}
		return files.files, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	if err := files.addArchive(file); err != nil {
		return nil, fmt.Errorf("the archive is not one that chorister wrote: %w", err)
	}
	return files.files, nil
}

type reader struct {
	files map[string][]byte
	left  int64
}

func (r *reader) add(name string, from io.Reader) error {
	if !plainName.MatchString(name) {
		return fmt.Errorf("%q is not a name that chorister gives to a file", name)
	}
	if _, twice := r.files[name]; twice {
		return fmt.Errorf("it holds %q twice", name)
	}
	data, err := io.ReadAll(io.LimitReader(from, r.left+1))
	if err != nil {
		return err
	}
	if r.left -= int64(len(data)); r.left < 0 {
		return fmt.Errorf("it holds more than %d MiB", maxSize>>20)
	}
	r.files[name] = data
	return nil
}

func (r *reader) addArchive(from io.Reader) error {
	raw := bufio.NewReader(from)
	unzipped, err := gzip.NewReader(raw)
	if err != nil {
		return err
	}
	unzipped.Multistream(false)
	archive, folder := tar.NewReader(unzipped), ""
	for {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg {
			return fmt.Errorf("%q is not a plain file", header.Name)
		}
		// All files are in one folder.
		in, name, _ := strings.Cut(header.Name, "/")
		if folder == "" {
			folder = in
		}
		if in != folder || !plainName.MatchString(in) {
			return fmt.Errorf("%q leads to another folder", header.Name)
		}
		if err := r.add(name, archive); err != nil {
			return err
		}
	}
	rest, err := io.ReadAll(io.LimitReader(unzipped, r.left+1))
	if err != nil {
		return err
	}
	if len(bytes.Trim(rest, "\x00")) > 0 {
		return errors.New("there is something after its end")
	}
	if _, err := raw.ReadByte(); err != io.EOF {
		return errors.New("there is something after its end")
	}
	return nil
}
