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
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
