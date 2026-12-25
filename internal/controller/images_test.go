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

package controller

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	// exactImage is a name with a whole version, such as 1.2.3, and the digest that belongs to it.
	exactImage = regexp.MustCompile(`^[a-z0-9./-]+:v?\d+\.\d+\.\d+(-[a-z0-9.]+)?@sha256:[0-9a-f]{64}$`)
	// imageInCode is a text in Go code that looks like the name of an image: a path or an
	// Image field, then a tag.
	imageInCode = regexp.MustCompile(`"([a-z0-9.-]+/[a-z0-9./-]+:[^" /]*)"|Image:\s*"([^"]+)"`)
)

// Everything that chorister starts comes from images.go, and there each image can only be one thing.
func TestImagesAreExact(t *testing.T) {
	for _, dir := range []string{"../../internal", "../../cmd"} {
		if err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			code, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			found := 0
			for _, match := range imageInCode.FindAllStringSubmatch(string(code), -1) {
				image := match[1] + match[2]
				found++
				if filepath.Base(path) != "images.go" {
					t.Errorf("%s names the image %q: it belongs in images.go", path, image)
				} else if !exactImage.MatchString(image) {
					t.Errorf("%q has no whole version or no digest", image)
				}
			}
			if filepath.Base(path) == "images.go" && found != 7 {
				t.Errorf("images.go names %d images, 7 were expected: does this test still recognize them?", found)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// The program that scans is copied from its image into the one of chorister.
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	trivy := regexp.MustCompile(`(?m)^FROM (\S+) AS trivy$`).FindStringSubmatch(string(dockerfile))
	if trivy == nil || !exactImage.MatchString(trivy[1]) {
		t.Errorf("the Dockerfile takes trivy from %q, without a whole version or a digest", trivy)
	}
}

func TestInVersion(t *testing.T) {
	const image = "grafana/loki:3.5.5@sha256:aa"
	for version, want := range map[string]string{
		"":                image,
		"3.5.5":           image,
		"3.0.1":           "grafana/loki:3.0.1", // the digest is one of another version
		"3.0.1@sha256:bb": "grafana/loki:3.0.1@sha256:bb",
	} {
		if got := inVersion(image, version); got != want {
			t.Errorf("version %q: got %s, want %s", version, got, want)
		}
	}
}
