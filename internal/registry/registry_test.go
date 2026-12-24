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

package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func pullSecret(t *testing.T, server, user, password string) []Credentials {
	t.Helper()
	c, err := ParsePullSecret(map[string][]byte{".dockerconfigjson": []byte(
		`{"auths":{"` + server + `":{"username":"` + user + `","password":"` + password + `"}}}`)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestResolve(t *testing.T) {
	const manifest = `{"schemaVersion":2}`
	sum := sha256.Sum256([]byte(manifest))
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, _ := r.BasicAuth()
		login := user == "bob" && password == "pw"
		switch r.URL.Path {
		case "/v2/open/app/manifests/1":
			if !strings.Contains(r.Header.Get("Accept"), "image.index") {
				t.Error("must ask for the index of an image for several platforms")
			}
			w.Header().Set("Docker-Content-Digest", digest)
		case "/v2/open/app/manifests/latest":
			_, _ = w.Write([]byte(manifest)) // without the header
		case "/v2/basic/app/manifests/1", "/v2/basic/app/manifests/" + digest:
			if !login {
				w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", digest)
		case "/v2/token/app/manifests/1", "/v2/token/public/manifests/1":
			if r.Header.Get("Authorization") != "Bearer good:"+r.URL.Path {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+server.URL+`/token",service="reg",scope="x"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", digest)
		case "/token":
			repository := strings.TrimSuffix(strings.TrimPrefix(r.URL.Query().Get("scope"), "repository:"), ":pull")
			if r.URL.Query().Get("service") != "reg" || repository != "token/public" && !login {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"token":"good:/v2/` + repository + `/manifests/1"}`))
		case "/v2/evil/app/manifests/1":
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://collector.example.com/token"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/v2/lies/app/manifests/1":
			w.Header().Set("Docker-Content-Digest", "sha256:abc\nx")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	bob := pullSecret(t, host, "bob", "pw")
	both := append(pullSecret(t, host, "bob", "old"), bob...)

	for name, tc := range map[string]struct {
		image       string
		credentials []Credentials
		want        string // the digest, or the error
	}{
		"digest in the header":         {"open/app:1", nil, digest},
		"digest from the manifest":     {"open/app", nil, "sha256:" + hex.EncodeToString(sum[:])},
		"a digest stays":               {"open/app:1@" + strings.Replace(digest, "0", "f", 1), nil, strings.Replace(digest, "0", "f", 1)},
		"a password":                   {"basic/app:1", bob, digest},
		"no password":                  {"basic/app:1", nil, "no pull secret"},
		"a token for a password":       {"token/app:1", bob, digest},
		"the second secret is right":   {"token/app:1", both, digest},
		"no password for a token":      {"token/app:1", nil, "is there a pull secret"},
		"a token for nobody":           {"token/public:1", nil, digest},
		"public with a wrong password": {"token/public:1", pullSecret(t, "other.example.com", "bob", "pw"), digest},
		"unknown":                      {"open/app:2", nil, "no such image"},
		"a login sent in the clear":    {"evil/app:1", bob, "without encryption"},
		"a header that isn't a digest": {"lies/app:1", nil, "manifest of 0 bytes"},
		"not a digest":                 {"open/app@sha256:12", nil, "not a sha256 digest"},
	} {
		t.Run(name, func(t *testing.T) {
			image := host + "/" + tc.image
			got, err := Resolve(context.Background(), image, tc.credentials)
			if strings.HasPrefix(tc.want, "sha256:") {
				tag, _, _ := strings.Cut(image, "@")
				if err != nil || got != tag+"@"+tc.want || !HasDigest(got) {
					t.Errorf("got %q, %v", got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "pw") {
				t.Errorf("got %q, %v, want error %q", got, err, tc.want)
			}
		})
	}

	for name, tc := range map[string]struct {
		image       string
		credentials []Credentials
		want        string
	}{
		"a password":                 {"basic/app:1", bob, `{"auths":{"` + host + `":{"auth":"Ym9iOnB3"}}}`},
		"by digest":                  {"basic/app:9@" + digest, bob, `{"auths":{"` + host + `":{"auth":"Ym9iOnB3"}}}`},
		"only the one that is right": {"token/app:1", both, `{"auths":{"` + host + `":{"auth":"Ym9iOnB3"}}}`},
		"none is needed":             {"open/app:1", nil, ""},
		"for another registry":       {"basic/app:1", pullSecret(t, "other.example.com", "bob", "pw"), ""},
	} {
		if got, err := DockerConfig(context.Background(), host+"/"+tc.image, tc.credentials); err != nil || string(got) != tc.want {
			t.Errorf("%s: got %s, %v", name, got, err)
		}
	}
	if _, err := DockerConfig(context.Background(), host+"/basic/app:1", pullSecret(t, host, "bob", "old")); err == nil || !strings.Contains(err.Error(), "does not let chorister see") {
		t.Errorf("got %v", err)
	}

	server.Close()
	if _, err := Resolve(context.Background(), host+"/open/app:1", nil); err == nil || !strings.Contains(err.Error(), "can't reach registry "+host) {
		t.Errorf("got %v", err)
	}
}

func TestRunning(t *testing.T) {
	digest, other := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	for _, tt := range [][3]string{ // image, what the node says it runs, want
		{"nats:2", "docker.io/library/nats@" + digest, "nats:2@" + digest},
		{"index.docker.io/library/nats", "docker.io/library/nats@" + digest, "index.docker.io/library/nats@" + digest},
		{"nats:2@" + other, "docker.io/library/nats@" + digest, "nats:2@" + other},
		{"nats:2", "docker.io/library/import-2026@" + digest, "nats:2"},
		{"nats:2", "mirror.example.com/library/nats@" + digest, "nats:2"},
		{"nats:2", digest, "nats:2"}, // of an image that was loaded by hand
		{"nats:2", "", "nats:2"},
	} {
		if got := Running(tt[0], tt[1]); got != tt[2] {
			t.Errorf("Running(%s, %s) = %s, want %s", tt[0], tt[1], got, tt[2])
		}
	}
}

func TestParse(t *testing.T) {
	for image, want := range map[string]string{
		"nginx":                         "https://registry-1.docker.io/v2/library/nginx/manifests/latest",
		"nginx:1.27":                    "https://registry-1.docker.io/v2/library/nginx/manifests/1.27",
		"grafana/loki:3":                "https://registry-1.docker.io/v2/grafana/loki/manifests/3",
		"index.docker.io/library/nginx": "https://registry-1.docker.io/v2/library/nginx/manifests/latest",
		"ghcr.io/a/b/c:v1":              "https://ghcr.io/v2/a/b/c/manifests/v1",
		"reg.example.com:5000/app":      "https://reg.example.com:5000/v2/app/manifests/latest",
		"localhost/app:1":               "http://localhost/v2/app/manifests/1",
		"127.0.0.1.example.com/app:1":   "https://127.0.0.1.example.com/v2/app/manifests/1",
	} {
		if got := parse(image).url(); got != want {
			t.Errorf("%s: got %s, want %s", image, got, want)
		}
	}
}

func TestMatching(t *testing.T) {
	for _, tc := range []struct {
		server, image string
		want          bool
	}{
		{"https://index.docker.io/v1/", "nginx", true},
		{"docker.io", "grafana/loki:3", true},
		{"ghcr.io", "ghcr.io/a/b", true},
		{"https://ghcr.io/v2/", "ghcr.io/a/b", true},
		{"ghcr.io/a", "ghcr.io/a/b", true},
		{"ghcr.io/a", "ghcr.io/ab/b", false},
		{"ghcr.io", "nginx", false},
		{"ghcr.io", "ghcr.io.example.com/a", false},
		{"*.example.com", "reg.example.com/a", true},
		{"*.example.com", "a.reg.example.com/a", false},
		{"reg.example.com", "reg.example.com:5000/a", false},
	} {
		if got := len(matching(pullSecret(t, tc.server, "u", "p"), parse(tc.image))) > 0; got != tc.want {
			t.Errorf("secret for %s, image %s: got %v", tc.server, tc.image, got)
		}
	}
}

func TestParsePullSecret(t *testing.T) {
	// bob:p:w, as docker login writes it
	for key, data := range map[string]string{
		".dockerconfigjson": `{"auths":{"ghcr.io":{"auth":"Ym9iOnA6dw=="}}}`,
		".dockercfg":        `{"ghcr.io":{"auth":"Ym9iOnA6dw=="}}`,
	} {
		c, err := ParsePullSecret(map[string][]byte{key: []byte(data)})
		if err != nil || len(c) != 1 || c[0] != (Credentials{"ghcr.io", "bob", "p:w"}) {
			t.Errorf("%s: got %v, %v", key, c, err)
		}
	}
	if _, err := ParsePullSecret(map[string][]byte{".dockerconfigjson": []byte("secret")}); err == nil || strings.Contains(err.Error(), "secret for") {
		t.Errorf("got %v", err)
	}
}

func TestLogin(t *testing.T) {
	for image, want := range map[string]string{
		"bob:pw@reg.example.com:5000/app:1":         "***@reg.example.com:5000/app:1",
		"bob:p/w@s@reg.example.com/app@" + digest:   "***@reg.example.com/app@" + digest,
		"https://bob:pw@reg.example.com/app":        "***@reg.example.com/app",
		"pw@reg.example.com/app":                    "***@reg.example.com/app",
		"bob:pw@reg.example.com:5000":               "***@reg.example.com:5000",
		"***@reg.example.com/app":                   "***@reg.example.com/app",
		"reg.example.com:5000/app:1@" + digest:      "",
		"reg.example.com:5000/app:1@sha256:mangled": "",
		"app:1": "",
	} {
		err := CheckNoLogin(image)
		if _, resolveErr := Resolve(context.Background(), image, nil); want != "" && (resolveErr == nil || resolveErr.Error() != err.Error()) {
			t.Errorf("%s: Resolve says %v", image, resolveErr)
		}
		if want == "" {
			if err != nil || WithoutLogin(image) != image {
				t.Errorf("%s has no login, but became %s: %v", image, WithoutLogin(image), err)
			}
			continue
		}
		if got := WithoutLogin(image); got != want {
			t.Errorf("%s became %s", image, got)
		}
		if err == nil || strings.Contains(err.Error(), "pw") || !strings.Contains(err.Error(), "pull secret") {
			t.Errorf("%s: %v", image, err)
		}
	}
}
