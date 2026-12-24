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

// Package registry asks image registries which image a tag stands for right now.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/chorister-dev/chorister/internal/redact"
)

// Credentials are what a pull secret holds for one registry, or a part of one.
type Credentials struct {
	server, username, password string
}

// timeout limits everything that is asked about one image.
const timeout = 15 * time.Second

// maxBody is the longest manifest that registries have to accept.
const maxBody = 4 << 20

var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// manifestTypes are asked for so that an image for several platforms is answered
// with the digest of the whole, which is what a node looks up too.
var manifestTypes = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

// HasDigest tells whether an image can only be one thing.
func HasDigest(image string) bool {
	_, digest, _ := strings.Cut(image, "@")
	return digestPattern.MatchString(digest)
}

// digestStart is how what follows the last @ begins if it isn't the name of a registry.
var digestStart = regexp.MustCompile(`^sha\d+:`)

// WithoutLogin returns the image with *** for the login, if its address has one, such as
// user:password@registry.example.com/app. Outside of a digest, a valid address has no @.
func WithoutLogin(image string) string {
	name, digest := image, ""
	if i := strings.LastIndex(image, "@"); i >= 0 && digestStart.MatchString(image[i+1:]) {
		name, digest = image[:i], image[i:]
	}
	if i := strings.LastIndex(name, "@"); i >= 0 {
		return redact.Hidden + name[i:] + digest
	}
	return image
}

// CheckNoLogin returns an error, without the login, if the address of an image has one.
func CheckNoLogin(image string) error {
	if clean := WithoutLogin(image); clean != image || strings.HasPrefix(image, redact.Hidden+"@") {
		return fmt.Errorf("the address %s has a login in it: no node can start such an image, and everybody who sees the address "+
			"can read the login. It belongs in a pull secret (type kubernetes.io/dockerconfigjson) that the service account "+
			"\"default\" of the namespace names in imagePullSecrets", clean)
	}
	return nil
}

// Running returns the image with the digest that a node says it runs, or as it is if the
// node names none, or one from elsewhere: then nobody could fetch it under this name.
func Running(image, imageID string) string {
	_, digest, _ := strings.Cut(imageID, "@")
	want, has := parse(image), parse(imageID)
	if strings.Contains(image, "@") || !HasDigest(imageID) || want.host != has.host || want.repository != has.repository {
		return image
	}
	return image + "@" + digest
}

// Resolve returns the image with the digest its tag has now, as name:tag@digest. The
// tag has no effect then and is there for the reader. An image that has a digest is
// returned as it is.
func Resolve(ctx context.Context, image string, credentials []Credentials) (string, error) {
	if err := CheckNoLogin(image); err != nil {
		return "", err
	}
	if HasDigest(image) {
		return image, nil
	}
	if strings.Contains(image, "@") {
		return "", fmt.Errorf("image %s: the part after @ is not a sha256 digest", image)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	digest, _, err := parse(image).login(ctx, credentials)
	if err != nil {
		return "", fmt.Errorf("image %s: %w", image, err)
	}
	return image + "@" + digest, nil
}

// DockerConfig returns a config.json for a program that is about to fetch image and that
// reads the logins of docker. It holds nothing but the first login with which the
// registry shows this image, or is nil if there is none for it.
func DockerConfig(ctx context.Context, image string, credentials []Credentials) ([]byte, error) {
	r := parse(image)
	if len(matching(credentials, r)) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, c, err := r.login(ctx, credentials)
	if c == nil || err != nil {
		return nil, err
	}
	host := r.host
	if host == dockerHub {
		host = "https://index.docker.io/v1/"
	}
	auth := base64.StdEncoding.EncodeToString([]byte(c.username + ":" + c.password))
	return json.Marshal(map[string]any{"auths": map[string]any{host: map[string]string{"auth": auth}}})
}

// reference is where the manifest of an image is.
type reference struct {
	host, repository, tag string // tag can be a digest
}

const dockerHub = "docker.io"

// parse splits an image name the way container runtimes do.
func parse(image string) reference {
	r := reference{host: dockerHub, repository: image, tag: "latest"}
	if first, rest, ok := strings.Cut(image, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.host, r.repository = hubName(first), rest
	}
	name, digest, hasDigest := strings.Cut(r.repository, "@")
	r.repository = name
	if i := strings.LastIndex(r.repository, ":"); i >= 0 {
		r.repository, r.tag = r.repository[:i], r.repository[i+1:]
	}
	if hasDigest {
		r.tag = digest
	}
	if r.host == dockerHub && !strings.Contains(r.repository, "/") {
		r.repository = "library/" + r.repository
	}
	return r
}

// hubName gives the several names of Docker Hub one.
func hubName(host string) string {
	switch host {
	case "index.docker.io", "registry-1.docker.io":
		return dockerHub
	}
	return host
}

func (r reference) url() string {
	host, scheme := r.host, "https"
	if host == dockerHub {
		host = "registry-1.docker.io"
	}
	if isLocal(host) {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, host, r.repository, url.PathEscape(r.tag))
}

// isLocal tells whether host is this machine, the only place where a registry
// needn't have a certificate.
func isLocal(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// login returns the digest of the image and the first of the credentials with which the
// registry gives it, or nil if only asking without any works.
func (r reference) login(ctx context.Context, credentials []Credentials) (string, *Credentials, error) {
	var errs []error
	for _, c := range append(matching(credentials, r), nil) {
		digest, err := r.digest(ctx, c)
		if err == nil {
			return digest, c, nil
		}
		errs = append(errs, err)
	}
	return "", nil, errs[0]
}

// digest asks the registry, and if it wants to know who asks, once more.
func (r reference) digest(ctx context.Context, c *Credentials) (string, error) {
	resp, err := r.manifest(ctx, http.MethodHead, "")
	if err != nil {
		return "", err
	}
	authorization := ""
	if resp.StatusCode == http.StatusUnauthorized {
		if authorization, err = authorize(ctx, resp.Header.Get("WWW-Authenticate"), r, c); err != nil {
			return "", err
		}
		if resp, err = r.manifest(ctx, http.MethodHead, authorization); err != nil {
			return "", err
		}
	}
	if resp.StatusCode == http.StatusOK && digestPattern.MatchString(resp.Header.Get("Docker-Content-Digest")) {
		return resp.Header.Get("Docker-Content-Digest"), nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusMethodNotAllowed {
		return "", r.statusError(resp)
	}

	// The header is optional. The digest is the hash of the manifest.
	if resp, err = r.manifest(ctx, http.MethodGet, authorization); err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", r.statusError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", fmt.Errorf("read the manifest from registry %s: %w", r.host, err)
	}
	if len(body) == 0 || len(body) > maxBody {
		return "", fmt.Errorf("registry %s answered with a manifest of %d bytes or more", r.host, len(body))
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (r reference) statusError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("registry %s has no such image", r.host)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("registry %s does not let chorister see this image: is there a pull secret for it?", r.host)
	}
	return fmt.Errorf("registry %s answered with HTTP %d", r.host, resp.StatusCode)
}

func (r reference) manifest(ctx context.Context, method, authorization string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, r.url(), nil)
	if err != nil {
		return nil, fmt.Errorf("not a valid image name: %w", err)
	}
	req.Header.Set("Accept", manifestTypes)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	return do(req, r.host)
}

// do sends a request whose answer is read within the lifetime of its context, which
// also closes the body.
func do(req *http.Request, host string) (*http.Response, error) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var urlErr *url.Error // It quotes the whole URL.
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		var opErr *net.OpError // It names an address, which can be another one on every try.
		if errors.As(err, &opErr) {
			err = opErr.Err
		}
		return nil, fmt.Errorf("can't reach registry %s: %w", host, err)
	}
	context.AfterFunc(req.Context(), func() { _ = resp.Body.Close() })
	return resp, nil
}

var challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

// authorize answers the challenge of a registry: with the credentials themselves, or
// with a token that a service named in the challenge gives for them, or for nothing.
func authorize(ctx context.Context, challenge string, r reference, c *Credentials) (string, error) {
	scheme, rest, _ := strings.Cut(challenge, " ")
	if strings.EqualFold(scheme, "Basic") {
		if c == nil {
			return "", fmt.Errorf("registry %s asks for a password, and there is no pull secret for it", r.host)
		}
		return c.basic(), nil
	}
	params := map[string]string{}
	for _, p := range challengeParam.FindAllStringSubmatch(rest, -1) {
		params[strings.ToLower(p[1])] = p[2]
	}
	realm, err := url.Parse(params["realm"])
	if !strings.EqualFold(scheme, "Bearer") || err != nil || realm.Host == "" {
		return "", fmt.Errorf("registry %s asks for a login of an unknown kind", r.host)
	}
	if realm.Scheme != "https" && !isLocal(realm.Host) {
		return "", fmt.Errorf("registry %s wants the login sent without encryption", r.host)
	}
	query := realm.Query()
	if params["service"] != "" {
		query.Set("service", params["service"])
	}
	query.Set("scope", "repository:"+r.repository+":pull")
	realm.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	if c != nil {
		req.Header.Set("Authorization", c.basic())
	}
	resp, err := do(req, realm.Host)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", r.statusError(resp)
	}
	var token struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&token); err != nil {
		return "", fmt.Errorf("read the token for registry %s: %w", r.host, err)
	}
	if token.Token == "" {
		token.Token = token.AccessToken
	}
	return "Bearer " + token.Token, nil
}

func (c *Credentials) basic() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.username+":"+c.password))
}

// ParsePullSecret reads the data of a secret of type kubernetes.io/dockerconfigjson
// or kubernetes.io/dockercfg.
func ParsePullSecret(data map[string][]byte) ([]Credentials, error) {
	type entry struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Auth     string `json:"auth"`
	}
	config := struct {
		Auths map[string]entry `json:"auths"`
	}{}
	var err error
	if raw, ok := data[".dockerconfigjson"]; ok {
		err = json.Unmarshal(raw, &config)
	} else if raw, ok := data[".dockercfg"]; ok {
		err = json.Unmarshal(raw, &config.Auths)
	}
	if err != nil {
		return nil, errors.New("it is not a valid pull secret") // The error could quote it.
	}
	var credentials []Credentials
	for server, e := range config.Auths {
		if auth, err := base64.StdEncoding.DecodeString(e.Auth); err == nil && e.Username == "" {
			e.Username, e.Password, _ = strings.Cut(string(auth), ":")
		}
		if e.Username == "" {
			continue
		}
		server = strings.TrimPrefix(strings.TrimPrefix(server, "https://"), "http://")
		credentials = append(credentials, Credentials{strings.TrimSuffix(server, "/"), e.Username, e.Password})
	}
	return credentials, nil
}

// matching returns the credentials for the place an image comes from. The server
// can be a host, with * in it, and may go on with the start of the repository.
func matching(credentials []Credentials, r reference) []*Credentials {
	var found []*Credentials
	for i, c := range credentials {
		host, prefix, _ := strings.Cut(c.server, "/")
		if hubName(host) == dockerHub {
			host, prefix = dockerHub, "" // Its entry is called https://index.docker.io/v1/.
		}
		if prefix == "v1" || prefix == "v2" {
			prefix = ""
		}
		if ok, err := path.Match(host, r.host); err != nil || !ok || strings.Count(host, ".") != strings.Count(r.host, ".") {
			continue
		}
		if prefix == "" || r.repository == prefix || strings.HasPrefix(r.repository, prefix+"/") {
			found = append(found, &credentials[i])
		}
	}
	return found
}
