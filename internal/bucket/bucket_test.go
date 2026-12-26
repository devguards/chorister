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

package bucket

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// The example "GET Bucket (List Objects)" in the documentation of Amazon.
func TestSign(t *testing.T) {
	request, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
	Bucket{AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}.
		sign(request, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	const want = "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
	if got := request.Header.Get("Authorization"); !strings.HasSuffix(got, want) {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestList(t *testing.T) {
	all := []string{"a/1", "a/2", "a/3", "a/4 5", "b/1"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.URL.Path != "/safe" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=me/") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, "<Error><Code>AccessDenied</Code></Error>")
			return
		}
		var found strings.Builder
		n := 0
		for _, name := range all {
			if strings.HasPrefix(name, query.Get("prefix")) && name > query.Get("start-after") && n < 2 {
				_, _ = fmt.Fprintf(&found, "<Contents><Key>%s</Key><LastModified>2026-12-26T14:30:00.250Z</LastModified><Size>7</Size></Contents>", name)
				n++
			}
		}
		_, _ = fmt.Fprintf(w, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>%t</IsTruncated>%s</ListBucketResult>`, n == 2, found.String())
	}))
	defer server.Close()

	b := Bucket{Endpoint: server.URL, Name: "safe", AccessKey: "me", SecretKey: "x"}
	got, err := b.List(t.Context(), "a/", "a/1")
	at := time.Date(2026, 12, 26, 14, 30, 0, 250e6, time.UTC)
	if want := []File{{"a/2", 7, at}, {"a/3", 7, at}, {"a/4 5", 7, at}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}
	b.Name = "other"
	if _, err := b.List(t.Context(), "", ""); err == nil || !strings.Contains(err.Error(), "403 Forbidden AccessDenied") {
		t.Errorf("got %v", err)
	}
	server.Close()
	if _, err := b.List(t.Context(), "", ""); err == nil || !strings.Contains(err.Error(), " doesn't answer: ") || strings.Contains(err.Error(), "prefix") {
		t.Errorf("got %v", err)
	}
}

func TestListIsWhole(t *testing.T) {
	n := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n++
		_, _ = fmt.Fprintf(w, `<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>a/%03d</Key></Contents></ListBucketResult>`, n)
	}))
	defer server.Close()
	if got, err := (Bucket{Endpoint: server.URL, Name: "safe"}).List(t.Context(), "a/", ""); err == nil || got != nil {
		t.Errorf("got %d names, %v: whoever counts them takes the rest for missing", len(got), err)
	}
	n = 0
	err := (Bucket{Endpoint: server.URL, Name: "safe"}).Each(t.Context(), "a/", "", func(file File) bool { return file.Name != "a/003" })
	if err != nil || n != 3 {
		t.Errorf("read %d pages, %v: what it looks for is on the third", n, err)
	}
}
