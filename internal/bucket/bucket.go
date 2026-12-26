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

// Package bucket lists what is in a bucket that speaks the protocol of Amazon S3.
package bucket

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Bucket is where it is, and the key that opens it.
type Bucket struct {
	Endpoint, Name, Region string
	AccessKey, SecretKey   string
}

// client goes to no other address than the one in the ChoCluster.
var client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// maxPages is how many times 1000 names List reads. With more it fails, because half a list says that the rest is missing.
const maxPages = 50

// File is what the bucket says of one.
type File struct {
	Name string `xml:"Key"`
	Size int64
	// LastModified is when all of it was there, by the clock of the bucket.
	LastModified time.Time
}

// List returns what is under prefix and comes after the name after, in the order of the names.
func (b Bucket) List(ctx context.Context, prefix, after string) (files []File, err error) {
	err = b.Each(ctx, prefix, after, func(file File) bool {
		files = append(files, file)
		return true
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// Each calls see with each file that List would return, until that says false. So it can find something in a folder that has
// more files than List reads.
func (b Bucket) Each(ctx context.Context, prefix, after string, see func(File) bool) error {
	for range maxPages {
		query := url.Values{"list-type": {"2"}, "prefix": {prefix}, "start-after": {after}}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet,
			strings.TrimSuffix(b.Endpoint, "/")+"/"+b.Name+"?"+encode(query), nil)
		if err != nil {
			return err
		}
		b.sign(request, time.Now())
		page, err := read(request)
		if err != nil {
			return err
		}
		for _, file := range page.Contents {
			if !see(file) {
				return nil
			}
			after = file.Name
		}
		if !page.IsTruncated || len(page.Contents) == 0 {
			return nil
		}
	}
	return fmt.Errorf("there are more than %d files", maxPages*1000)
}

type page struct {
	IsTruncated bool
	Contents    []File
}

func read(request *http.Request) (*page, error) {
	response, err := client.Do(request)
	if failed := (*url.Error)(nil); errors.As(err, &failed) { // Without the whole query.
		return nil, fmt.Errorf("%s doesn't answer: %w", request.URL.Host, failed.Err)
	} else if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		said := struct{ Code string }{}
		_ = xml.Unmarshal(body, &said)
		return nil, fmt.Errorf("it answered %s", strings.TrimSpace(response.Status+" "+said.Code))
	}
	found := &page{}
	if err := xml.Unmarshal(body, found); err != nil {
		return nil, fmt.Errorf("it doesn't answer like an S3 bucket: %w", err)
	}
	return found, nil
}

// encode writes a query as the signature wants it: sorted, and with %20 for a space.
func encode(query url.Values) string { return strings.ReplaceAll(query.Encode(), "+", "%20") }

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // SHA-256 of an empty body.

// sign adds the signature of Amazon, version 4, for a request without a body.
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
func (b Bucket) sign(request *http.Request, now time.Time) {
	region := b.Region
	if region == "" {
		region = "us-east-1" // What storages without regions take.
	}
	at := now.UTC().Format("20060102T150405Z")
	scope := at[:8] + "/" + region + "/s3/aws4_request"
	request.Header.Set("x-amz-date", at)
	request.Header.Set("x-amz-content-sha256", emptyHash)
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{request.Method, request.URL.EscapedPath(), request.URL.RawQuery,
		"host:" + request.URL.Host, "x-amz-content-sha256:" + emptyHash, "x-amz-date:" + at, "", signed, emptyHash}, "\n")
	hash := sha256.Sum256([]byte(canonical))
	key := []byte("AWS4" + b.SecretKey)
	for _, part := range []string{at[:8], region, "s3", "aws4_request"} {
		key = mac(key, part)
	}
	signature := hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256\n"+at+"\n"+scope+"\n"+hex.EncodeToString(hash[:])))
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+b.AccessKey+"/"+scope+",SignedHeaders="+signed+",Signature="+signature)
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}
