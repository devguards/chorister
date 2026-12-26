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

package quantities

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Transport makes all clients of a configuration read our objects through Tame. One object with such a value
// would otherwise stop the controller, and the command line and the page for everybody, because they
// read all objects of a kind at once. Kubernetes' own kinds don't need it: the API server reads those
// with Go itself, so it doesn't get as far as saving one that takes long.
func Transport(config *rest.Config) {
	scheme := runtime.NewScheme()
	if err := choristerv1alpha1.AddToScheme(scheme); err != nil {
		panic(err) // The types are in this program.
	}
	config.Wrap(func(next http.RoundTripper) http.RoundTripper { return &transport{next: next, scheme: scheme} })
}

type transport struct {
	next   http.RoundTripper
	scheme *runtime.Scheme
}

// RoundTrip implements http.RoundTripper.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") ||
		!strings.Contains(req.URL.Path, "/apis/"+choristerv1alpha1.GroupVersion.Group+"/") {
		return resp, err
	}
	if watch := req.URL.Query().Get("watch"); watch == "true" || watch == "1" {
		resp.Body = &events{body: resp.Body, decoder: json.NewDecoder(resp.Body), tame: t.document}
		return resp, nil
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	data = t.document(data)
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
	resp.Header.Del("Content-Length")
	return resp, nil
}

// WrappedRoundTripper implements net.RoundTripperWrapper: client-go looks for what is below, to end connections.
func (t *transport) WrappedRoundTripper() http.RoundTripper { return t.next }

// document does what Tame does for an object, a list of them, or an event of a watch.
func (t *transport) document(data []byte) []byte {
	if !suspicious.Match(data) {
		return data
	}
	var read map[string]json.RawMessage
	if json.Unmarshal(data, &read) != nil {
		return data
	}
	if object, isEvent := read["object"]; isEvent {
		read["object"] = t.document(object)
	} else if items, isList := read["items"]; isList {
		var list []json.RawMessage
		if json.Unmarshal(items, &list) != nil {
			return data
		}
		for i := range list {
			list[i] = t.document(list[i])
		}
		read["items"] = encode(list, items)
	} else {
		var is struct{ APIVersion, Kind string }
		if json.Unmarshal(data, &is) != nil {
			return data
		}
		into, err := t.scheme.New(schema.FromAPIVersionAndKind(is.APIVersion, is.Kind))
		if err != nil {
			return data // An error, or only the metadata.
		}
		tamed, _ := Tame(data, into)
		return tamed
	}
	return encode(read, data)
}

func encode(value any, otherwise []byte) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		return otherwise
	}
	return data
}

// events reads the events of a watch one by one.
type events struct {
	body    io.ReadCloser
	decoder *json.Decoder
	tame    func([]byte) []byte
	rest    []byte
}

// Read implements io.Reader.
func (e *events) Read(p []byte) (int, error) {
	if len(e.rest) == 0 {
		var event json.RawMessage
		if err := e.decoder.Decode(&event); err != nil {
			return 0, err
		}
		e.rest = append(e.tame(event), '\n')
	}
	n := copy(p, e.rest)
	e.rest = e.rest[n:]
	return n, nil
}

// Close implements io.Closer.
func (e *events) Close() error { return e.body.Close() }
