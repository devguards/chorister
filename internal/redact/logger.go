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
package redact

import (
	"encoding/json"
	"errors"

	"github.com/go-logr/logr"
)

// Logger returns a logger that takes out of all that it gets what looks like a secret. What chorister logs for itself
// can also have one: the API server warns about a pod with the whole address of a probe, and refuses an object with
// the value that it doesn't like.
func Logger(to logr.Logger) logr.Logger {
	if to.GetSink() == nil {
		return to
	}
	return to.WithSink(sink{to.GetSink()})
}

type sink struct{ logr.LogSink }

// Init passes on that there is one more call in between.
func (s sink) Init(info logr.RuntimeInfo) {
	info.CallDepth++
	s.LogSink.Init(info)
}

func (s sink) Info(level int, message string, keysAndValues ...any) {
	s.LogSink.Info(level, forLog("", message), loggedValues(keysAndValues)...)
}

func (s sink) Error(err error, message string, keysAndValues ...any) {
	s.LogSink.Error(loggedError(err), forLog("", message), loggedValues(keysAndValues)...)
}

func (s sink) WithValues(keysAndValues ...any) logr.LogSink {
	return sink{s.LogSink.WithValues(loggedValues(keysAndValues)...)}
}

func (s sink) WithName(name string) logr.LogSink { return sink{s.LogSink.WithName(name)} }

// WithCallDepth is for helpers that log for somebody else.
func (s sink) WithCallDepth(depth int) logr.LogSink {
	if deeper, ok := s.LogSink.(logr.CallDepthLogSink); ok {
		return sink{deeper.WithCallDepth(depth)}
	}
	return s
}

// forLog is inField for the log of chorister itself. There a name such as oidc:ada@example.com may go, which looks like a login.
func forLog(field, text string) string { return hideLogins(inField(place{field: field}, text)) }

func loggedError(err error) error {
	if err == nil {
		return nil
	}
	if text := err.Error(); forLog("", text) != text {
		return errors.New(forLog("", text))
	}
	return err
}

func loggedValues(all []any) []any {
	clean := make([]any, len(all))
	for i, value := range all {
		field := ""
		if i%2 == 1 {
			field, _ = all[i-1].(string)
		}
		switch v := value.(type) {
		case string:
			clean[i] = forLog(field, v)
			if namesSecret(field) && v != "" && !saysHow(field, v) {
				clean[i] = Hidden
			}
		case error:
			clean[i] = loggedError(v)
		default:
			clean[i] = value
			// Whatever it is, the text of it is what would be written.
			if data, err := json.Marshal(value); err == nil && len(data) > 0 {
				var is any
				if json.Unmarshal(data, &is) == nil {
					if shown, err := json.Marshal(Runs(map[string]any{field: is})); err == nil {
						before, _ := json.Marshal(map[string]any{field: is})
						if string(before) != string(shown) {
							clean[i] = string(shown)
						}
					}
				}
			}
		}
	}
	return clean
}
