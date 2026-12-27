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
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
)

// status.altered has one entry for each object. The application, or the ChoCluster for the monitoring stack, puts it on record for the audit log,
// and that can take a while: it looks at one application after the other, and waits for a log that is away. What somebody else changes meanwhile
// takes the entry, so the one before stays in it until it is on record.
//
// The log gets another event when a field or its value is another one. So whoever writes the same as the one before would be in none. There the one
// before stays in the entry too, although it is on record, and makes it another finding. If that goes on, calm in repeated.go has the log get one
// event every ten minutes, with how often it was. A new time or name counts only if somebody wrote something then: chorister can also just know more
// or less about the same change than at the last look.

const (
	// maxEarlier is how many changes stay in an entry, and maxEarlierText how many bytes each of the names, the values and the writers of one take.
	// All components of a namespace are read at once, and each object has a limit in the API server.
	maxEarlier     = 4
	maxEarlierText = 2 << 10

	// moreEarlier stands for those that chorister had no room for.
	moreEarlier = "more than chorister had room to keep"
)

// keepEarlier puts last, what was known about an object, into one, what was found now, unless last is in one already or on record. Then the time since
// when there is one is that of this change. If one says the same as last, but somebody wrote it since, last goes into it also if it is on record.
func keepEarlier(ctx context.Context, c client.Reader, component client.Object, last, one *choristerv1alpha1.AlteredObject) {
	if last == nil {
		return
	}
	keepShown(last, one)
	same := slices.Equal(last.Fields, one.Fields) && slices.Equal(last.Values, one.Values)
	again := same && wroteSince(*last, *one)
	if !again && hasAll(*last, *one) {
		one.Since, one.Earlier = last.Since, last.Earlier
		return
	}
	recorded := isOnRecord(ctx, c, component, *last)
	if recorded && !again {
		if one.Earlier = nil; same { // chorister only knows something else about who it was.
			one.Since, one.Earlier = last.Since, last.Earlier
		}
		return
	}
	next := choristerv1alpha1.EarlierChange{Fields: shortNames(last.Fields), Values: shortValues(last.Values), By: cutTo(last.By, maxEarlierText), From: last.From, Since: last.Since}
	var all []choristerv1alpha1.EarlierChange
	if !recorded {
		all = slices.Clone(last.Earlier)
	}
	switch {
	case slices.ContainsFunc(all, func(e choristerv1alpha1.EarlierChange) bool { // Two programs that undo each other's changes write the same again and again.
		return e.By == next.By && slices.Equal(e.Fields, next.Fields) && slices.Equal(e.Values, next.Values)
	}):
	case len(all) < maxEarlier:
		all = append(all, next)
	case len(all) == maxEarlier:
		all = append(all, choristerv1alpha1.EarlierChange{Fields: []string{moreEarlier}, Since: next.Since,
			By: "nobody knows any more: they came one after the other, and chorister couldn't put them on record in time"})
	}
	one.Earlier = all
}

// withFinding returns what a component says about what was altered, with one in the place of what was known about the same object.
func withFinding(ctx context.Context, c client.Reader, component client.Object, all []choristerv1alpha1.AlteredObject, one choristerv1alpha1.AlteredObject) []choristerv1alpha1.AlteredObject {
	is := func(o choristerv1alpha1.AlteredObject) bool { return o.Kind == one.Kind && o.Name == one.Name }
	if at := slices.IndexFunc(all, is); at >= 0 {
		keepEarlier(ctx, c, component, all[at].DeepCopy(), &one)
		one.Content, one.Version = contentOfLast(&all[at])
	}
	return append(slices.DeleteFunc(all, is), one)
}

// contentOfLast is what an entry says about the content that was found before. Whoever writes another finding about something else into it, such as
// an owner, keeps that. Otherwise a change that comes then would look like the one before.
func contentOfLast(last *choristerv1alpha1.AlteredObject) (content, version string) {
	if last == nil {
		return "", ""
	}
	return last.Content, last.Version
}

// hasAll says whether one tells all that last does.
func hasAll(last, one choristerv1alpha1.AlteredObject) bool {
	return strings.Contains(one.By, last.By) &&
		!slices.ContainsFunc(last.Fields, func(field string) bool { return !slices.Contains(one.Fields, field) }) &&
		!slices.ContainsFunc(last.Values, func(v choristerv1alpha1.AlteredValue) bool { return !slices.Contains(one.Values, v) })
}

var (
	// notReliedOn is what doubtful in authors.go says after a time.
	notReliedOn = regexp.MustCompile(` \((?:that is still to come|before (?:this object was made|chorister itself wrote this), at \S+Z)` + regexp.QuoteMeta(notRelied))
	// writtenAt finds the end of the name and the time of each one who is named in AlteredObject.By, and whether the time can't be relied on.
	writtenAt = regexp.MustCompile(`\S+ at (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)(\x00?)`)
)

// whoWroteIn returns who wrote by that text, and when, as writtenAt finds it.
func whoWroteIn(by string) [][]string {
	return writtenAt.FindAllStringSubmatch(notReliedOn.ReplaceAllString(cutTo(by, maxBy), "\x00"), -1)
}

// wroteSince says whether one names somebody who wrote after what last tells of, which chorister found at last.Since. Somebody can write any time
// into the record of the API server, so one that can't be relied on hides nobody.
func wroteSince(last, one choristerv1alpha1.AlteredObject) bool {
	from, known := last.Since.UTC().Format(time.RFC3339), map[string]bool{}
	for _, w := range whoWroteIn(last.By) {
		known[strings.TrimSuffix(w[0], "\x00")] = true
		if w[2] == "" {
			from = min(from, w[1]) // by the same clock as those in one
		}
	}
	return slices.ContainsFunc(whoWroteIn(one.By), func(w []string) bool {
		return !known[strings.TrimSuffix(w[0], "\x00")] && (w[2] != "" || w[1] >= from)
	})
}

// staysThere says whether something that is right again has to be in status.altered still: for a while, in case it comes back, and until it is on record.
func staysThere(ctx context.Context, c client.Reader, component client.Object, one choristerv1alpha1.AlteredObject) bool {
	return time.Since(one.Written.Time) < uneditedInterval || !isOnRecord(ctx, c, component, one)
}

// isOnRecord says whether the event about something that was altered is saved. It is if nobody puts it on record, as in a sandbox. If chorister can't
// tell, it isn't: then it can be in the log twice.
func isOnRecord(ctx context.Context, c client.Reader, component client.Object, one choristerv1alpha1.AlteredObject) bool {
	if cluster, ok := component.(*choristerv1alpha1.ChoCluster); ok {
		namespace := ""
		if cluster.Status.Monitoring != nil {
			namespace = cluster.Status.Monitoring.Namespace
		}
		known, _ := stackKnown(cluster)
		return known[one.Kind+"/"+namespace+"/"+one.Name] == alteredObject(one, namespace, "").Object[programsField]
	}
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: component.GetNamespace()}, ns); err != nil {
		return errors.IsNotFound(err)
	}
	kind, rest, _ := strings.Cut(ns.Annotations[ownership.Annotation], "/")
	home, name, _ := strings.Cut(rest, "/")
	if kind != "ChoApplication" {
		return true
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: home, Name: name}, app); err != nil {
		return errors.IsNotFound(err)
	}
	object := alteredOf("", component, one)
	return networkRulesOf(app).Foreign[ruleKey(object)] == ruleState(object)
}

// shortNames returns the names that there is room for, and how many more there are.
func shortNames(names []string) []string {
	room := maxEarlierText
	for i, name := range names {
		if room -= len(name); room < 0 && i > 0 {
			return append(slices.Clone(names[:i]), fmt.Sprintf("%s%d more", andMore, len(names)-i))
		}
	}
	return names
}

// shortValues is that for values.
func shortValues(values []choristerv1alpha1.AlteredValue) []choristerv1alpha1.AlteredValue {
	var short []choristerv1alpha1.AlteredValue
	room := maxEarlierText
	for i, one := range values {
		one.Was, one.Is = diff.Brief(one.Was, one.Is, maxEarlierText/4)
		if room -= len(one.Field) + len(one.Was) + len(one.Is); room < 0 && i > 0 {
			return append(short, choristerv1alpha1.AlteredValue{Field: fmt.Sprintf("%s%d more", andMore, len(values)-i), Is: "without room for their values"})
		}
		short = append(short, one)
	}
	return short
}

func earlierForLog(earlier []choristerv1alpha1.EarlierChange) []any {
	all := make([]any, 0, len(earlier))
	for _, one := range earlier {
		says := map[string]any{"fields": redact.Join(one.Fields, ", "), "by": one.By, "since": one.Since.UTC().Format(time.RFC3339)}
		if len(one.Values) > 0 {
			says["values"] = valuesForLog(one.Values)
		}
		if one.From != nil {
			says["from"] = one.From.UTC().Format(time.RFC3339)
		}
		all = append(all, says)
	}
	return all
}
