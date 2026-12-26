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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/chorister-dev/chorister/internal/opening"
)

const (
	// dashboardLabel is on the ConfigMaps in chorister's namespace whose *.json files are dashboards that people made.
	dashboardLabel = "chorister.dev/dashboard"
	// conditionDashboards says which of them Grafana gets. It isn't there without any.
	conditionDashboards = "DashboardsLoaded"

	// maxConfigMap is how much Kubernetes takes in one ConfigMap, names of files included.
	maxConfigMap = 1 << 20
)

// goodUID is what a dashboard may call itself, by the documentation of Grafana.
var goodUID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,40}$`)

// dashboardsOfPeople adds the dashboards in the ConfigMaps with dashboardLabel to files, which has those of chorister,
// and says which ones it left out and why. Grafana loads none at all if two of them have one uid or one title, so of
// those the one that was there first stays.
func dashboardsOfPeople(from []corev1.ConfigMap, files map[string]string) (added int, problems []string, err error) {
	const ownDashboard = "the one of chorister"
	size := 0
	uids, titles := map[string]string{}, map[string]string{}
	for name, text := range files {
		size += len(name) + len(text)
		if strings.HasSuffix(name, ".json") {
			_, uid, title, problem := readDashboard(text, "")
			if problem != "" {
				return 0, nil, fmt.Errorf("the dashboard of chorister %s %s", name, problem)
			}
			uids[uid], titles[sameTitle(title)] = ownDashboard, ownDashboard
		}
	}
	slices.SortFunc(from, func(a, b corev1.ConfigMap) int {
		if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	for i := range from {
		cm := &from[i]
		names := dashboardFiles(cm)
		if len(names) == 0 {
			problems = append(problems, fmt.Sprintf("ConfigMap %s has no file whose name ends with .json", cm.Name))
		}
		for _, name := range names {
			where := fmt.Sprintf("%s in ConfigMap %s", name, cm.Name)
			// The name can be longer than a ConfigMap takes, and two can be the same after that.
			sum := fmt.Sprintf("%x", sha256.Sum256([]byte(cm.Name+"/"+name)))
			text, uid, title, problem := readDashboard(cm.Data[name], "people-"+sum[:20])
			file := fmt.Sprintf("people-%.100s-%s.json", cm.Name, sum[:20])
			switch {
			case problem != "":
			case uids[uid] != "":
				problem = fmt.Sprintf("has the same uid (%s) as %s", uid, uids[uid])
			case titles[sameTitle(title)] != "":
				problem = fmt.Sprintf("has the same title (%s) as %s", title, titles[sameTitle(title)])
			case size+len(file)+len(text) > maxConfigMap:
				problem = fmt.Sprintf("doesn't fit: all dashboards together can have 1 MiB, and this one has %d bytes", len(text))
			}
			if problem != "" {
				problems = append(problems, where+" "+problem)
				continue
			}
			size += len(file) + len(text)
			files[file], uids[uid], titles[sameTitle(title)] = text, where, where
			added++
		}
	}
	return added, problems, nil
}

func dashboardFiles(cm *corev1.ConfigMap) []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(cm.Data)), func(name string) bool { return !strings.HasSuffix(name, ".json") })
}

// sameTitle is the same for two titles that nobody could tell apart in the list.
func sameTitle(title string) string { return strings.ToLower(strings.TrimSpace(title)) }

// readDashboard returns the text for Grafana, with its uid and its title. Without a uid it gets this one: Grafana would
// make another at each start, and links to the dashboard would lead nowhere after that.
func readDashboard(text, otherwise string) (out, uid, title, problem string) {
	// Not into a struct: that also takes "Title" for "title", and Grafana doesn't.
	all := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(text), &all); err != nil {
		return "", "", "", "isn't the JSON of a dashboard: " + err.Error()
	}
	for name, value := range map[string]*string{"uid": &uid, "title": &title} {
		if all[name] == nil {
			continue
		}
		if err := json.Unmarshal(all[name], value); err != nil {
			return "", "", "", fmt.Sprintf("has a %s that isn't a text", name)
		}
	}
	switch {
	case strings.TrimSpace(title) == "":
		return "", "", "", "has no title. It has to be the JSON of a dashboard as Grafana exports it, with title at the top"
	case uid != "" && !goodUID.MatchString(uid):
		return "", "", "", "has a uid that Grafana doesn't take: at most 40 letters, digits, - and _"
	case uid != "":
		return text, uid, title, ""
	}
	all["uid"], _ = json.Marshal(otherwise)
	written, err := json.Marshal(all)
	if err != nil {
		return "", "", "", "can't be written: " + err.Error()
	}
	return string(written), otherwise, title, ""
}

// addDashboards does it for the ConfigMaps in chorister's own namespace, where members can write nothing, and says so
// in conditions.
func (r *ChoClusterReconciler) addDashboards(ctx context.Context, conditions *[]metav1.Condition, generation int64, files map[string]string) error {
	list := &corev1.ConfigMapList{}
	if err := r.List(ctx, list, client.InNamespace(Namespace()), client.HasLabels{dashboardLabel}); err != nil {
		return fmt.Errorf("list the ConfigMaps with dashboards: %w", err)
	}
	if len(list.Items) == 0 {
		meta.RemoveStatusCondition(conditions, conditionDashboards)
		return nil
	}
	added, problems, err := dashboardsOfPeople(list.Items, files)
	if err != nil {
		return err
	}
	loaded := metav1.Condition{Type: conditionDashboards, Status: metav1.ConditionTrue, Reason: "Loaded", ObservedGeneration: generation,
		Message: fmt.Sprintf("Dashboards that Grafana gets from ConfigMaps in %s with the label %s: %d", Namespace(), dashboardLabel, added)}
	if len(problems) > 0 {
		loaded.Status, loaded.Reason = metav1.ConditionFalse, "LeftOut"
		loaded.Message += ". Left out: " + opening.Some(problems, "; ")
	}
	setCondition(conditions, loaded)
	return nil
}

// dashboardsChanged lets through what can change the dashboards of people, also when the label goes away.
var dashboardsChanged = func() predicate.Predicate {
	is := func(o client.Object) bool {
		_, labelled := o.GetLabels()[dashboardLabel]
		return labelled && o.GetNamespace() == Namespace()
	}
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return is(e.Object) },
		UpdateFunc:  func(e event.UpdateEvent) bool { return is(e.ObjectOld) || is(e.ObjectNew) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return is(e.Object) },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}()
