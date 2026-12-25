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
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/query"
	"github.com/chorister-dev/chorister/internal/vouch"
)

const actionRecordRefused = "ApplicationRecordRefused"

// checkApplications puts on record that an application disappeared without chorister. c must
// not read from a cache.
func checkApplications(ctx context.Context, c client.Reader, logger audit.Logger) error {
	record, ok := logger.(audit.ApplicationRecord)
	if !ok {
		return nil // Without an audit log there is nothing to compare with.
	}
	apps := &choristerv1alpha1.ChoApplicationList{}
	there := func(ctx context.Context) ([]audit.Application, error) {
		if err := c.List(ctx, apps, client.InNamespace(query.ControlPlaneNamespace)); err != nil {
			return nil, err
		}
		all := make([]audit.Application, 0, len(apps.Items))
		for i := range apps.Items {
			app := &apps.Items[i]
			all = append(all, audit.Application{Name: app.Name, UID: string(app.UID), New: !controllerutil.ContainsFinalizer(app, applicationFinalizerName)})
		}
		return all, nil
	}
	gone := func(known audit.Application) audit.Event {
		var replaced *metav1.Time
		state := missingGone
		for i := range apps.Items {
			if apps.Items[i].Name == known.Name {
				replaced, state = &apps.Items[i].CreationTimestamp, missingReplaced
			}
		}
		seen := metav1.NewTime(known.Seen)
		details := goneDetails(&seen, nil, replaced)
		details["uid"], details["state"] = known.UID, state
		app := &choristerv1alpha1.ChoApplication{ObjectMeta: metav1.ObjectMeta{Name: known.Name, Namespace: query.ControlPlaneNamespace, UID: types.UID(known.UID)}}
		return newAuditEvent(app, audit.ActionApplicationGone, auditActorUnknown, auditResultSuccess, details)
	}
	refused := func(claimed []audit.Application) audit.Event {
		names := make([]string, len(claimed))
		for i, app := range claimed {
			names[i] = app.Name
		}
		return audit.Event{ID: rand.Text(), Timestamp: time.Now(), Actor: auditActorUnknown, Action: actionRecordRefused,
			Resource: "ConfigMap/" + audit.HeadName, Namespace: query.ControlPlaneNamespace, Result: auditResultFailure, Details: map[string]string{
				"claimed":          strings.Join(names, ", "),
				"reason":           vouch.NoSeal(time.Now()),
				actorUnknownDetail: actorNotSeenReason,
			}}
	}
	if err := record.CheckApplications(ctx, there, gone, refused); err != nil {
		return fmt.Errorf("compare the applications with those on record: %w", err)
	}
	return nil
}
