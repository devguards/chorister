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
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/ownership"
)

// Production runs what a promotion put there. Webhooks and admission rules keep others from
// editing it, but an administrator can switch those off, and a default in a kind changes every
// component without an edit. So each controller compares, right before it writes a workload.

// notPromoted returns why obj is held if it isn't as a promotion put it there, or as one that runs now does, for its condition Ready. It returns
// nothing for everything outside of production. While the application goes away, which can take days, the requests are gone, and what they put there
// is still on record in the application until its namespace goes.
func notPromoted(ctx context.Context, c client.Client, obj client.Object) (string, error) {
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: obj.GetNamespace()}, ns); err != nil {
		return "", err
	}
	app, domain, err := promotedInto(ctx, c, ns)
	if err == nil && app == nil { // The cache can have the namespace and not yet its application.
		app, domain, err = promotedInto(ctx, liveClient{liveReader{c}}, ns)
	}
	if err != nil {
		return "", err
	}
	if app == nil {
		return withoutApplication(ns), nil
	}
	now, err := promotionContent{{reflect.TypeOf(obj).Elem().Name(), obj}}.summary()
	if err != nil {
		return "", err
	}
	// The cache can have a component and not yet its promotion.
	for _, reader := range []client.Reader{c, liveReader{c}} {
		promoted, err := readPromoted(ctx, reader, app)
		if err != nil {
			return "", err
		}
		if slices.Contains(promoted[domain], now.Resources[0]) {
			return "", nil
		}
	}
	goes := "It goes with the application, once each database has its last backup"
	if _, known := app.Status.Promoted[domain]; !known && app.DeletionTimestamp != nil { // letGo takes that off, too.
		return "Its application is being deleted, and has nothing on record about this, so chorister starts and changes nothing because of it. " + goes, nil
	}
	says := "This isn't what a promotion put into production, so chorister starts and changes nothing because of it. " +
		"What ran before goes on running. Somebody changed it or its kind by hand. "
	if app.DeletionTimestamp != nil {
		return says + "Its application is being deleted, so no promotion puts that right. " + goes, nil
	}
	if !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return d.Name == domain }) {
		return says + "Its domain isn't in the application any more, so no promotion puts that right. It is deleted with its domain, once each database of that has its last backup. " +
			"If somebody still needs it, put the domain back into the application, and promote it", nil
	}
	return says + "The next promotion of this domain puts that right", nil
}

// withoutApplication says why nothing starts in a namespace that is a domain of an application that isn't there, or nothing for any other. Nothing says
// any more what was approved. chorister makes such a namespace only for an application in the same cluster, also if that is the second one of a
// production, and lets the application go only once it deletes the namespace. So somebody took the finalizer off, or made the namespace by hand.
func withoutApplication(ns *corev1.Namespace) string {
	owner := strings.Split(ns.Annotations[ownership.Annotation], "/")
	if len(owner) != 3 || owner[0] != kindApplication {
		return ""
	}
	if ns.DeletionTimestamp != nil {
		return "Its application is gone and its namespace is being deleted, so chorister starts and changes nothing because of it. It goes with the namespace"
	}
	return fmt.Sprintf("Its application %s/%s isn't in this cluster, though this namespace is one of its domains. So nothing says whether this was approved, and chorister starts and changes nothing because of it. "+
		"What ran before goes on running. The network rules of the namespace stay as they are, and nobody repairs them if somebody changes them. "+
		"Create the application again with the same name and namespace, and promote this domain. If nobody needs it any more, delete that application then, "+
		"and this goes with it, once each database has its last backup", owner[1], owner[2])
}

// wrongPlace returns why obj, a component, can't be in its namespace, or nothing.
func wrongPlace(ctx context.Context, c client.Reader, obj client.Object) (string, error) {
	err := ownership.Belongs(ctx, c, obj)
	if !ownership.IsRefused(err) {
		return "", err
	}
	if _, unknown := ownership.PlaceOf(ctx, c, obj.GetNamespace()); unknown != nil {
		return "chorister starts and changes nothing because of this: " + err.Error() +
			". If somebody changed or took off that annotation, chorister puts it back, or says in Ready of the application or the sandbox what to do", nil
	}
	return "chorister starts and changes nothing because of this, as spec.application and spec.domain have to be those of its namespace: " + err.Error() +
		". Nobody can change these two, so delete it, and create it where it belongs", nil
}

// holdUnpromoted says in the status of obj, a component with a workload, that nothing is
// written because of it, if it names another application or domain than that of its namespace, or
// if no promotion put it into production like this. It also keeps on
// record what somebody edited last, for a promotion of it, and looks at what runs, see lookHeld. The caller has to
// go on with the same obj: what it reads again can be something else by then. A result that isn't
// empty means to stop here.
func holdUnpromoted(ctx context.Context, c client.Client, obj client.Object) (ctrl.Result, error) {
	// First, as the answer of the API server replaces obj.
	if err := noteContent(ctx, c, obj); err != nil {
		return ctrl.Result{}, err
	}
	reason := ownership.ReasonWrongNamespace
	message, err := wrongPlace(ctx, c, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	if message == "" {
		if message, err = notPromoted(ctx, c, obj); err != nil || message == "" {
			return ctrl.Result{}, err
		}
		reason = onlyPromoted.reason
	}
	var ready *bool
	var conditions *[]metav1.Condition
	if compute, ok := obj.(*choristerv1alpha1.ChoCompute); ok {
		ready, conditions = &compute.Status.Ready, &compute.Status.Conditions
	} else {
		l := lifecycleOf(obj)
		ready, conditions = l.ready, l.conditions
	}
	again, err := lookHeld(ctx, c, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	*ready = false
	says := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: reason, Message: message, ObservedGeneration: obj.GetGeneration()}
	if lifecycleOf(obj) != nil {
		if err := sayLost(ctx, c, obj, &says, &again); err != nil {
			return ctrl.Result{}, err
		}
	}
	setCondition(conditions, says)
	return ctrl.Result{RequeueAfter: again}, c.Status().Update(ctx, obj)
}
