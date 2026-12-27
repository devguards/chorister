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
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	actionVolumeLost    = "ProductionVolumeLost"
	actionVolumeSettled = "ProductionVolumeSettled"

	// The same for the SGCluster of a database.
	actionDatabaseLost    = "ProductionDatabaseLost"
	actionDatabaseSettled = "ProductionDatabaseSettled"

	volumeDeleted = "was deleted"
	volumeLost    = "has no volume behind it any more"
	volumeOther   = "has another volume behind it"

	kindClaim    = "PersistentVolumeClaim"
	kindDatabase = "ChoDatabase"
	kindCache    = "ChoCache"
	kindStorage  = "ChoStorage"

	// expiredAnnotation is on the volume claims of a component that is Deletable, and on those
	// that a promotion left behind when their own time is over. The rule "volumes" lets others
	// delete only those, Kubernetes included.
	expiredAnnotation = "chorister.dev/expired"
)

// volumeChanges are those that findVolumes looks at.
var volumeChanges = builder.WithPredicates(predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		was, ok := e.ObjectOld.(*corev1.PersistentVolumeClaim)
		is, ok2 := e.ObjectNew.(*corev1.PersistentVolumeClaim)
		return ok && ok2 && (was.UID != is.UID || was.Status.Phase != is.Status.Phase || was.Spec.VolumeName != is.Spec.VolumeName ||
			was.DeletionTimestamp.IsZero() != is.DeletionTimestamp.IsZero())
	},
})

// findVolumes compares the volumes of the components in a domain, and the SGClusters of its
// databases, with those on record, and puts new ones on record. before and after are the components on record before and after
// content was read. What a promotion works on right now is left for later.
func (l *componentsLost) findVolumes(ctx context.Context, c client.Reader, app *choristerv1alpha1.ChoApplication, domain string, before, after []choristerv1alpha1.PromotedComponent, content promotionContent) error {
	namespace := app.Name + "-" + domain
	seen := metav1.NewTime(time.Now().Add(-cacheLag))
	list := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	claims := map[string]client.Object{}
	for i := range list.Items {
		claims[kindClaim+"/"+namespace+"/"+list.Items[i].Name] = &list.Items[i]
	}
	for _, component := range after {
		owner := componentKey(app.Name, domain, component.PromotedResource)
		mine := map[string]choristerv1alpha1.PromotedVolume{}
		for key, was := range app.Status.Volumes {
			if was.Component == owner {
				mine[key] = was
			}
		}
		if l.changing[owner] || !slices.ContainsFunc(before, component.Same) {
			for key, was := range mine {
				l.volumes[key], l.changing[key] = was, true
			}
			continue
		}
		obj := content.get(component.Kind, component.Name)
		if obj != nil {
			kept := lifecycleOf(obj)
			if kept == nil {
				continue
			}
			for key, object := range claims {
				claim, ok := object.(*corev1.PersistentVolumeClaim)
				if _, known := mine[key]; ok && !known && kept.isVolume(claim) {
					mine[key] = choristerv1alpha1.PromotedVolume{Component: owner}
				}
			}
			if db, ok := obj.(*choristerv1alpha1.ChoDatabase); ok {
				key := sgClusterGVK.Kind + "/" + namespace + "/" + sgClusterName(db)
				if _, known := mine[key]; !known {
					mine[key] = choristerv1alpha1.PromotedVolume{Component: owner}
				}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(mine)) {
			was := mine[key]
			if gaveUp(obj, was.UID) {
				was = choristerv1alpha1.PromotedVolume{Component: owner} // chorister deletes it itself. The next one counts.
			}
			claim, _ := claims[key].(*corev1.PersistentVolumeClaim)
			if claim != nil && obj != nil && !usesClaim(obj, key) && content.uses(claim) {
				continue // It belongs to another component with the same name now.
			}
			if db, ok := obj.(*choristerv1alpha1.ChoDatabase); ok && claim != nil && isEarlier(db, claim, false) {
				continue // It belongs to a database that had this name before, and goes with it.
			}
			if name, ok := strings.CutPrefix(key, sgClusterGVK.Kind+"/"+namespace+"/"); ok {
				cluster, err := clusterNow(ctx, c, client.ObjectKey{Namespace: namespace, Name: name})
				if err != nil {
					return err
				}
				if cluster != nil {
					claims[key] = cluster
				}
			}
			now, err := volumeNow(ctx, c, claims[key])
			if err != nil {
				return err
			}
			said, reported := app.Status.Missing[key]
			if was.UID == "" || reported && component.Request != was.Request {
				// Seen for the first time, or a promotion has put the component there again since.
				if now != nil {
					now.Component, now.Request, now.SeenAt = owner, component.Request, &seen
					if made := claims[key].GetCreationTimestamp(); seen.Before(&made) {
						now.SeenAt = &made
					}
					now.DeletableAfter = was.DeletableAfter
					noteLeft(app, component, obj, key, now)
					l.volumes[key] = *now
					l.markLeft(claim, now)
					continue
				}
				if was.UID == "" || !usesClaim(obj, key) {
					continue // It has no volume yet, or needs none under this name any more.
				}
			}
			noteLeft(app, component, obj, key, &was)
			l.markLeft(claim, &was)
			// If a promotion made the component again since the volume was seen, a loss found only now is one of
			// the component before it. The new one begins with what is there now.
			anew := false
			if obj != nil && was.SeenAt != nil && was.Request != component.Request {
				made := obj.GetCreationTimestamp()
				anew = was.SeenAt.Before(&made)
			}
			if one := volumeLoss(component, &was, claims[key], now); one != nil {
				if anew {
					one.component.Request = was.Request
				} else if !reported {
					was.Request = component.Request
				}
				if one.state == volumeDeleted && said == missingReplaced && deletesItself(obj, key) {
					one.state = said // What came in its place is what goes now. It is on record as lost already.
					was.Last = ""
				}
				one.second(claims[key], &was, said)
				one.domain = domain
				l.losses[key] = *one
			} else if anew { // It outlived the other one, so from now on it is a loss of this one.
				made := obj.GetCreationTimestamp()
				was.Request, was.SeenAt = component.Request, &made
			}
			l.volumes[key] = was
		}
	}
	return nil
}

// noteLeft says on volume until when chorister keeps it, if obj, the component in production,
// doesn't use it any more, and forgets that if it does. The time counts from the promotion.
func noteLeft(app *choristerv1alpha1.ChoApplication, component choristerv1alpha1.PromotedComponent, obj client.Object, key string, volume *choristerv1alpha1.PromotedVolume) {
	switch {
	case obj == nil:
	case usesClaim(obj, key):
		volume.DeletableAfter = nil
	case volume.DeletableAfter == nil:
		from := metav1.Now()
		if component.SeenAt != nil {
			from = *component.SeenAt
		}
		volume.DeletableAfter = &metav1.Time{Time: from.Add(archiveRetention(app))}
	}
}

func over(until *metav1.Time) bool {
	return until != nil && !time.Now().Before(until.Time)
}

// markLeft notes that claim, which a promotion left behind, needs the annotation that its time
// is over. If the component uses it again, markVolumes takes that off.
func (l *componentsLost) markLeft(claim *corev1.PersistentVolumeClaim, volume *choristerv1alpha1.PromotedVolume) {
	if claim != nil && claim.DeletionTimestamp == nil && claim.Annotations[expiredAnnotation] == "" && over(volume.DeletableAfter) {
		l.marks = append(l.marks, claim)
	}
}

// usesDisk says whether obj keeps its data on a volume claim, or on the SGCluster of a database.
func usesDisk(obj client.Object) bool {
	switch o := obj.(type) {
	case *choristerv1alpha1.ChoCache:
		return cachePersists(o)
	case *choristerv1alpha1.ChoQueue:
		return o.Spec.Type != "streaming"
	case *choristerv1alpha1.ChoStorage:
		return o.Spec.Variant != "object"
	}
	return true
}

// usesClaim says whether obj keeps data on that one of its claims with this name or key. A
// cache that a promotion gave fewer replicas leaves the claims of the others behind.
func usesClaim(obj client.Object, key string) bool {
	if !usesDisk(obj) {
		return false
	}
	cache, ok := obj.(*choristerv1alpha1.ChoCache)
	if !ok {
		return true
	}
	number, err := strconv.Atoi(key[strings.LastIndex(key, "-")+1:])
	return err != nil || number < int(cacheReplicas(cache))
}

// uses says whether any component in content keeps data on claim. A queue and a cache with
// the same name would have the same claims.
func (content promotionContent) uses(claim *corev1.PersistentVolumeClaim) bool {
	return slices.ContainsFunc(content, func(r promotedResource) bool {
		l := lifecycleOf(r.object)
		return l != nil && l.isVolume(claim) && usesClaim(r.object, claim.Name)
	})
}

// claimChanges says which volume claims in production the promotion of content leaves behind,
// and with the data on which ones that are there already something starts. What becomes of the claims
// of a database is up to StackGres. app says whose data that is; without it, nobody is named.
func (content promotionContent) claimChanges(ctx context.Context, target client.Reader, app *choristerv1alpha1.ChoApplication, namespace string, production promotionContent) (leaves []choristerv1alpha1.LeftClaim, starts []choristerv1alpha1.FoundClaim, err error) {
	claims := &corev1.PersistentVolumeClaimList{}
	if err := target.List(ctx, claims, client.InNamespace(namespace)); err != nil {
		return nil, nil, fmt.Errorf("list volume claims: %w", err)
	}
	slices.SortFunc(claims.Items, func(a, b corev1.PersistentVolumeClaim) int { return strings.Compare(a.Name, b.Name) })
	until, known := metav1.Now(), map[string]choristerv1alpha1.PromotedVolume{}
	if app != nil {
		until, known = metav1.NewTime(until.Add(archiveRetention(app))), app.Status.Volumes
	}
	for _, r := range content {
		l, there := lifecycleOf(r.object), production.get(r.kind, r.object.GetName())
		if l == nil || r.kind == kindDatabase {
			continue
		}
		component := r.kind + "/" + r.object.GetName()
		for i := range claims.Items {
			claim := &claims.Items[i]
			if !l.isVolume(claim) || claim.DeletionTimestamp != nil {
				continue
			}
			before, after := there != nil && usesClaim(there, claim.Name), usesClaim(r.object, claim.Name)
			switch {
			case before && !after && !content.uses(claim) && claim.Spec.VolumeName != "":
				leaves = append(leaves, choristerv1alpha1.LeftClaim{Component: component, Claim: claim.Name, DeletableAfter: until})
			case after && (!before || lifecycleOf(there).archived()):
				found := choristerv1alpha1.FoundClaim{Component: component, Claim: claim.Name, UID: string(claim.UID), CreatedAt: claim.CreationTimestamp}
				if volume, ok := known[kindClaim+"/"+namespace+"/"+claim.Name]; ok && volume.UID == found.UID {
					found.DataOf = strings.Replace(volume.Component, "/"+namespace+"/", "/", 1)
				}
				starts = append(starts, found)
			}
		}
	}
	return leaves, starts, nil
}

// clusterNow returns the SGCluster of a database, or nil if there is none. Like all that is
// unstructured it comes from the API server and not from the cache.
func clusterNow(ctx context.Context, c client.Reader, key client.ObjectKey) (client.Object, error) {
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(sgClusterGVK)
	if err := c.Get(ctx, key, cluster); apierrors.IsNotFound(err) || isNoMatchError(err) {
		return nil, nil // Whoever deletes the kind deletes all of them.
	} else if err != nil {
		return nil, fmt.Errorf("read SGCluster %s: %w", key.Name, err)
	}
	return cluster, nil
}

// volumeNow returns the volume behind object, which is a claim or an SGCluster, or nil if there is none.
func volumeNow(ctx context.Context, c client.Reader, object client.Object) (*choristerv1alpha1.PromotedVolume, error) {
	if object == nil || object.GetDeletionTimestamp() != nil {
		return nil, nil
	}
	claim, ok := object.(*corev1.PersistentVolumeClaim)
	if !ok {
		return &choristerv1alpha1.PromotedVolume{UID: string(object.GetUID())}, nil
	}
	if claim.Status.Phase != corev1.ClaimBound || claim.Spec.VolumeName == "" {
		return nil, nil
	}
	// Unstructured, so that it comes from the API server and nothing keeps all volumes of the cluster.
	volume := &unstructured.Unstructured{}
	volume.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("PersistentVolume"))
	if err := c.Get(ctx, client.ObjectKey{Name: claim.Spec.VolumeName}, volume); apierrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("read the volume of claim %s: %w", claim.Name, err)
	}
	return &choristerv1alpha1.PromotedVolume{UID: string(claim.UID), Volume: volume.GetName(), VolumeUID: string(volume.GetUID())}, nil
}

// volumeLoss returns nil if claim, or the SGCluster, still has the volume on record.
func volumeLoss(component choristerv1alpha1.PromotedComponent, was *choristerv1alpha1.PromotedVolume, claim client.Object, now *choristerv1alpha1.PromotedVolume) *loss {
	one := lossOf(component, nil) // for whether its time is over
	one.volume = was
	if was.DeletableAfter != nil {
		one.expired = over(was.DeletableAfter) // It has a time of its own.
	}
	switch {
	case claim == nil:
		one.state = volumeDeleted
	case string(claim.GetUID()) != was.UID:
		created := claim.GetCreationTimestamp()
		one.state, one.replaced = missingReplaced, &created
	case claim.GetDeletionTimestamp() != nil:
		one.state, one.deleted, one.there = volumeDeleted, claim.GetDeletionTimestamp(), claim
	case now == nil:
		one.state = volumeLost
	case now.VolumeUID != was.VolumeUID:
		one.state = volumeOther
	default:
		return nil
	}
	return one
}

// second says which one the loss is about if it isn't the one on record, but what came in its place, and keeps on record what is there now.
func (one *loss) second(claim client.Object, was *choristerv1alpha1.PromotedVolume, said string) {
	one.last = was.Last
	if one.state != missingReplaced || claim == nil {
		return
	}
	now := string(claim.GetUID())
	one.again = was.Last != "" && was.Last != now && said == missingReplaced // It went and the next one came between two looks.
	was.Last = now
}

// promotedInto returns the application that a namespace is a domain of, and which, or nil. It
// goes by what chorister wrote on the namespace: anybody can write a name into a component.
func promotedInto(ctx context.Context, c client.Reader, ns *corev1.Namespace) (*choristerv1alpha1.ChoApplication, string, error) {
	owner := strings.Split(ns.Annotations[ownership.Annotation], "/")
	if len(owner) != 3 || owner[0] != kindApplication {
		return nil, "", nil
	}
	app := &choristerv1alpha1.ChoApplication{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: owner[1], Name: owner[2]}, app); err != nil {
		return nil, "", client.IgnoreNotFound(err)
	}
	return app, strings.TrimPrefix(ns.Name, app.Name+"-"), nil
}

// recordOf returns the application that the namespace of obj is a domain of, and what it has on
// record about obj. Both can be nil: nothing in a sandbox is on record.
func recordOf(ctx context.Context, c client.Reader, ns *corev1.Namespace, obj client.Object) (*choristerv1alpha1.ChoApplication, *choristerv1alpha1.PromotedComponent, error) {
	app, domain, err := promotedInto(ctx, c, ns)
	if app == nil {
		return nil, nil, err
	}
	kind := lifecycleOf(obj).kind
	last := app.Status.Promoted[domain]
	at := slices.IndexFunc(last.Resources, func(r choristerv1alpha1.PromotedComponent) bool { return r.Kind == kind && r.Name == obj.GetName() })
	if at < 0 {
		return app, nil, nil
	}
	return app, &last.Resources[at], nil
}

// claimsOf returns the volume claims with the data of obj, also those that it doesn't use any
// more. What another component in content, which is what the namespace has, uses isn't among them.
func (content promotionContent) claimsOf(ctx context.Context, c client.Reader, obj client.Object) ([]corev1.PersistentVolumeClaim, error) {
	l := lifecycleOf(obj)
	others := slices.DeleteFunc(slices.Clone(content), func(r promotedResource) bool { return r.kind == l.kind && r.object.GetName() == obj.GetName() })
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil, fmt.Errorf("list volume claims: %w", err)
	}
	return slices.DeleteFunc(claims.Items, func(claim corev1.PersistentVolumeClaim) bool { return !l.isVolume(&claim) || others.uses(&claim) }), nil
}

// lostData names what obj, a component in production, had its data on, if that isn't there any
// more as the last promotion of it left it. It goes by what the application has on record. A
// later promotion takes what is there then, so the loss counts until that has copied obj. going is
// what somebody deleted and what is still there, because a pod uses it for instance: somebody can still save that.
func lostData(ctx context.Context, c client.Reader, obj client.Object) (gone, going string, err error) {
	ns := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: obj.GetNamespace()}, ns); err != nil {
		return "", "", client.IgnoreNotFound(err)
	}
	app, component, err := recordOf(ctx, c, ns, obj)
	if err != nil || component == nil {
		return "", "", err
	}
	uses := func(volume choristerv1alpha1.PromotedVolume) bool {
		// What the component doesn't use any more doesn't keep it from running.
		return volume.DeletableAfter == nil && volume.Component == lifecycleOf(obj).kind+"/"+obj.GetNamespace()+"/"+obj.GetName()
	}
	// The data of a database is on its claims. The next SGCluster takes those that are still there.
	claimsThere := false
	for key, volume := range app.Status.Volumes {
		_, missing := app.Status.Missing[key]
		claimsThere = claimsThere || uses(volume) && !missing && volume.UID != "" && strings.HasPrefix(key, kindClaim+"/")
	}
	// Each instance of one with ha has all of it on its own claim. Without ha, a second claim is of an instance that is gone.
	db, ok := obj.(*choristerv1alpha1.ChoDatabase)
	twice := ok && db.Spec.HA
	var lost, goes []string
	for _, key := range slices.Sorted(maps.Keys(app.Status.Missing)) {
		if claimsThere && (twice || strings.HasPrefix(key, sgClusterGVK.Kind+"/")) {
			continue
		}
		if volume, ok := app.Status.Volumes[key]; ok && uses(volume) && volume.Request == component.Request {
			until, err := goesWhen(ctx, c, key, volume, app.Status.Missing[key])
			if err != nil {
				return "", "", err
			}
			if until != "" {
				goes = append(goes, ruleName(key)+" was deleted, and it goes "+until)
				continue
			}
			lost = append(lost, ruleName(key)+" "+app.Status.Missing[key])
		}
	}
	return joinMessages(lost), joinMessages(goes), nil
}

// claimInUse is the finalizer that Kubernetes takes off a volume claim when no pod uses it any more.
const claimInUse = "kubernetes.io/pvc-protection"

// goesWhen says when the claim or the SGCluster that somebody deleted goes, or nothing if it is gone.
func goesWhen(ctx context.Context, c client.Reader, key string, was choristerv1alpha1.PromotedVolume, state string) (string, error) {
	if state != volumeDeleted {
		return "", nil
	}
	kind, rest, _ := strings.Cut(key, "/")
	namespace, name, _ := strings.Cut(rest, "/")
	var there client.Object = &corev1.PersistentVolumeClaim{}
	if at := (client.ObjectKey{Namespace: namespace, Name: name}); kind == kindClaim {
		if err := c.Get(ctx, at, there); apierrors.IsNotFound(err) {
			return "", nil
		} else if err != nil {
			return "", fmt.Errorf("read volume claim %s: %w", name, err)
		}
	} else if cluster, err := clusterNow(ctx, c, at); cluster == nil || err != nil {
		return "", err
	} else {
		there = cluster
	}
	finalizers := there.GetFinalizers()
	switch {
	case there.GetDeletionTimestamp() == nil || string(there.GetUID()) != was.UID || len(finalizers) == 0:
		return "", nil
	case slices.Equal(finalizers, []string{claimInUse}):
		return "when no pod uses it any more", nil
	}
	return "when these finalizers are off: " + redact.Join(finalizers, ", "), nil
}

// saveIt follows what of the data is being deleted.
const saveIt = "Nobody can take that back. Save the data before, and leave the pods alone until then"

// sayLost makes the condition Ready of a component False if its data is lost or being deleted, see lostData. again is when to look
// again: nothing wakes chorister when a claim is gone.
func sayLost(ctx context.Context, c client.Reader, obj client.Object, ready *metav1.Condition, again *time.Duration) error {
	lost, going, err := lostData(ctx, c, obj)
	if err != nil || lost == "" && going == "" {
		return err
	}
	var says []string
	reason := "DataLost"
	if lost != "" {
		says = append(says, "Its data is lost: "+lost+". It counts as lost until a promotion puts the component there again")
	}
	if going != "" {
		says, *again = append(says, "Its data is still there, but not for long: "+going+". "+saveIt), uneditedInterval
		if lost == "" {
			reason = "DataBeingDeleted"
		}
	}
	if ready.Status == metav1.ConditionFalse {
		says = append(says, ready.Message)
	}
	ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, reason, redact.Join(says, ". ")
	return nil
}

// losesData lets through the moment when an application finds data lost, and when a promotion
// may have settled that. It wakes the components, which say so.
var losesData = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		was, ok := e.ObjectOld.(*choristerv1alpha1.ChoApplication)
		is, ok2 := e.ObjectNew.(*choristerv1alpha1.ChoApplication)
		return ok && ok2 && (!maps.Equal(was.Status.Missing, is.Status.Missing) ||
			len(is.Status.Missing) > 0 && !equality.Semantic.DeepEqual(was.Status.Promoted, is.Status.Promoted))
	},
}

// componentWakers are the changes of an application that matter to what holds data.
var componentWakers = builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, getsOnRecord, comesInForce, losesData))

// holderDetail is the detail of an event that names what had the data.
func holderDetail(key string) string {
	if strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
		return "sgCluster"
	}
	return "claim"
}

// volumeSettledEvent says why the volume that was on record doesn't count as lost any more.
// now is what is on record from now on, if there is anything.
func volumeSettledEvent(app *choristerv1alpha1.ChoApplication, key string, was, now choristerv1alpha1.PromotedVolume, there bool) audit.Event {
	action, what := actionVolumeSettled, "volume"
	if strings.HasPrefix(key, sgClusterGVK.Kind+"/") {
		action, what = actionDatabaseSettled, sgClusterGVK.Kind
	}
	how := "it is there again, with the volume that it had"
	switch {
	case there && (now.UID != was.UID || now.VolumeUID != was.VolumeUID):
		how = "promotion " + now.Request + " put the component there since, with the " + what + " that is there now. chorister can't tell what is on it"
	case !there:
		how = howSettled(app, was.Component)
		if strings.HasPrefix(how, "it is there") {
			how = "the component doesn't use this volume any more"
		}
	}
	settled := settledBy(app, key, how)
	settled.Action = action
	settled.Details[holderDetail(key)], settled.Details["component"] = ruleName(key), ruleName(was.Component)
	return settled
}

// markVolumes says on the volume claims that obj uses whether its time in the archive is over.
// Those that it left behind have a time of their own, see markLeft.
func markVolumes(ctx context.Context, c client.Client, obj client.Object) error {
	l := lifecycleOf(obj)
	if !usesDisk(obj) {
		return nil
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(obj.GetNamespace())); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	for i := range claims.Items {
		claim := &claims.Items[i]
		if _, marked := claim.Annotations[expiredAnnotation]; !l.isVolume(claim) || !usesClaim(obj, claim.Name) || marked == (*l.state == lifecycleDeletable) {
			continue
		}
		if db, ok := obj.(*choristerv1alpha1.ChoDatabase); ok && isEarlier(db, claim, false) {
			continue // Without the mark, Kubernetes may not collect it: see the policy "volumes".
		}
		if err := switchMark(ctx, c, claim); err != nil {
			return err
		}
	}
	return nil
}

// dropDeadOwners takes the owners that aren't there any more off the volume claims of a database.
// If its SGCluster was lost, the claims keep the StatefulSet of that one as their controller.
// The next one can't own them then, and StackGres' work on the database fails at each round.
// In the archive, Kubernetes would delete the data for that before its time. Those of a database that somebody deletes before
// it was archived keep theirs: without an owner, nobody would collect them. With an archived one, chorister does, see expiredClaims.
func dropDeadOwners(ctx context.Context, c client.Client, db *choristerv1alpha1.ChoDatabase, sandbox bool) error {
	claims := &corev1.PersistentVolumeClaimList{}
	if err := c.List(ctx, claims, client.InNamespace(db.Namespace)); err != nil {
		return fmt.Errorf("list volume claims: %w", err)
	}
	ofDatabase := validation.ClaimOfDatabase(db)
	dead := func(owner metav1.OwnerReference) (bool, error) {
		if owner.Kind != "StatefulSet" && owner.Kind != sgClusterGVK.Kind {
			return false, nil
		}
		there := &unstructured.Unstructured{} // Past the cache, which may not know a new one yet.
		there.SetAPIVersion(owner.APIVersion)
		there.SetKind(owner.Kind)
		err := c.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: owner.Name}, there)
		if apierrors.IsNotFound(err) || isNoMatchError(err) { // Whoever deletes the kind deletes all of them.
			return true, nil
		}
		return err == nil && there.GetUID() != owner.UID, err
	}
	for i := range claims.Items {
		claim := &claims.Items[i]
		if !ofDatabase(claim) || isEarlier(db, claim, sandbox) {
			continue
		}
		var alive []metav1.OwnerReference
		for _, owner := range claim.OwnerReferences {
			if gone, err := dead(owner); err != nil {
				return fmt.Errorf("read the owner of volume claim %s: %w", claim.Name, err)
			} else if !gone {
				alive = append(alive, owner)
			}
		}
		if len(alive) == len(claim.OwnerReferences) {
			continue
		}
		before := claim.DeepCopy()
		claim.OwnerReferences = alive
		// Only if nobody changed it since: StackGres may just have added the new owner.
		patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
		if err := c.Patch(ctx, claim, patch); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("take the lost owner off volume claim %s: %w", claim.Name, err)
		}
	}
	return nil
}

// switchMark puts the annotation that its time is over onto claim, or takes it off.
func switchMark(ctx context.Context, c client.Client, claim *corev1.PersistentVolumeClaim) error {
	before := claim.DeepCopy()
	if _, marked := claim.Annotations[expiredAnnotation]; marked {
		delete(claim.Annotations, expiredAnnotation)
	} else {
		metav1.SetMetaDataAnnotation(&claim.ObjectMeta, expiredAnnotation, annotationTrue)
	}
	if err := c.Patch(ctx, claim, client.MergeFrom(before)); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("mark volume claim %s: %w", claim.Name, err)
	}
	return nil
}
