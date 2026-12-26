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

package v1alpha1

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/validation"
)

const (
	applicationKind = "ChoApplication"
	networkKind     = "ChoNetwork"
)

// nolint:unused
// log is for logging in this package.
var choapplicationlog = logf.Log.WithName("choapplication-resource")

// SetupChoApplicationWebhookWithManager registers the webhook for ChoApplication in the manager.
func SetupChoApplicationWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &choristerv1alpha1.ChoApplication{}).
		WithValidator(&ChoApplicationCustomValidator{Reader: mgr.GetClient(), APIReader: mgr.GetAPIReader()}).
		Complete()
}

// TODO(user): EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!

// TODO(user): change verbs to "verbs=create;update;delete" if you want to enable deletion validation.
// NOTE: If you want to customise the 'path', use the flags '--defaulting-path' or '--validation-path'.
// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-choapplication,mutating=false,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=choapplications,verbs=create;update,versions=v1alpha1,name=vchoapplication-v1alpha1.kb.io,admissionReviewVersions=v1

// ChoApplicationCustomValidator struct is responsible for validating the ChoApplication resource
// when it is created, updated, or deleted.
//
// NOTE: The +kubebuilder:object:generate=false marker prevents controller-gen from generating DeepCopy methods,
// as this struct is used only for temporary operations and does not need to be deeply copied.
type ChoApplicationCustomValidator struct {
	Reader client.Reader
	// APIReader doesn't read from the cache, which may not have an application that was only just made.
	APIReader client.Reader
}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type ChoApplication.
func (v *ChoApplicationCustomValidator) ValidateCreate(ctx context.Context, obj *choristerv1alpha1.ChoApplication) (admission.Warnings, error) {
	choapplicationlog.Info("Validation for ChoApplication upon creation", "name", obj.GetName())
	if err := v.nameTaken(ctx, obj); err != nil {
		return nil, err
	}
	if err := v.newPasswords(ctx, nil, obj); err != nil {
		return nil, err
	}
	return v.validate(ctx, nil, obj)
}

// nameTaken refuses a second application of one name. The namespaces of the domains are made of the name, so
// only one of the two could have them. If two are made in the same moment, both can get past this. Then
// chorister gives the second one no namespace that the first one has, see ownership.
func (v *ChoApplicationCustomValidator) nameTaken(ctx context.Context, app *choristerv1alpha1.ChoApplication) error {
	list := &choristerv1alpha1.ChoApplicationList{}
	if err := v.APIReader.List(ctx, list); err != nil {
		return err
	}
	for i := range list.Items {
		other := &list.Items[i]
		if other.Name != app.Name || other.Namespace == app.Namespace {
			continue // The API server says itself that one is there in the same namespace.
		}
		problem := fmt.Sprintf("there already is an application %s, in namespace %s. A name is for one application in the whole cluster, "+
			"because the namespaces of its domains begin with it: take another name, or delete that one first", app.Name, other.Namespace)
		if other.DeletionTimestamp != nil {
			problem = fmt.Sprintf("the application %s in namespace %s is still being deleted: try again when it is gone", app.Name, other.Namespace)
		}
		return apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: applicationKind}, app.Name,
			field.ErrorList{field.Invalid(field.NewPath("metadata", "name"), app.Name, problem)})
	}
	return nil
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type ChoApplication.
func (v *ChoApplicationCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *choristerv1alpha1.ChoApplication) (admission.Warnings, error) {
	choapplicationlog.Info("Validation for ChoApplication upon update", "name", newObj.GetName())
	if err := v.newPasswords(ctx, oldObj, newObj); err != nil {
		return nil, err
	}
	// An application from before a rule existed must still be able to lose its
	// finalizer, or it could never be deleted.
	if equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec) {
		return nil, nil
	}
	var removed []string
	left := domainNames(newObj)
	for _, domain := range oldObj.Spec.Domains {
		if !left[domain.Name] {
			removed = append(removed, domain.Name)
		}
	}
	if _, err := lastbackup.Of(ctx, v.Reader, asSaved(ctx, oldObj, newObj), removed...); lastbackup.Refusal(err) != nil {
		return nil, err
	}
	return v.validate(ctx, oldObj, newObj)
}

// domainNames has the names of the domains of app. To look for each of thousands in a list would take longer than the API
// server waits, and then nobody could take back anything.
func domainNames(app *choristerv1alpha1.ChoApplication) map[string]bool {
	names := make(map[string]bool, len(app.Spec.Domains))
	for _, domain := range app.Spec.Domains {
		names[domain.Name] = true
	}
	return names
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type ChoApplication.
func (v *ChoApplicationCustomValidator) ValidateDelete(_ context.Context, obj *choristerv1alpha1.ChoApplication) (admission.Warnings, error) {
	choapplicationlog.Info("Validation for ChoApplication upon deletion", "name", obj.GetName())
	return nil, nil
}

// newPasswords refuses to give a new password to a database that isn't in production. Without that, whoever
// wrote a name wrong would think that the old password is worth nothing now.
func (v *ChoApplicationCustomValidator) newPasswords(ctx context.Context, before, app *choristerv1alpha1.ChoApplication) error {
	names := choristerv1alpha1.DatabaseNames(app.Annotations[choristerv1alpha1.NewPasswordAnnotation])
	if before != nil { // A database can go while its name is there.
		there := choristerv1alpha1.DatabaseNames(before.Annotations[choristerv1alpha1.NewPasswordAnnotation])
		names = slices.DeleteFunc(names, func(name string) bool { return slices.Contains(there, name) })
	}
	var problems field.ErrorList
	for _, name := range names {
		domain, database, _ := strings.Cut(name, "/")
		database, user, consumer := strings.Cut(database, "/")
		problem := "production in this cluster has no such database: write <domain>/<name of the ChoDatabase>. " +
			"A database in a sandbox gets a new password when its credentials Secret is deleted"
		if namespace := app.Status.DomainNamespaces[domain]; namespace != "" && database != "" {
			db := &choristerv1alpha1.ChoDatabase{}
			err := v.Reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: database}, db)
			if err == nil && (db.Status.Lifecycle == "" || db.Status.Lifecycle == "Active") {
				if !consumer || slices.ContainsFunc(db.Status.Consumers, func(c choristerv1alpha1.DatabaseConsumer) bool { return c.User == user && !c.Gone }) {
					continue
				}
				problems = append(problems, field.Invalid(field.NewPath("metadata", "annotations").Key(choristerv1alpha1.NewPasswordAnnotation), name,
					"no other domain has this login: write <domain>/<database>/<username in the Secret of the consumer>"))
				continue
			}
			if client.IgnoreNotFound(err) != nil {
				return err
			}
			if err == nil {
				problem = "this database is archived, so nothing can log in"
			}
		}
		problems = append(problems, field.Invalid(field.NewPath("metadata", "annotations").Key(choristerv1alpha1.NewPasswordAnnotation), name, problem))
	}
	if len(problems) == 0 {
		return nil
	}
	return apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: applicationKind}, app.Name, problems)
}

// validate refuses a spec with problems. On an update, before is the object as it
// was, and only problems that the edit adds count. An application can have old
// ones, from before a rule existed; closing a path must not wait for those.
func (v *ChoApplicationCustomValidator) validate(ctx context.Context, before, app *choristerv1alpha1.ChoApplication) (admission.Warnings, error) {
	var allErrs field.ErrorList

	there := map[string]bool{}
	if before != nil {
		there = domainNames(before)
	}
	for i, domain := range app.Spec.Domains {
		if there[domain.Name] {
			continue
		}
		err := ownership.ForDomain(app, domain.Name).Verify(ctx, v.Reader)
		if ownership.IsRefused(err) {
			allErrs = append(allErrs, field.Invalid(field.NewPath("spec", "domains").Index(i).Child("name"), domain.Name, err.Error()))
		} else if err != nil {
			return nil, err
		}
	}

	waiting, unknown, err := v.unknownComputes(ctx, before, app)
	if err != nil {
		return nil, err
	}
	allErrs = append(allErrs, unknown...)
	links, wrong, err := v.wrongPorts(ctx, before, app)
	if err != nil {
		return nil, err
	}
	waiting, allErrs = append(waiting, links...), append(allErrs, wrong...)

	known := map[string]bool{}
	if before != nil {
		for _, problem := range append(specProblems(before), specProblems(withdraw(before, app))...) {
			known[problem.Error()] = true
		}
	}
	for _, problem := range specProblems(app) {
		if !known[problem.Error()] {
			allErrs = append(allErrs, problem)
		}
	}

	// Compared by yes or no: only the first cycle is reported, so breaking that one
	// would make another look new.
	if err := validation.ValidateCycleDetection(app); err != nil && (before == nil || validation.ValidateCycleDetection(before) == nil) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec", "domains"), nil, err.Error()))
	}

	saved := asSaved(ctx, before, app)
	waits := opening.WaitsIn(saved)
	var waited *opening.Waiting
	if before != nil {
		was := opening.WaitsIn(before)
		waited = &was
	}
	if err := waits.TooBig(waited); err != nil {
		allErrs = append(allErrs, field.Forbidden(field.NewPath("spec"), err.Error()))
	}

	if len(allErrs) == 0 {
		return append(waiting, closedUntilApproved(saved.Name, waits)...), nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "chorister.dev", Kind: applicationKind}, app.Name, allErrs)
}

// closedUntilApproved tells whoever saves app, with kubectl apply too, what of it doesn't open yet.
func closedUntilApproved(app string, waits opening.Waiting) admission.Warnings {
	const most = 5 // kubectl shows them all, and an application can open a hundred things.
	if waits.Lines() == 0 {
		return nil
	}
	warnings := make(admission.Warnings, 0, most+2)
	for _, o := range waits.First(most) {
		warnings = append(warnings, "waits for approval: "+o.Text)
	}
	if more := waits.Lines() - len(warnings); more > 0 {
		warnings = append(warnings, fmt.Sprintf("and %d more", more))
	}
	return append(warnings, "until somebody else approves, production stays as it was. See who can: chorister requests --app "+app)
}

// unknownComputes refuses to name a compute for a way into another domain that is neither in
// production of its domain nor in a sandbox of it. A name that is wrong would only show when the
// program that needs the way doesn't get in. A domain without any compute in production is new, and its
// application may come from Git with everything in it: there it only warns, and the way stays
// closed until production has the compute. What is in a sandbox refuses nothing: it can be anybody's, and has
// nothing to do with this edit. Only names that the edit adds count.
func (v *ChoApplicationCustomValidator) unknownComputes(ctx context.Context, before, app *choristerv1alpha1.ChoApplication) (admission.Warnings, field.ErrorList, error) {
	type compute struct{ domain, name string }
	named := func(app *choristerv1alpha1.ChoApplication, found func(at *field.Path, c compute)) {
		for i, domain := range app.Spec.Domains {
			for j, consume := range domain.Consumes {
				for k, name := range consume.Computes {
					found(field.NewPath("spec", "domains").Index(i).Child("consumes").Index(j).Child("computes").Index(k), compute{domain.Name, name})
				}
			}
		}
		for i, link := range app.Spec.Links {
			for _, domain := range link.Consumers {
				for k, name := range link.Computes {
					found(field.NewPath("spec", "links").Index(i).Child("computes").Index(k), compute{domain, name})
				}
			}
		}
	}
	known := map[compute]bool{}
	if before != nil {
		named(before, func(_ *field.Path, c compute) { known[c] = true })
	}
	added := map[compute]*field.Path{}
	named(app, func(at *field.Path, c compute) {
		if !known[c] && added[c] == nil {
			added[c] = at
		}
	})
	if len(added) == 0 {
		return nil, nil, nil
	}
	list := &choristerv1alpha1.ChoComputeList{}
	if err := v.Reader.List(ctx, list); err != nil {
		return nil, nil, err
	}
	var warnings admission.Warnings
	var problems field.ErrorList
	for c, at := range added {
		namespace := app.Name + "-" + c.domain
		production, sandboxes, found := false, false, false
		for _, there := range list.Items {
			inProduction, inSandbox := there.Namespace == namespace, strings.HasPrefix(there.Namespace, namespace+"-sandbox-")
			production, sandboxes = production || inProduction, sandboxes || inSandbox
			found = found || (inProduction || inSandbox) && there.Name == c.name
		}
		switch {
		case found:
		case !production && sandboxes:
			warnings = append(warnings, fmt.Sprintf("domain %q has no ChoCompute %q, in production or in a sandbox, where it has others. Look whether the name is right: the way stays closed until production has a ChoCompute of that name", c.domain, c.name))
		case !production:
			warnings = append(warnings, fmt.Sprintf("domain %q has no ChoCompute yet: the way of %q stays closed until production has a ChoCompute of that name", c.domain, c.name))
		default:
			problems = append(problems, field.Invalid(at, c.name, fmt.Sprintf("domain %q has no ChoCompute %q, in production or in a sandbox: put it into a sandbox first, then name it here", c.domain, c.name)))
		}
	}
	slices.SortFunc(problems, func(a, b *field.Error) int { return strings.Compare(a.Field, b.Field) })
	slices.Sort(warnings)
	return warnings, problems, nil
}

// wrongPorts refuses to consume something on a port that it doesn't have, such as a ChoDatabase on another one
// than 5432. Otherwise somebody would approve that, and then nothing would open. It can only tell for what is in
// production. For what is only in a sandbox it warns, because that can be anybody's experiment, and production may get
// something else of that name. For a link it only warns: the other application may be about to change. So it does
// for supplies.port, because the program may be about to get that port.
func (v *ChoApplicationCustomValidator) wrongPorts(ctx context.Context, before, app *choristerv1alpha1.ChoApplication) (admission.Warnings, field.ErrorList, error) {
	if before != nil && equality.Semantic.DeepEqual(before.Spec.Domains, app.Spec.Domains) && equality.Semantic.DeepEqual(before.Spec.Links, app.Spec.Links) {
		return nil, nil, nil
	}
	if len(app.Spec.Links) == 0 && !slices.ContainsFunc(app.Spec.Domains, func(d choristerv1alpha1.DomainSpec) bool { return len(d.Consumes) > 0 || d.Supplies != nil }) {
		return nil, nil, nil
	}
	databases, err := compiler.ReadSupplied(ctx, v.Reader)
	if err != nil {
		return nil, nil, err
	}
	planned := databases.WithSandboxes()
	others := &choristerv1alpha1.ChoApplicationList{}
	if err := v.Reader.List(ctx, others, client.InNamespace(app.Namespace)); err != nil {
		return nil, nil, err
	}
	wrong, ofNoUse := compiler.WrongSupplies(app, planned)
	warnings := admission.Warnings(append(wrong, ofNoUse...))
	targets := make(map[string]int, len(others.Items))
	for i := range others.Items {
		targets[others.Items[i].Name] = i
	}
	for _, link := range app.Spec.Links {
		i, there := targets[link.Target]
		if !there {
			continue
		}
		if problem := compiler.WrongLinkPort(app, link, &others.Items[i], planned); problem != "" {
			warnings = append(warnings, fmt.Sprintf("link %q opens nothing like this, also once it is approved: %s", link.Name, problem))
		}
	}
	// What the spec alone shows to be wrong is refused for that.
	known := validation.ValidateConsumesSupplies(app)
	if before != nil {
		known = slices.Concat(known, compiler.WrongPorts(before, databases), compiler.WrongPorts(before, planned))
	}
	said := make(map[string]bool, len(known))
	for _, problem := range known {
		said[problem] = true
	}
	var problems field.ErrorList
	for _, problem := range compiler.WrongPorts(app, databases) {
		if !said[problem] {
			problems = append(problems, field.Invalid(field.NewPath("spec", "domains"), nil, problem))
			said[problem] = true
		}
	}
	for _, problem := range compiler.WrongPorts(app, planned) {
		if !said[problem] {
			warnings = append(warnings, problem+". This is no error yet, because only a sandbox has it so far")
		}
	}
	return warnings, problems, nil
}

// withdraw returns the object before the edit, without the supplies that the edit
// takes back. The problems it has are the consumes that are left hanging. Those are
// closed, and the condition Valid shows them, so taking back is always allowed.
func withdraw(before, after *choristerv1alpha1.ChoApplication) *choristerv1alpha1.ChoApplication {
	result := before.DeepCopy()
	supplies := make(map[string]*choristerv1alpha1.SupplySpec, len(after.Spec.Domains))
	for _, now := range after.Spec.Domains {
		supplies[now.Name] = now.Supplies
	}
	for i := range result.Spec.Domains {
		domain := &result.Spec.Domains[i]
		now, there := supplies[domain.Name]
		if !there || domain.Supplies == nil {
			continue
		}
		if now == nil {
			domain.Supplies = nil
			continue
		}
		left := make(map[string]bool, len(now.Services))
		for _, service := range now.Services {
			left[service] = true
		}
		domain.Supplies.Services = slices.DeleteFunc(domain.Supplies.Services, func(service string) bool { return !left[service] })
	}
	return result
}

// specProblems returns what is wrong within a spec, except for cycles.
func specProblems(app *choristerv1alpha1.ChoApplication) field.ErrorList {
	var allErrs field.ErrorList
	add := func(path *field.Path, value any, problems []string) {
		for _, problem := range problems {
			allErrs = append(allErrs, field.Invalid(path, value, problem))
		}
	}
	domains := field.NewPath("spec", "domains")
	add(domains, nil, validation.ValidateConsumesSupplies(app))
	add(field.NewPath("spec", "links"), nil, validation.ValidateLinks(app))
	add(domains, nil, validation.ValidateComplianceEscalation(app))
	add(field.NewPath("spec", "policy", "archiveRetention"), app.Spec.Policy.ArchiveRetention, validation.ValidateArchiveRetentionMinimum(app))
	// Loki deletes audit events by this value, so it has to be readable.
	add(field.NewPath("spec", "policy", "auditRetention"), app.Spec.Policy.AuditRetention, validation.ValidateAuditRetention(app))
	return allErrs
}
