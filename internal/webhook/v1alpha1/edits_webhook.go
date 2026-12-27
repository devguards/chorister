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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"gomodules.xyz/jsonpatch/v2"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/approval"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/diff"
	"github.com/chorister-dev/chorister/internal/edits"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/opening"
	"github.com/chorister-dev/chorister/internal/webhookcert"
)

var editslog = logf.Log.WithName("edits")

const (
	mutateEditsPath      = "/mutate-chorister-dev-v1alpha1-edits"
	validateDeletionPath = "/validate-chorister-dev-v1alpha1-deletion"

	isolationPrefix = "chorister.dev/isolate-"

	// maxChanges is what one request may change, each with a note of its own. Every note is compared with all
	// others, so ten thousand annotations would take longer than the API server waits.
	maxChanges = 500

	// maxContent is how much an object may say. The audit log has all of it, and until it does, the
	// object has it once more in its status, with what is in force. etcd takes 1.5 MiB for all that.
	maxContent = 256 << 10
	// maxKept is how much an object may take together with that. The rest is for what chorister notes later,
	// such as conditions.
	maxKept = 1300 << 10
)

// SetupEditsWebhookWithManager registers the webhooks that note who changes or
// deletes an object the audit log tells about, and when somebody works in a sandbox. They work on the JSON the API
// server sends and not on our types, as a defaulter would: that writes the whole
// object back, and with it a spec that nobody edited.
func SetupEditsWebhookWithManager(mgr ctrl.Manager) error {
	self, err := controllerUser(mgr)
	if err != nil {
		return err
	}
	server, ok := mgr.GetWebhookServer().(*server)
	if !ok {
		return errors.New("the webhooks need the server of NewServer: any other lets a single request keep them busy without an end")
	}
	server.Register(mutateEditsPath, &webhook.Admission{Handler: &editRecorder{controllerUser: self, client: mgr.GetClient(), reader: mgr.GetAPIReader()}})
	server.Register(validateDeletionPath, &webhook.Admission{Handler: &deletionRecorder{
		controllerUser: self, reader: mgr.GetAPIReader(), writer: mgr.GetClient()}})
	server.Register(mutateBackupJobPath, &webhook.Admission{Handler: backupJobs{}})
	recorder := &activityRecorder{controllerUser: self, client: mgr.GetClient(), reader: mgr.GetAPIReader()}
	server.Register(validateActivityPath, &webhook.Admission{Handler: recorder})
	server.Register(validateClaimPath, &webhook.Admission{Handler: claimRecorder{recorder}})
	return nil
}

// controllerUser returns the name the controller has for the API server.
func controllerUser(mgr ctrl.Manager) (string, error) {
	clientset, err := kubernetes.NewForConfig(mgr.GetConfig())
	if err != nil {
		return "", err
	}
	self, err := clientset.AuthenticationV1().SelfSubjectReviews().Create(
		context.Background(), &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("resolve the controller's own identity: %w", err)
	}
	name := self.Status.UserInfo.Username
	if !byController(name, self.Status.UserInfo) {
		return "", fmt.Errorf("the token of %s belongs to no pod, so nobody could tell chorister from somebody who "+
			"impersonates it. Outside the cluster, use one of its pod: "+
			"kubectl create token ACCOUNT -n NAMESPACE --bound-object-kind Pod --bound-object-name POD", name)
	}
	return name, nil
}

// podOfToken is what the API server knows about the token of a pod.
const podOfToken = "authentication.kubernetes.io/pod-name"

// byController reports whether the controller, whose user name is self, sent a request. Many
// may impersonate a service account, but only cluster administrators can add the name of a
// pod to that. The admission policies tell chorister the same way (config/admission). A
// developer's own user has no pod, and the role "edit" can't impersonate it.
func byController(self string, user authenticationv1.UserInfo) bool {
	return self != "" && user.Username == self &&
		(!strings.HasPrefix(self, "system:serviceaccount:") || len(user.Extra[podOfToken]) > 0)
}

// +kubebuilder:webhook:path=/mutate-chorister-dev-v1alpha1-edits,mutating=true,failurePolicy=fail,sideEffects=None,groups=chorister.dev,resources=choapplications;choapplications/status;choclusters;choclusters/status;chodomainmemberships;chodomainmemberships/status;chosandboxes;chosandboxes/status;chonetworks;chonetworks/status;chopromotionrequests;choopeningrequests;chovulnerabilityreports;chovulnerabilityreports/status;chocomputes;chodatabases;choqueues;chocaches;chostorages,verbs=create;update,versions=v1alpha1,name=medits-v1alpha1.kb.io,admissionReviewVersions=v1,reinvocationPolicy=IfNeeded

// editRecorder notes who changes the spec, or isolates a domain, in an annotation
// that nobody else can write. What it doesn't note is what the audit log doesn't
// tell about, such as labels.
type editRecorder struct {
	controllerUser string
	client         client.Client
	reader         client.Reader // asks the API server, for what the cache doesn't have
}

// Handle implements admission.Handler.
func (r *editRecorder) Handle(ctx context.Context, req admission.Request) admission.Response {
	var before, after auditedObject
	if err := before.parse(req.OldObject.Raw); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	if err := after.parse(req.Object.Raw); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	user := req.UserInfo.Username
	own := byController(r.controllerUser, req.UserInfo)
	limit, why := maxContent, "the audit log has to hold all of it"
	if req.Kind.Kind == applicationKind { // See room.go, which says more if this isn't the only reason.
		limit, why = maxAnnotated, "with every change, chorister keeps a copy of what is approved in an annotation, and the names of those who change it need room there too"
	}
	if size := after.size(); !own && size > limit && size > before.size() {
		return admission.Denied(fmt.Sprintf("this %s takes %d KiB, and it can have %d: %s. Make it smaller, for instance by splitting it",
			req.Kind.Kind, (size+1023)>>10, limit>>10, why))
	}
	if !own && after.size() > maxUncounted {
		content, kept, err := after.kept(req)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		// An isolated domain, for instance, makes it bigger too, and must not have to wait.
		if was, _, _ := before.kept(req); kept > maxKept && content > was { // What can't be read counts as nothing.
			return admission.Denied(fmt.Sprintf("this %s would take %d KiB with what chorister has to keep of it until and after the audit log has it, and there is room for %d. "+
				"Most of that is for things with a name, such as domains and links: each has a hash, and each of its fields. Declare fewer of them, for instance by splitting it",
				req.Kind.Kind, (kept+1023)>>10, maxKept>>10))
		}
	}
	if isComponent(req.Kind.Kind) {
		return r.noteComponent(ctx, req, &before, &after, own)
	}

	// Kubernetes deletes an object when its owners are gone, or never were. The audit log would
	// name the garbage collector then, and not who wrote the owner. chorister gives none of these an owner.
	if !own {
		for _, owner := range after.Metadata.OwnerReferences {
			if !slices.ContainsFunc(before.Metadata.OwnerReferences, func(o metav1.OwnerReference) bool { return equality.Semantic.DeepEqual(o, owner) }) {
				return admission.Denied(fmt.Sprintf("only chorister gives a %s an owner, because Kubernetes deletes it when that owner is gone. "+
					"To delete it, delete it yourself: then the audit log names you", req.Kind.Kind))
			}
		}
	}

	if report := req.Kind.Kind == "ChoVulnerabilityReport"; report || req.SubResource == "status" {
		// chorister compares the cluster with what it says there: which changes the log has,
		// which network policies it wrote, what was scanned. Whoever changes it can hide some.
		if !own && (!equality.Semantic.DeepEqual(before.status, after.status) ||
			report && !equality.Semantic.DeepEqual(before.content, after.content)) {
			return admission.Denied(fmt.Sprintf("what chorister notes in the status of a %s belongs to the controller", req.Kind.Kind))
		}
		if req.SubResource == "" {
			if finalizer := takenAway(&before, &after); finalizer != "" && !own {
				return onlyController(finalizer)
			}
			return keepUntilRecorded(req, &after, admission.Allowed(""))
		}
		return admission.Allowed("")
	}

	// Without its finalizer, an object can go before chorister has cleaned up and written the
	// end of it into the audit log.
	if !own {
		if finalizer := takenAway(&before, &after); finalizer != "" {
			return onlyController(finalizer)
		}
	}

	// What the author of the request sends as the notes doesn't count. Only the
	// controller writes them itself, see deletionRecorder.
	notes := edits.Of(before.typed(req.Kind.Kind))
	if own && req.Operation == admissionv1.Update {
		notes = edits.Of(after.typed(req.Kind.Kind))
	}
	recorded := before.recordedEdits()
	notes = slices.DeleteFunc(notes, func(e edits.Edit) bool {
		// Who removed a domain is needed until its namespace is gone.
		if domain, ok := strings.CutPrefix(e.What, edits.RemovedDomain); ok {
			return after.hasDomain(domain) || !before.hasNamespace(domain)
		}
		// Who gave up a database is needed until that is gone.
		if name, ok := strings.CutPrefix(e.What, edits.WithoutBackup); ok {
			return !slices.Contains(after.databases(choristerv1alpha1.WithoutBackupAnnotation), name)
		}
		// chorister makes a new password only if it knows who asked.
		if name, ok := strings.CutPrefix(e.What, edits.NewPassword); ok && slices.Contains(after.databases(choristerv1alpha1.NewPasswordAnnotation), name) {
			return false
		}
		return e.Seq <= recorded && (e.What != edits.Deletion || after.Metadata.DeletionTimestamp.IsZero())
	})

	if own {
		user = edits.Controller
	}
	others, err := r.webhooksOfOthers(ctx, req, own)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	generation := before.Metadata.Generation
	changes := changedBetween(&before, &after)
	if len(changes) > maxChanges {
		return admission.Denied(fmt.Sprintf("this changes %d things at once, such as isolated domains, and chorister notes at most %d of them for one request", len(changes), maxChanges))
	}
	if slices.Contains(changes, edits.Spec) {
		generation++ // The API server does this after admission.
	}
	closes := after.size() < before.size()
	for _, what := range changes {
		edit := edits.Edit{User: user, What: what, At: time.Now(), Generation: generation, Webhooks: others}
		if what == edits.Spec {
			if edit.Closed, err = closedBy(req, edit.At); err != nil {
				return admission.Errored(http.StatusBadRequest, err)
			}
			closes = closes || len(edit.Closed) > 0
			edit.Closes = closes
		}
		if name, ok := strings.CutPrefix(what, edits.WithoutBackup); ok {
			app := &choristerv1alpha1.ChoApplication{}
			if err := json.Unmarshal(req.Object.Raw, app); err != nil {
				return admission.Errored(http.StatusBadRequest, err)
			}
			if edit.UIDs, err = lastbackup.UIDs(ctx, r.reader, app, name); err != nil {
				return admission.Errored(http.StatusInternalServerError, err)
			}
		}
		if notes, err = edits.Add(notes, recorded, edit); err != nil {
			return admission.Denied(err.Error())
		}
	}
	annotations := map[string]string{edits.Annotation: notesText(req, &after, notes)}
	if req.Kind.Kind == applicationKind {
		if annotations[opening.Annotation], err = sinceApproval(req, slices.Contains(changes, edits.Spec), generation, user); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
	}
	if req.Kind.Kind == "ChoDomainMembership" {
		if annotations[approval.WrittenAnnotation], err = writtenBy(req, slices.Contains(changes, edits.Spec), generation, user); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
	}
	if req.Kind.Kind == "ChoPromotionRequest" {
		if annotations[approval.AskedAnnotation], err = requestedBy(req, &before, user); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
	}
	if !own {
		wait := slices.ContainsFunc(changes, func(what string) bool { return !edits.Edit{What: what}.OfDomain() }) && !closes
		if err := enoughRoom(req, &before, &after, annotations, wait); err != nil {
			return admission.Denied(err.Error())
		}
	}
	response := patchAnnotations(&after.Metadata, annotations)
	return keepUntilRecorded(req, &after, response)
}

// takenAway returns a finalizer of chorister that a request takes from an object, or "".
func takenAway(before, after *auditedObject) string {
	for _, finalizer := range before.Metadata.Finalizers {
		if strings.HasPrefix(finalizer, "chorister.dev/") && !slices.Contains(after.Metadata.Finalizers, finalizer) {
			return finalizer
		}
	}
	return ""
}

func onlyController(finalizer string) admission.Response {
	return admission.Denied(fmt.Sprintf("only the controller may remove the finalizer %s: it cleans up and records the deletion first", finalizer))
}

// keepUntilRecorded gives a new object the finalizer of its kind, in the same request. So whoever deletes it at once
// can't be faster than the controller, and a dry run or a refused creation leaves nothing.
func keepUntilRecorded(req admission.Request, after *auditedObject, response admission.Response) admission.Response {
	finalizer := choristerv1alpha1.AuditFinalizer(req.Kind.Kind)
	if finalizer == "" || req.Operation != admissionv1.Create || slices.Contains(after.Metadata.Finalizers, finalizer) {
		return response
	}
	return admission.Patched("", append(response.Patches,
		jsonpatch.NewOperation("add", "/metadata/finalizers", append(after.Metadata.Finalizers, finalizer)))...)
}

// requestedBy returns who made a promotion request, see approval.AskedAnnotation. Later nothing changes that.
func requestedBy(req admission.Request, before *auditedObject, user string) (string, error) {
	if req.Operation != admissionv1.Create {
		return before.Metadata.Annotations[approval.AskedAnnotation], nil
	}
	pr := &choristerv1alpha1.ChoPromotionRequest{}
	if err := json.Unmarshal(req.Object.Raw, pr); err != nil {
		return "", err
	}
	return noteFor(req, approval.AskedNote(pr, user))
}

// writtenBy returns who wrote a membership, see approval.WrittenAnnotation.
func writtenBy(req admission.Request, changed bool, generation int64, user string) (string, error) {
	var before *choristerv1alpha1.ChoDomainMembership
	if len(req.OldObject.Raw) > 0 {
		before = &choristerv1alpha1.ChoDomainMembership{}
		if err := json.Unmarshal(req.OldObject.Raw, before); err != nil {
			return "", err
		}
		if !changed {
			return before.Annotations[approval.WrittenAnnotation], nil
		}
	}
	after := &choristerv1alpha1.ChoDomainMembership{}
	if err := json.Unmarshal(req.Object.Raw, after); err != nil {
		return "", err
	}
	after.Generation = generation
	return noteFor(req, approval.WrittenNote(before, after, user))
}

// closedBy returns what a change of a spec takes back, see edits.Edit.
func closedBy(req admission.Request, at time.Time) (closed []string, err error) {
	if len(req.OldObject.Raw) == 0 {
		return nil, nil
	}
	var all []string
	switch req.Kind.Kind {
	case applicationKind:
		before, after := &choristerv1alpha1.ChoApplication{}, &choristerv1alpha1.ChoApplication{}
		if err := errors.Join(json.Unmarshal(req.OldObject.Raw, before), json.Unmarshal(req.Object.Raw, after)); err != nil {
			return nil, err
		}
		all = opening.Closes(before, after)
	case "ChoDomainMembership":
		// An end that comes is up to the controller. It says so.
		before, after := &choristerv1alpha1.ChoDomainMembership{}, &choristerv1alpha1.ChoDomainMembership{}
		if err := errors.Join(json.Unmarshal(req.OldObject.Raw, before), json.Unmarshal(req.Object.Raw, after)); err != nil {
			return nil, err
		}
		access := func(m choristerv1alpha1.ChoDomainMembershipSpec) string {
			return edits.Access(m.Identity, m.Role, m.Application, m.Domain)
		}
		if was := access(before.Spec); was != access(after.Spec) {
			all = []string{was}
		}
	case "ChoSandbox":
		before, after := &choristerv1alpha1.ChoSandbox{}, &choristerv1alpha1.ChoSandbox{}
		if err := errors.Join(json.Unmarshal(req.OldObject.Raw, before), json.Unmarshal(req.Object.Raw, after)); err != nil {
			return nil, err
		}
		if sb := before.Spec; sb.Owner != after.Spec.Owner {
			all = []string{edits.Ownership(sb.Owner, sb.Name, sb.Application, sb.Domain)}
		}
	}
	for _, what := range all {
		closed = append(closed, edits.Closing(at, what))
	}
	return closed, nil
}

// sinceApproval returns what became of an application since its last approval, see opening.Annotation.
// What somebody sends there themselves doesn't count.
func sinceApproval(req admission.Request, changed bool, generation int64, user string) (string, error) {
	var before *choristerv1alpha1.ChoApplication
	if len(req.OldObject.Raw) > 0 {
		before = &choristerv1alpha1.ChoApplication{}
		if err := json.Unmarshal(req.OldObject.Raw, before); err != nil {
			return "", err
		}
		if !changed {
			return before.Annotations[opening.Annotation], nil
		}
	}
	after := &choristerv1alpha1.ChoApplication{}
	if err := json.Unmarshal(req.Object.Raw, after); err != nil {
		return "", err
	}
	after.Generation = generation
	note, err := opening.TryNote(before, after, user)
	if err != nil {
		return "", err
	}
	return noteFor(req, note)
}

// webhooksOfOthers returns who else may have changed what somebody sent. What chorister sends itself, it
// compares with what is there afterwards.
func (r *editRecorder) webhooksOfOthers(ctx context.Context, req admission.Request, own bool) ([]string, error) {
	if own {
		return nil, nil
	}
	return webhookcert.OfOthers(ctx, r.client, schema.GroupResource{Group: req.Resource.Group, Resource: req.Resource.Resource})
}

// isComponent tells whether an object of this kind says nothing about itself in its status: if
// it is in a sandbox, the audit log hears of it from there. A ChoNetwork has a record of its own.
func isComponent(kind string) bool {
	return slices.Contains([]string{"ChoCompute", "ChoDatabase", "ChoQueue", "ChoCache", "ChoStorage"}, kind)
}

// noteComponent notes who changes a component, and which fields. chorister changes those in
// production, and that is on record as a promotion.
func (r *editRecorder) noteComponent(ctx context.Context, req admission.Request, before, after *auditedObject, own bool) admission.Response {
	sandboxes, err := sandboxesOf(ctx, r.client, req.Namespace)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	user := req.UserInfo.Username
	if own {
		if len(sandboxes) == 0 {
			return admission.Allowed("")
		}
		user = edits.Controller
	}
	others, err := r.webhooksOfOthers(ctx, req, own)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	var recorded int64
	for i := range sandboxes {
		if known := sandboxes[i].Status.Components[req.Kind.Kind+"/"+before.Metadata.Name]; known.UID != "" && known.UID == before.Metadata.UID {
			recorded = known.Edits
		}
	}
	notes := slices.DeleteFunc(edits.Of(before.typed(req.Kind.Kind)), func(e edits.Edit) bool { return e.Seq <= recorded })
	if !equality.Semantic.DeepEqual(before.content, after.content) {
		edit := edits.Edit{User: user, What: edits.Creation, At: time.Now(), Generation: before.Metadata.Generation + 1, Webhooks: others, Closes: after.size() < before.size()}
		if req.Operation == admissionv1.Update {
			edit.What = edits.Spec
			if edit.Fields, err = diff.Paths(before.content["spec"], after.content["spec"]); err != nil {
				return admission.Errored(http.StatusBadRequest, err)
			}
		}
		if notes, err = edits.AddSingly(notes, recorded, edit); err != nil {
			return admission.Denied(err.Error())
		}
	}
	annotations := map[string]string{edits.Annotation: notesText(req, after, notes)}
	if !own {
		if err := enoughRoom(req, before, after, annotations, after.size() >= before.size()); err != nil {
			return admission.Denied(err.Error())
		}
	}
	return patchAnnotations(&after.Metadata, annotations)
}

// notesText returns the annotation for obj with these notes, those of this request among them.
func notesText(req admission.Request, obj *auditedObject, notes []edits.Edit) string {
	if len(notes) == 0 {
		return ""
	}
	for i := range notes {
		if notes[i].Seal == "" && isDryRun(req) {
			notes[i].Seal = dryRunSeal
		}
	}
	return edits.Encode(obj.typed(req.Kind.Kind), notes)
}

// patchAnnotations changes the annotations in want and nothing else. An empty one goes away.
func patchAnnotations(meta *metav1.ObjectMeta, want map[string]string) admission.Response {
	const path = "/metadata/annotations"
	var patches []jsonpatch.Operation
	for _, name := range slices.Sorted(maps.Keys(want)) {
		key := path + "/" + strings.ReplaceAll(name, "/", "~1")
		have, exists := meta.Annotations[name]
		switch text := want[name]; {
		case text == "" && !exists, text != "" && have == text:
		case text == "":
			patches = append(patches, jsonpatch.NewOperation("remove", key, nil))
		case meta.Annotations == nil && len(patches) == 0:
			patches = append(patches, jsonpatch.NewOperation("add", path, map[string]any{name: text}))
		default:
			patches = append(patches, jsonpatch.NewOperation("add", key, text))
		}
	}
	if len(patches) == 0 {
		return admission.Allowed("")
	}
	return admission.Patched("", patches...)
}

// changedBetween returns what an update changed, as the notes call it. The empty
// object is what there is before a creation.
func changedBetween(before, after *auditedObject) []string {
	var changes []string
	// The API server compares in the same way to see if there is a new generation.
	if !equality.Semantic.DeepEqual(before.content, after.content) {
		changes = append(changes, edits.Spec)
	}
	left := after.domains() // Asking for each one would take longer than the API server waits.
	for domain := range before.domains() {
		if !left[domain] {
			changes = append(changes, edits.RemovedDomain+domain)
		}
	}
	for annotation, what := range map[string]string{choristerv1alpha1.WithoutBackupAnnotation: edits.WithoutBackup, choristerv1alpha1.NewPasswordAnnotation: edits.NewPassword} {
		for _, name := range after.databases(annotation) {
			if !slices.Contains(before.databases(annotation), name) {
				changes = append(changes, what+name)
			}
		}
	}
	keys := maps.Clone(before.Metadata.Annotations)
	if keys == nil {
		keys = map[string]string{}
	}
	maps.Copy(keys, after.Metadata.Annotations)
	for key := range keys {
		domain, ok := strings.CutPrefix(key, isolationPrefix)
		isolated := after.Metadata.Annotations[key] == "true"
		if !ok || isolated == (before.Metadata.Annotations[key] == "true") {
			continue
		}
		if isolated {
			changes = append(changes, edits.Isolated+domain)
		} else {
			changes = append(changes, edits.Restored+domain)
		}
	}
	slices.Sort(changes)
	return changes
}

// auditedObject is what the recorder needs of an object of any kind.
type auditedObject struct {
	Metadata metav1.ObjectMeta `json:"metadata"`
	status   map[string]any
	content  map[string]any // all but metadata and status
}

func (o *auditedObject) typed(kind string) edits.Typed {
	return edits.Typed{Object: &o.Metadata, Kind: kind}
}

func (o *auditedObject) parse(raw []byte) error {
	if len(raw) == 0 {
		return nil // There is no old object at a creation.
	}
	if err := json.Unmarshal(raw, o); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &o.content); err != nil {
		return err
	}
	o.status, _ = o.content["status"].(map[string]any)
	delete(o.content, "status")
	delete(o.content, "metadata")
	return nil
}

// size is how much the object says, without its metadata and status.
func (o *auditedObject) size() int {
	if o.content == nil {
		return 0
	}
	data, _ := json.Marshal(o.content) // it came from JSON
	return len(data)
}

// maxUncounted is the size up to which nothing can take more than maxKept.
const maxUncounted = 32 << 10

// kept returns how much chorister has to keep of what an object says, which is that and the hashes of its parts, and
// how much the object takes with that at most: once more in an event that waits for the log, and in what is in force.
func (o *auditedObject) kept(req admission.Request) (content, all int, err error) {
	if o.content == nil {
		return 0, 0, nil
	}
	spec, _ := json.Marshal(o.content["spec"]) // it came from JSON
	hashes, err := diff.PartHashes(spec)
	if err != nil {
		return 0, 0, err
	}
	size := func(v any) int {
		data, _ := json.Marshal(v) // plain values can't fail
		return len(data)
	}
	content = o.size() + size(hashes)
	status := maps.Clone(o.status)
	delete(status, "audited")
	inForce := 0
	if req.Kind.Kind == applicationKind {
		inForce = max(size(status["inForce"]), len(spec))
	}
	delete(status, "inForce")
	all = content + size(o.Metadata) + size(status) + inForce + 2*len(audit.Pack(audit.Event{Details: map[string]string{"spec": string(spec)}}))
	for name := range hashes { // managedFields names each of them.
		all += len(name) + len(`"f:":{},`)
	}
	return content, all, nil
}

// databases returns those that an annotation names.
func (o *auditedObject) databases(annotation string) []string {
	return choristerv1alpha1.DatabaseNames(o.Metadata.Annotations[annotation])
}

func (o *auditedObject) recordedEdits() int64 {
	audited, _ := o.status["audited"].(map[string]any)
	n, _ := audited["edits"].(float64)
	return int64(n)
}

func (o *auditedObject) hasNamespace(domain string) bool {
	namespaces, _ := o.status["domainNamespaces"].(map[string]any)
	return namespaces[domain] != nil
}

func (o *auditedObject) hasDomain(name string) bool { return o.domains()[name] }

func (o *auditedObject) domains() map[string]bool {
	names := map[string]bool{}
	spec, _ := o.content["spec"].(map[string]any)
	list, _ := spec["domains"].([]any)
	for _, item := range list {
		domain, _ := item.(map[string]any)
		if name, ok := domain["name"].(string); ok {
			names[name] = true
		}
	}
	return names
}

// +kubebuilder:webhook:path=/validate-chorister-dev-v1alpha1-deletion,mutating=false,failurePolicy=fail,sideEffects=NoneOnDryRun,groups=chorister.dev,resources=choapplications;choclusters;chodomainmemberships;chosandboxes;chonetworks;chopromotionrequests;choopeningrequests;chovulnerabilityreports,verbs=delete,versions=v1alpha1,name=vdeletion-v1alpha1.kb.io,admissionReviewVersions=v1

// deletionRecorder notes who deletes an object. Admission can't change an object
// that is being deleted, so it writes the note itself, before it lets the deletion
// through. The API server then sees that the object changed, asks again, and finds
// the note there. An object without a finalizer is gone at once. One of these kinds has none
// only if it came while the webhooks were off, and chorister hasn't seen it since, see keepUntilRecorded.
type deletionRecorder struct {
	controllerUser string
	reader         client.Reader // not from a cache
	writer         client.Client
}

// sameDeletion is how long a deletion may take from the note to the second look.
const sameDeletion = time.Minute

// Handle implements admission.Handler.
func (r *deletionRecorder) Handle(ctx context.Context, req admission.Request) admission.Response {
	if req.Kind.Kind == applicationKind {
		app := &choristerv1alpha1.ChoApplication{}
		if err := json.Unmarshal(req.OldObject.Raw, app); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		var unsaved *lastbackup.Error
		_, err := lastbackup.Of(ctx, r.reader, app, lastbackup.Domains(app)...)
		if err = lastbackup.Refusal(err); errors.As(err, &unsaved) {
			return admission.Denied(err.Error())
		} else if err != nil {
			return admission.Errored(http.StatusInternalServerError, err)
		}
	}
	if isDryRun(req) {
		return admission.Allowed("")
	}
	// The name isn't in the request when many objects are deleted at once.
	var old auditedObject
	if err := old.parse(req.OldObject.Raw); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	user, name := req.UserInfo.Username, old.Metadata.Name
	if byController(r.controllerUser, req.UserInfo) {
		user = edits.Controller
	}
	err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(schema.GroupVersionKind(req.Kind))
		if err := r.reader.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: name}, obj); err != nil {
			return client.IgnoreNotFound(err)
		}
		if obj.GetDeletionTimestamp() != nil || len(obj.GetFinalizers()) == 0 {
			return nil
		}
		notes := edits.Of(obj)
		if slices.ContainsFunc(notes, func(e edits.Edit) bool {
			return e.What == edits.Deletion && e.User == user && time.Since(e.At) < sameDeletion
		}) {
			return nil
		}
		recorded, _, _ := unstructured.NestedInt64(obj.Object, "status", "audited", "edits")
		notes, err := edits.Add(notes, recorded, edits.Edit{User: user, What: edits.Deletion, At: time.Now()})
		if err != nil {
			return err
		}
		before := obj.DeepCopy()
		annotations := obj.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[edits.Annotation] = edits.Encode(obj, notes)
		obj.SetAnnotations(annotations)
		return client.IgnoreNotFound(r.writer.Patch(ctx, obj, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})))
	})
	if err != nil {
		editslog.Error(err, "Could not note who deletes an object", "kind", req.Kind.Kind, "name", name, "namespace", req.Namespace)
		if apierrors.IsForbidden(err) {
			return admission.Denied(err.Error())
		}
		return admission.Errored(http.StatusInternalServerError, fmt.Errorf("note for the audit log who deletes this: %w", err))
	}
	return admission.Allowed("")
}
