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
	"cmp"
	"context"
	"crypto/rand"
	stderrors "errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/audit"
	"github.com/chorister-dev/chorister/internal/compiler"
	"github.com/chorister-dev/chorister/internal/lastbackup"
	"github.com/chorister-dev/chorister/internal/ownership"
	"github.com/chorister-dev/chorister/internal/redact"
	"github.com/chorister-dev/chorister/internal/validation"
)

const dbFinalizerName = "chorister.dev/database-archive"

var (
	sgClusterGVK = schema.GroupVersionKind{
		Group: "stackgres.io", Version: "v1", Kind: "SGCluster",
	}
	sgInstanceProfileGVK = schema.GroupVersionKind{
		Group: "stackgres.io", Version: "v1", Kind: "SGInstanceProfile",
	}
	sgScriptGVK = schema.GroupVersionKind{
		Group: "stackgres.io", Version: "v1", Kind: "SGScript",
	}
	sgBackupGVK = schema.GroupVersionKind{
		Group: "stackgres.io", Version: "v1", Kind: "SGBackup",
	}
	sgObjectStorageGVK = schema.GroupVersionKind{
		Group: "stackgres.io", Version: "v1beta1", Kind: "SGObjectStorage",
	}
)

// ChoDatabaseReconciler reconciles a ChoDatabase object
type ChoDatabaseReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
	AuditLogger        audit.Logger
	// APIReader reads a ChoDatabase past the cache, see readPastCache.
	APIReader client.Reader
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=stackgres.io,resources=sgclusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=stackgres.io,resources=sginstanceprofiles,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=stackgres.io,resources=sgscripts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=stackgres.io,resources=sgbackups,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=stackgres.io,resources=sgobjectstorages,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=stackgres.io,resources=sgpgconfigs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=stackgres.io,resources=sgpoolconfigs;sgdbops;sgstreams;sgdistributedlogs;sgshardedclusters;sgshardedbackups;sgshardeddbops,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=endpoints,verbs=get
// +kubebuilder:rbac:groups="",resources=events,verbs=list

// Reconcile moves the cluster state to match the desired ChoDatabase spec.
func (r *ChoDatabaseReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, err error) { //nolint:gocyclo // It was this long before.
	log := logf.FromContext(ctx)

	db := &choristerv1alpha1.ChoDatabase{}
	if err := r.readPastCache(ctx, req.NamespacedName, db); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	own := *r
	own.Client = placedFor(r.Client, db)
	r = &own
	known := maps.Clone(db.Status.StackGres)

	// Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, db.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", db.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil {
		return ctrl.Result{}, err
	}
	if lastbackup.MadeNothing(ns, db) { // Before all that goes by the names of what StackGres runs it from.
		return r.holdMisplaced(ctx, db)
	}

	defer func() {
		if err != nil {
			err = r.compareAllTheSame(ctx, db, err)
		}
	}()

	if lifecycleOf(db).archived() { // First: with the mark that its time is over, Kubernetes may delete a claim for an owner that is gone.
		if err := dropDeadOwners(ctx, r.Client, db, r.isInSandbox(ctx, db.Namespace)); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := markVolumes(ctx, r.Client, db); err != nil {
		return ctrl.Result{}, err
	}

	production, err := r.planOf(ctx, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	open, err := r.closeLogins(ctx, production.app, db)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Handle deletion via finalizer
	if !db.DeletionTimestamp.IsZero() {
		return r.handleDeletion(ctx, db)
	}

	// Add finalizer if not present
	if err := patchFinalizer(ctx, r.Client, db, dbFinalizerName, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}

	var next time.Duration
	defer comeBack(&next, &result, &err)
	if err := goOn(ctx, takeOwnersOff(ctx, r.Client, db), &next); err != nil {
		return ctrl.Result{}, err
	}
	if lifecycleOf(db).archived() {
		if err := r.endLogins(ctx, production.app, db, nil, false); err != nil {
			log.Error(err, "Failed to end the logins of other domains", "name", db.Name)
		}
		if done, err := r.endPasswordRequest(ctx, db, "archived"); err != nil {
			return ctrl.Result{}, err
		} else if !done {
			return r.holds(ctx, db, appliedCheck)
		}
		leaves, again, err := r.backUpAsItIs(ctx, db)
		if err != nil {
			return ctrl.Result{}, err
		}
		if leaves {
			return r.holds(ctx, db, lastBackupCheck)
		}
		if db.Status.Lifecycle == lifecycleDeletable { // reconcileArchived saves nothing then.
			if err := r.Status().Update(ctx, db); err != nil {
				return ctrl.Result{}, err
			}
		}
		result, err := reconcileArchived(ctx, r.Client, db)
		if err == nil {
			err = r.sayTakenOver(ctx, db)
		}
		if err == nil && len(db.Status.Consumers) > 0 {
			result.RequeueAfter = appliedCheck
		}
		if err == nil && again > 0 && (result.RequeueAfter == 0 || again < result.RequeueAfter) {
			result.RequeueAfter = again // Nothing wakes chorister when it is complete.
		}
		return result, err
	}
	if wait, err := holdUnpromoted(ctx, r.Client, db); err != nil {
		return ctrl.Result{}, err
	} else if !wait.IsZero() {
		return r.backUpUnpromoted(ctx, db, wait)
	}

	// ---- Normal Active reconciliation ----

	if err := dropDeadOwners(ctx, r.Client, db, r.isInSandbox(ctx, db.Namespace)); err != nil {
		return ctrl.Result{}, err
	}

	// Determine instance count based on HA setting
	instances := int32(1)
	if db.Spec.HA {
		instances = 2
	}

	where, err := chooseDisk(ctx, r.Client, db, "", true, validation.ClaimOfDatabase(db))
	if err != nil {
		return ctrl.Result{}, err
	}
	if where.refused { // This saves the status, so it comes before what isn't saved yet.
		if err := r.endGoneLogins(ctx, production.app, db); err != nil {
			log.Error(err, "Failed to end the logins of other domains", "name", db.Name)
		}
	}
	setCondition(&db.Status.Conditions, where.condition)
	if where.refused {
		db.Status.Ready = false
		ready := where.ready()
		if err := sayLost(ctx, r.Client, db, &ready, &next); err != nil {
			return ctrl.Result{}, err
		}
		setCondition(&db.Status.Conditions, ready)
		again := diskCheckInterval
		if slices.ContainsFunc(db.Status.Consumers, func(c choristerv1alpha1.DatabaseConsumer) bool { return c.Gone }) {
			again = appliedCheck
		}
		// Its data is still worth a backup, and the deletion of its domain waits for the last one.
		if meta.FindStatusCondition(db.Status.Conditions, conditionBackedUp) != nil {
			if leaves, _, err := r.backUpAsItIs(ctx, db); err != nil {
				log.Error(err, "Failed to see to the backups", "name", db.Name)
			} else if leaves {
				again = lastBackupCheck
			}
		}
		return r.holds(ctx, db, again)
	}

	secretName := loginSecret(db)
	asked, askedBy, waits, err := r.passwordAsked(ctx, db, loginName(db, ""))
	if err != nil {
		return ctrl.Result{}, err
	}
	logins, consumerWaits, loginsErr := r.loginsNow(ctx, production.app, db, open)
	waits = joinMessages(slices.DeleteFunc([]string{waits, consumerWaits}, func(s string) bool { return s == "" }))
	password := ""
	if asked != nil {
		if password, err = generatePassword(24); err != nil {
			return ctrl.Result{}, err
		}
		// StackGres first. If it doesn't take the password, the Secret still opens the database.
		if _, err := r.ensureSGScript(ctx, db, password, logins); err != nil {
			log.Error(err, "Failed to give StackGres a new password", "name", db.Name)
			asked, askedBy, waits, password = nil, "", getsPassword+"when StackGres takes it", ""
		}
	}
	secret, err := r.ensureLogin(ctx, db, secretName, password, production.app == nil)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Ensure what StackGres runs the database from. The SGCluster comes last, because StackGres
	// starts nothing while an object that it names is missing.
	clusterName := sgClusterName(db)
	clusterErr := r.ensureSGInstanceProfile(ctx, db, clusterName)
	plan, changed := &backupPlan{}, ""
	if clusterErr == nil {
		plan, clusterErr = r.planBackups(ctx, db)
	}
	if clusterErr == nil {
		changed, clusterErr = r.ensureSGScript(ctx, db, string(secret.Data["password"]), logins)
	}
	if clusterErr == nil {
		loginsErr = stderrors.Join(loginsErr, r.writeLogins(ctx, db, logins))
		if err := r.notePassword(ctx, db, secret, changed, askedBy, false); err != nil {
			return ctrl.Result{}, err
		}
		if asked != nil {
			if err := r.passwordMade(ctx, asked, loginName(db, "")); err != nil {
				return ctrl.Result{}, err
			}
			log.Info("Made a new password", "name", db.Name)
		}
	}
	old, hasPods, noNode, err := hasOldSize(ctx, r.Client, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	plan.restarts = old
	// Before StackGres is told to restart it. An error here must not keep the rest from being done.
	awayErr := r.recordAway(ctx, production.app, db, old)
	if clusterErr == nil {
		clusterErr = r.ensureSGCluster(ctx, db, clusterName, clusterName, instances, where.class, plan)
	}
	locked := isLocked(clusterErr)
	if locked {
		log.Info("StackGres takes no change of the database while it makes a backup", "name", clusterName)
		clusterErr = nil
	}
	if clusterErr != nil {
		log.Error(clusterErr, "Failed to ensure the database in StackGres", "name", clusterName)
		// Non-fatal: continue even if StackGres CRDs are not installed
	}

	// Update status
	consumers, altered, stackGres, fields, notes := db.Status.Consumers, db.Status.Altered, db.Status.StackGres, db.Status.StackGresFields, db.Status.PasswordNotes // Not all of that is saved yet.
	if err := r.readPastCache(ctx, req.NamespacedName, db); err != nil {
		return ctrl.Result{}, err
	}
	db.Status.Consumers, db.Status.Altered, db.Status.StackGres, db.Status.StackGresFields = consumers, altered, stackGres, fields
	db.Status.PasswordNotes = notes
	db.Status.Instances = instances
	db.Status.CredentialsSecretRef = secretName
	if db.Status.Lifecycle == "" {
		db.Status.Lifecycle = "Active"
	}

	var ready metav1.Condition
	if clusterErr == nil {
		problem, lacks, restart, err := databaseProblem(ctx, r.Client, db)
		if err != nil {
			return ctrl.Result{}, err
		}
		at, err := time.Parse(time.RFC3339, changed)
		// The programs that run have the password of before, and that works until the new one does.
		comes := strings.HasPrefix(problem, loginWaits) && passwordWaits(secret) && err == nil && time.Since(at) < 5*time.Minute
		if comes {
			problem = ""
		}
		if ready, result = workloadCondition(db, problem, nil); problem != "" {
			ready.Message = "Can't be used: " + redact.Item(problem)
			// StackGres can't work without the API server, which the isolation takes from it.
			if app := production.app; app != nil && app.IsIsolated(strings.TrimPrefix(db.Namespace, app.Name+"-")) {
				ready.Message = "Its domain is isolated. That stops a database, takes none of its data, and lets it start again when it is over. " + ready.Message
			}
		} else if comes {
			result.RequeueAfter = passwordCheck
		} else {
			if err := r.notePassword(ctx, db, secret, changed, "", true); err != nil {
				return ctrl.Result{}, err
			}
			if err := r.recordPassword(ctx, plan.app, db, secret, loginName(db, "")); err != nil {
				return ctrl.Result{}, err
			}
			result.RequeueAfter = databaseCheck
			ready.Message = "Runs, and the Secret " + secretName + " opens it"
		}
		if hasPods || lacks != "" || comes {
			applied, err := appliedCondition(ctx, r.Client, db, old, locked, lacks)
			if err != nil {
				return ctrl.Result{}, err
			}
			if comes {
				applied.Status, applied.Reason, applied.Message = metav1.ConditionFalse, reasonNewPassword, newPasswordComes
			}
			applied.Message = redact.Item(applied.Message)
			setCondition(&db.Status.Conditions, applied)
			// Without a volume, the problem is why.
			if applied.Status == metav1.ConditionFalse && (problem == "" || applied.Reason != reasonNoVolume) {
				says := applied.Message
				if problem != "" { // It ends with what StackGres says already.
					says, _, _ = strings.Cut(says, ". StackGres says: ")
				}
				ready.Message += ". " + says
				result.RequeueAfter = min(result.RequeueAfter, appliedCheck)
				restart = false
			}
		}
		if restart {
			ready.Message += ". Its latest change takes effect only when its pods start again"
		}
		backedUp, err := r.backUp(ctx, db, plan, problem == "")
		if err != nil {
			return ctrl.Result{}, err
		}
		if problem == "" {
			ready.Message += ". " + backedUp
		}
		if err := r.sayRestored(ctx, db, plan, noNode, &ready); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		said := "StackGres didn't take the request: " + clusterErr.Error()
		if notRestored := restoreError(""); stderrors.As(clusterErr, &notRestored) {
			said = clusterErr.Error()
		}
		ready, result = workloadCondition(db, said, nil)
		ready.Reason = "NotCreated"
		result.RequeueAfter = time.Minute // StackGres can be installed later.
	}
	if clusterErr == nil && loginsErr == nil && len(db.Status.Consumers) > 0 {
		problem, err := consumersProblem(ctx, r.Client, db)
		if err != nil {
			return ctrl.Result{}, err
		}
		var pending bool
		if pending, loginsErr = r.settleLogins(ctx, production.app, db, logins, problem == ""); pending {
			ready.Message += ". For other domains: " + cmp.Or(problem, "their logins change")
			result.RequeueAfter = min(cmp.Or(result.RequeueAfter, appliedCheck), appliedCheck)
		}
	}
	if loginsErr != nil {
		log.Error(loginsErr, "Failed to settle the logins of other domains", "name", db.Name)
		ready.Message += ". For other domains: " + redact.Item(loginsErr.Error())
		result.RequeueAfter = min(cmp.Or(result.RequeueAfter, appliedCheck), appliedCheck)
	}
	if waits != "" {
		ready.Message += ". " + waits
		result.RequeueAfter = min(result.RequeueAfter, appliedCheck)
	}
	if err := sayLost(ctx, r.Client, db, &ready, &next); err != nil {
		return ctrl.Result{}, err
	}
	db.Status.Ready = ready.Status == metav1.ConditionTrue
	setCondition(&db.Status.Conditions, ready)
	setCondition(&db.Status.Conditions, where.condition) // Read again above.
	if !plan.leaves(db).IsZero() {
		result.RequeueAfter = lastBackupCheck // The deletion of its domain waits.
	}
	reportNotEnforced(db, &db.Status.Conditions)
	if clusterErr == nil {
		if err := r.compareDefaults(ctx, db); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.recordFirstLook(ctx, production.app, db, known); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.recordTakenOver(ctx, production.app, db); err != nil {
			return ctrl.Result{}, err
		}
	}
	r.settleDropped(ctx, db)
	made := &maker{Client: r.Client}
	if clusterErr != nil { // What came after the first error wasn't looked at.
		made.failed = true
		if made.compared, made.gone, err = r.lookHeld(ctx, db); err != nil {
			log.Error(err, "Failed to compare what StackGres runs the database from", "name", db.Name)
			made.compared = false
		}
	}
	made.found = db.Status.Altered
	result = made.finish(ctx, db, &db.Status.Conditions, result)

	if err := r.Status().Update(ctx, db); err != nil {
		return ctrl.Result{}, err
	}

	if awayErr != nil {
		return ctrl.Result{}, fmt.Errorf("note whether the database is away: %w", awayErr)
	}
	log.Info("Reconciled ChoDatabase", "name", db.Name, "instances", instances)
	return result, nil
}

// handleDeletion processes the finalizer on deletion.
func (r *ChoDatabaseReconciler) handleDeletion(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	if !controllerutil.ContainsFinalizer(db, dbFinalizerName) {
		if len(db.Finalizers) == 0 {
			return ctrl.Result{}, nil
		}
		db.Status.Ready = false
		setCondition(&db.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "BeingDeleted", ObservedGeneration: db.Generation,
			Message: "It is being deleted. chorister has deleted what StackGres ran for it, but these finalizers keep it: " + redact.Join(db.Finalizers, ", ") + ". Whoever put them there has to take them off"})
		meta.RemoveStatusCondition(&db.Status.Conditions, conditionAsWritten) // Nothing of it is left.
		return ctrl.Result{}, client.IgnoreNotFound(r.Status().Update(ctx, db))
	}

	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil {
		return ctrl.Result{}, err
	}
	if isAnothers, err := r.isAnothers(ctx, db); err != nil {
		return ctrl.Result{}, err
	} else if isAnothers || lastbackup.MadeNothing(ns, db) {
		if err := r.deleteSecrets(ctx, db); err != nil { // The names of these say which database they are for. An earlier version could make one.
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, patchFinalizer(ctx, r.Client, db, dbFinalizerName, controllerutil.RemoveFinalizer)
	}

	// Check if in sandbox namespace — immediate deletion
	if r.isInSandbox(ctx, db.Namespace) {
		log.Info("Deleting sandbox ChoDatabase immediately", "name", db.Name)
		if err := r.deleteCluster(ctx, db); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.deleteSecrets(ctx, db); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, patchFinalizer(ctx, r.Client, db, dbFinalizerName, controllerutil.RemoveFinalizer)
	}

	plan, err := r.planOf(ctx, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	// The data of production goes only with a last backup, or if an administrator said so.
	var unsaved *lastbackup.Error
	if err := lastbackup.OfDatabase(ctx, liveReader{r.Client}, db, sgClusterName(db)); stderrors.As(err, &unsaved) {
		if err := r.endLogins(ctx, plan.app, db, nil, false); err != nil {
			log.Error(err, "Failed to end the logins of other domains", "name", db.Name)
		}
		wait := deletionCheckInterval
		if len(unsaved.Waiting) > 0 {
			wait = lastBackupCheck
			if _, _, err := r.backUpAsItIs(ctx, db); err != nil {
				return ctrl.Result{}, err
			}
		} else if cluster, err := r.clusterOf(ctx, db); err != nil {
			return ctrl.Result{}, err
		} else if lastbackup.CantBackUp(cluster) == lastbackup.NoBucket {
			// chorister took it out if the ChoCluster named none, and puts it back when there is one again. Else it would never get its last backup.
			if _, _, err := r.backUpAsItIs(ctx, db); err != nil { // Ready has to say all the same what an administrator can do.
				log.Error(err, "Failed to see to the backups", "name", db.Name)
			}
		}
		db.Status.Ready = false
		setCondition(&db.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse,
			Reason: reasonNoLastBackup, Message: "It is being deleted, and waits: " + err.Error(), ObservedGeneration: db.Generation})
		return r.holds(ctx, db, wait)
	} else if err != nil {
		return ctrl.Result{}, err
	}
	if done, err := r.endPasswordRequest(ctx, db, "deleted"); err != nil {
		return ctrl.Result{}, err
	} else if !done {
		return r.holds(ctx, db, appliedCheck)
	}
	claims, err := r.expiredClaims(ctx, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	if err := r.noteClusterDeletion(ctx, plan.app, db, claims...); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.deleteCluster(ctx, db); err != nil {
		return ctrl.Result{}, err
	}
	for i := range claims {
		// Kubernetes keeps it until no pod uses it any more.
		if err := r.Delete(ctx, &claims[i], client.Preconditions{UID: &claims[i].UID}); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, fmt.Errorf("delete volume claim %s: %w", claims[i].Name, err)
		}
		log.Info("Deleted the volume claim of an archived component", "kind", kindDatabase, "name", db.Name, "claim", claims[i].Name)
	}
	if err := r.endLogins(ctx, plan.app, db, nil, true); err != nil {
		return ctrl.Result{}, err
	}
	if plan.app != nil && plan.app.DeletionTimestamp.IsZero() {
		for _, one := range [][3]string{{conditionBackedUp, actionNotBackedUp, actionBackedUpAgain}, {conditionChangesSaved, actionChangesNotSaved, actionChangesSavedAgain}} {
			if err := r.recordBucket(ctx, plan.app, db, one[0], one[1], one[2], metav1.ConditionUnknown, reasonDatabaseDeleted, "The database was deleted"); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	if err := r.deleteSecrets(ctx, db); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, patchFinalizer(ctx, r.Client, db, dbFinalizerName, controllerutil.RemoveFinalizer)
}

// backUpUnpromoted sees to the backups of a database in production that holdUnpromoted left alone, and returns when to look again. Its data is still
// worth backups, and the deletion of its domain waits for the last one, which no promotion can bring about any more. What nobody approved gets nowhere
// by that: only the part of the SGCluster about backups is written, and nothing of that comes from db, see backupPlan.timeout.
func (r *ChoDatabaseReconciler) backUpUnpromoted(ctx context.Context, db *choristerv1alpha1.ChoDatabase, wait ctrl.Result) (ctrl.Result, error) {
	if elsewhere, err := wrongPlace(ctx, r.Client, db); err != nil || elsewhere != "" || !lastbackup.IsOnRecord(db) { // It isn't sure whose that is, or there is nothing.
		return wait, err
	}
	was := db.Status.DeepCopy()
	leaves, again, err := r.backUpAsItIs(ctx, db)
	if err != nil { // Ready says why it is held, and the next look comes soon enough.
		logf.FromContext(ctx).Error(err, "Failed to see to the backups", "name", db.Name)
	}
	if leaves {
		again = lastBackupCheck
	}
	if again > 0 && again < wait.RequeueAfter {
		wait.RequeueAfter = again
	}
	if equality.Semantic.DeepEqual(was, &db.Status) {
		return wait, nil
	}
	return wait, r.Status().Update(ctx, db)
}

// holdMisplaced sees to a ChoDatabase for which chorister made nothing, see lastbackup.MadeNothing. What has the names that it would get can be
// another database's, so nothing is read, written, noted or deleted by them.
func (r *ChoDatabaseReconciler) holdMisplaced(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (ctrl.Result, error) {
	if !db.DeletionTimestamp.IsZero() {
		return r.handleDeletion(ctx, db)
	}
	if err := noteContent(ctx, r.Client, db); err != nil {
		return ctrl.Result{}, err
	}
	if err := patchFinalizer(ctx, r.Client, db, dbFinalizerName, controllerutil.AddFinalizer); err != nil {
		return ctrl.Result{}, err
	}
	message, err := wrongPlace(ctx, r.Client, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	if message == "" { // Its namespace says something else since.
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	before := db.DeepCopy()
	// An earlier version of chorister noted here what it found under these names.
	maps.DeleteFunc(db.Status.StackGres, func(key, _ string) bool { return !strings.HasPrefix(key, kindSecret+"/") })
	db.Status.StackGresFields = nil
	db.Status.Conditions = slices.DeleteFunc(db.Status.Conditions, func(c metav1.Condition) bool { return c.Type != "Ready" && c.Type != lifecycleDeletable })
	lifecycleOf(db).endArchive(db)
	db.Status.Ready = false
	setCondition(&db.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: ownership.ReasonWrongNamespace, Message: message, ObservedGeneration: db.Generation})
	if !equality.Semantic.DeepEqual(before.Status, db.Status) {
		err = r.Status().Update(ctx, db)
	}
	return ctrl.Result{RequeueAfter: uneditedInterval}, err
}

// isAnothers says whether another ChoDatabase has a record of what StackGres runs db from. An earlier version of chorister could write it for both.
// Then it goes with the last one.
func (r *ChoDatabaseReconciler) isAnothers(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (bool, error) {
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, list, client.InNamespace(db.Namespace)); err != nil {
		return false, fmt.Errorf("list the databases beside %s: %w", db.Name, err)
	}
	return slices.ContainsFunc(list.Items, func(other choristerv1alpha1.ChoDatabase) bool {
		return other.Name != db.Name && sgClusterName(&other) == sgClusterName(db) && lastbackup.IsOnRecord(&other)
	}), nil
}

// sgClusterName is the name of the SGCluster of db, of its SGInstanceProfile and SGScript, and
// of the user and the database in it.
func sgClusterName(db *choristerv1alpha1.ChoDatabase) string {
	return compiler.StackGresName(db)
}

// deleteCluster deletes what StackGres runs the database from. None of it has an owner, because
// Kubernetes would delete what has one for whoever acts under the name of its garbage
// collector, so nobody else does it.
func (r *ChoDatabaseReconciler) deleteCluster(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	for _, gvk := range madeForDatabases {
		object := &unstructured.Unstructured{}
		object.SetGroupVersionKind(gvk)
		object.SetNamespace(db.Namespace)
		object.SetName(sgClusterName(db))
		if err := r.Delete(ctx, object); err != nil && !errors.IsNotFound(err) && !isNoMatchError(err) {
			return fmt.Errorf("delete %s %s: %w", gvk.Kind, object.GetName(), err)
		}
	}
	return nil
}

// deleteSecrets deletes the login of a database that is being deleted, and the key of its backups.
func (r *ChoDatabaseReconciler) deleteSecrets(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	// The garbage collector would do that too, but the rule "parts" doesn't let it: it can't tell a database that is gone from one that
	// somebody only wrote on the Secret.
	for _, name := range []string{loginSecret(db), compiler.BackupSecretName(db)} {
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: db.Namespace, Name: name}, secret); errors.IsNotFound(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("read the Secret %s: %w", name, err)
		}
		if owner := metav1.GetControllerOf(secret); !isSameSecret(db, secret) && (owner == nil || owner.UID != db.UID) {
			continue // It isn't from chorister.
		}
		if err := r.Delete(ctx, secret, client.Preconditions{UID: &secret.UID}); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete the Secret %s: %w", name, err)
		}
	}
	return nil
}

// noteClusterDeletion puts on record in app that chorister is about to delete the SGCluster of db
// itself, and its volume claims, if their time is over. So that they go with their database is no news, see wentWithDatabase and collected.
func (r *ChoDatabaseReconciler) noteClusterDeletion(ctx context.Context, app *choristerv1alpha1.ChoApplication, db *choristerv1alpha1.ChoDatabase, claims ...corev1.PersistentVolumeClaim) error {
	if app == nil {
		return nil
	}
	name := client.ObjectKey{Namespace: db.Namespace, Name: sgClusterName(db)}
	cluster, err := clusterNow(ctx, r.Client, name)
	if err != nil {
		return err
	}
	goes := map[string]client.Object{sgClusterGVK.Kind + "/" + name.String(): cluster}
	for i := range claims {
		goes[kindClaim+"/"+client.ObjectKeyFromObject(&claims[i]).String()] = &claims[i]
	}
	now, noted := metav1.Now(), false
	app = app.DeepCopy()
	for key, object := range goes {
		volume, ok := app.Status.Volumes[key]
		if !ok || volume.DeletedAt != nil || object == nil || object.GetDeletionTimestamp() != nil || string(object.GetUID()) != volume.UID {
			continue
		}
		volume.DeletedAt, noted = &now, true
		app.Status.Volumes[key] = volume
	}
	if !noted {
		return nil
	}
	return r.Status().Update(ctx, app)
}

// expiredClaims returns the volume claims that go with db, which somebody is deleting: only if its time in the archive is over, and only those
// that are on record as its own. Kubernetes collects them for the StatefulSet of the SGCluster, but not if they have no owner, because that one
// was lost and chorister took it off, or another one.
func (r *ChoDatabaseReconciler) expiredClaims(ctx context.Context, db *choristerv1alpha1.ChoDatabase) ([]corev1.PersistentVolumeClaim, error) {
	l := lifecycleOf(db)
	if !l.archived() || !over(*l.deletableAfter) {
		return nil, nil // Somebody got past the rules. That is no reason to lose data.
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: db.Namespace}, ns); err != nil || !ns.DeletionTimestamp.IsZero() {
		return nil, client.IgnoreNotFound(err) // They go with the namespace.
	}
	app, component, err := recordOf(ctx, r.Client, ns, db)
	if err != nil {
		return nil, err
	}
	var known map[string]choristerv1alpha1.PromotedVolume
	if app != nil {
		if !app.DeletionTimestamp.IsZero() {
			return nil, nil // The namespace goes next.
		}
		known = app.Status.Volumes
		if component == nil || component.UID != string(db.UID) || !over(component.DeletableAfter) {
			logf.FromContext(ctx).Info("Left the volume claims of a deleted ChoDatabase, because its application doesn't say that their time is over", "name", db.Name)
			return nil, nil
		}
	}
	content, err := readPromotionContent(ctx, r.Client, db.Namespace)
	if err != nil {
		return nil, err
	}
	claims, err := content.claimsOf(ctx, liveReader{r.Client}, db)
	if err != nil {
		return nil, err
	}
	isOurs := func(claim *corev1.PersistentVolumeClaim) bool {
		// Kubernetes names what a StatefulSet asks for after it. Anybody can write the label of a database on something else.
		end := strings.LastIndex(claim.Name, "-")
		if _, err := strconv.Atoi(claim.Name[end+1:]); err != nil || !strings.HasSuffix(claim.Name[:max(end, 0)], "-"+sgClusterName(db)) {
			return false
		}
		if volume, ok := known[kindClaim+"/"+client.ObjectKeyFromObject(claim).String()]; ok && volume.UID == string(claim.UID) {
			// One that a promotion left behind before, because the database got fewer instances, has a time of its own.
			return volume.Component == kindDatabase+"/"+client.ObjectKeyFromObject(db).String() && (volume.DeletableAfter == nil || over(volume.DeletableAfter))
		}
		_, seen := db.Status.Owners[ownersKey(kindClaim, claim)]
		return seen
	}
	return slices.DeleteFunc(claims, func(claim corev1.PersistentVolumeClaim) bool {
		if claim.DeletionTimestamp != nil {
			return true
		}
		if !isOurs(&claim) {
			logf.FromContext(ctx).Info("Left a volume claim that isn't on record as one of a deleted ChoDatabase, or whose own time isn't over", "name", db.Name, "claim", claim.Name)
			return true
		}
		return false
	}), nil
}

// isNoMatchError returns true if the error indicates no matching CRD was found.
func isNoMatchError(err error) bool {
	if err == nil {
		return false
	}
	var noMatch *meta.NoKindMatchError
	return stderrors.As(err, &noMatch)
}

// isInSandbox returns true if the namespace has a sandbox label.
func (r *ChoDatabaseReconciler) isInSandbox(ctx context.Context, namespace string) bool {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
		return false
	}
	_, ok := ns.Labels[labelSandbox]
	return ok
}

// ensureSGCluster creates or updates a StackGres SGCluster for the database.
func (r *ChoDatabaseReconciler) ensureSGCluster(ctx context.Context, db *choristerv1alpha1.ChoDatabase, name string, profileName string, instances int32, storageClassName string, plan *backupPlan) error {
	own := buildSGCluster(db, name, profileName, instances, storageClassName)
	if plan.restarts {
		// StackGres then starts the pods again that differ from what they should be, one after the other.
		if err := unstructured.SetNestedField(own.Object, "Always", "spec", "pods", "updateStrategy", "type"); err != nil {
			return err
		}
	}
	if plan.storage != "" {
		if err := unstructured.SetNestedSlice(own.Object, plan.backups(), "spec", "configurations", "backups"); err != nil {
			return err
		}
	}
	if plan.storage != "" || db.Status.StackGres[sgPostgresConfigGVK.Kind+"/"+name] != "" { // It keeps that without a bucket.
		if err := r.ensurePostgresConfig(ctx, db); err != nil {
			return fmt.Errorf("say how often PostgreSQL sends its changes: %w", err)
		}
		if err := unstructured.SetNestedField(own.Object, name, "spec", "configurations", "sgPostgresConfig"); err != nil {
			return err
		}
	}
	if err := r.earlierData(ctx, db, own); err != nil {
		return err
	}
	if err := r.beginWithBackup(ctx, db, own, plan); err != nil {
		return err
	}
	return r.ensureMade(ctx, db, own, func(there, own *unstructured.Unstructured) {
		keepOtherScripts(there, own)
		keepBackupSettings(there, own)
	})
}

// ensureOwnFields creates the object, or writes the fields that it has into the one that is
// there. All others are left as they are: StackGres fills in many when an object is created,
// and refuses one from which they are gone. A list is one field: keep puts into own what has to
// stay of the one that is there.
func (r *ChoDatabaseReconciler) ensureOwnFields(ctx context.Context, own *unstructured.Unstructured, keep func(there, own *unstructured.Unstructured)) error {
	_, err := r.writeOwnFields(ctx, own, keep, func(_, _ *unstructured.Unstructured) error { return nil })
	return err
}

// writeOwnFields does the work for ensureOwnFields, and returns what is there afterwards, or
// nothing if it made it just now. It calls first before it writes, with the object as it is and as
// it will be, or with nothing if there is none.
func (r *ChoDatabaseReconciler) writeOwnFields(ctx context.Context, own *unstructured.Unstructured, keep func(there, own *unstructured.Unstructured), first func(before, after *unstructured.Unstructured) error) (*unstructured.Unstructured, error) {
	there := &unstructured.Unstructured{}
	there.SetGroupVersionKind(own.GroupVersionKind())
	if err := r.Get(ctx, client.ObjectKeyFromObject(own), there); err != nil {
		if !errors.IsNotFound(err) {
			return nil, err
		}
		if err := first(nil, own); err != nil {
			return nil, err
		}
		return nil, r.Create(ctx, own)
	}
	before := there.DeepCopy()
	if keep != nil {
		keep(there, own)
	}
	setFields(there.Object, own.Object)
	if equality.Semantic.DeepEqual(before, there) {
		return there, nil
	}
	if err := first(before, there); err != nil {
		return nil, err
	}
	return there, r.Update(ctx, there)
}

// setFields writes the fields of own into object, and leaves the others.
func setFields(object, own map[string]any) {
	for key, value := range own {
		inner, isMap := value.(map[string]any)
		if there, ok := object[key].(map[string]any); ok && isMap {
			setFields(there, inner)
			continue
		}
		object[key] = value
	}
}

// buildSGCluster constructs an unstructured SGCluster with Patroni HA. It names no other object
// of StackGres but its profile: StackGres makes a default for each one that is left out, and
// starts nothing at all while one that is named is missing. For the backups see ensureSGCluster.
func buildSGCluster(db *choristerv1alpha1.ChoDatabase, name, profileName string, instances int32, storageClassName string) *unstructured.Unstructured {
	volumeSize := validation.DatabaseVolume(db.Spec.Size)

	persistentVolume := map[string]any{
		"size": volumeSize,
	}
	if storageClassName != "" {
		persistentVolume["storageClass"] = storageClassName
	}

	return ofStackGres(db, sgClusterGVK, map[string]any{
		"instances": int64(instances),
		"postgres": map[string]any{
			"version": compiler.PostgresVersion,
			"flavor":  "vanilla",
		},
		"sgInstanceProfile": profileName,
		"managedSql": map[string]any{
			"scripts": []any{map[string]any{"sgScript": name}},
		},
		"pods": map[string]any{
			"persistentVolume": persistentVolume,
			// Else a new version of StackGres would start all databases again.
			"updateStrategy": map[string]any{"type": "OnlyDbOps"},
			// Else only the container with PostgreSQL has limits, and with a quota Kubernetes counts its default for each of the others.
			"resources": map[string]any{"enableClusterLimitsRequirements": true},
		},
		"nonProductionOptions": map[string]any{
			"disableClusterPodAntiAffinity": !db.Spec.HA,
		},
	})
}

// databaseManager is in the label managed-by of what chorister makes in StackGres.
const databaseManager = "chodatabase-controller"

// ofStackGres returns an object of StackGres for db.
func ofStackGres(db *choristerv1alpha1.ChoDatabase, kind schema.GroupVersionKind, spec map[string]any) *unstructured.Unstructured {
	object := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	object.SetGroupVersionKind(kind)
	object.SetNamespace(db.Namespace)
	object.SetName(sgClusterName(db))
	object.SetLabels(map[string]string{
		labelApplication: db.Spec.Application,
		labelDomain:      compiler.DomainOf(db),
		labelManagedBy:   databaseManager,
	})
	return object
}

// ensureSGInstanceProfile creates or updates a StackGres SGInstanceProfile.
func (r *ChoDatabaseReconciler) ensureSGInstanceProfile(ctx context.Context, db *choristerv1alpha1.ChoDatabase, name string) error {
	cpu, memory := dbProfileResources(db.Spec.Size)

	// The pod that starts a backup only waits for the one of the database. StackGres would ask for
	// a whole CPU for it, and the backup waits while no node has that. It may take more than is kept free for it: what it does
	// itself before and after takes seconds of CPU, and whoever deletes a database waits for its last backup.
	limits := map[string]any{"backup.create-backup": map[string]any{"cpu": "250m", "memory": "128Mi"}}
	requests := map[string]any{"backup.create-backup": map[string]any{"cpu": "50m", "memory": "128Mi"}}
	for container, most := range besideDatabase {
		limits[container], requests[container] = map[string]any{"cpu": most.cpu, "memory": most.memory}, map[string]any{"cpu": "10m", "memory": most.usual}
	}
	return r.ensureMade(ctx, db, ofStackGres(db, sgInstanceProfileGVK, map[string]any{
		"cpu": cpu, "memory": memory, "containers": limits, "requests": map[string]any{"containers": requests},
	}), nil)
}

// besideDatabase is what the containers may take that StackGres puts beside the one with PostgreSQL, 1 CPU and 1Gi in all, and
// the memory that is kept free for each. That is at least what StackGres itself would give them, and part of what a quota has to
// have room for (see DomainQuota). Those that prepare the pod run before, with the limits of PostgreSQL.
var besideDatabase = map[string]struct{ cpu, memory, usual string }{
	"cluster-controller":           {"250m", "512Mi", "128Mi"},
	"pgbouncer":                    {"250m", "128Mi", "32Mi"},
	"postgres-util":                {"250m", "128Mi", "32Mi"},
	"prometheus-postgres-exporter": {"250m", "256Mi", "64Mi"},
}

// dbProfileResources returns (cpu, memory) for the given database sizing tier.
func dbProfileResources(size string) (string, string) {
	switch size {
	case "small":
		return "1", "2Gi"
	case "medium":
		return "2", "4Gi"
	case "large":
		return "4", "8Gi"
	default:
		return "1", "2Gi"
	}
}

// generatePassword generates a cryptographically secure random password.
func generatePassword(length int) (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, length)
	for i := range result {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		result[i] = chars[idx.Int64()]
	}
	return string(result), nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *ChoDatabaseReconciler) SetupWithManager(mgr ctrl.Manager) error {
	c, err := ctrl.NewControllerManagedBy(mgr).
		WithEventFilter(seesDeletions).
		For(&choristerv1alpha1.ChoDatabase{}).
		Owns(&corev1.Secret{}).
		// The login of a consumer is in another namespace, and its programs have none while it is gone.
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, secret client.Object) []reconcile.Request {
			namespace, name, _ := strings.Cut(secret.GetAnnotations()[loginOfAnnotation], "/")
			return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: namespace, Name: name}}}
		}), builder.WithPredicates(goes, predicate.NewPredicateFuncs(func(o client.Object) bool { return strings.Contains(o.GetAnnotations()[loginOfAnnotation], "/") }))).
		Watches(&appsv1.StatefulSet{}, handler.EnqueueRequestsFromMapFunc(r.databaseOf)).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.databaseOf), builder.WithPredicates(postgresGoes)).
		Watches(&corev1.PersistentVolumeClaim{}, handler.EnqueueRequestsFromMapFunc(r.databaseOf), builder.WithPredicates(ownersChanged)).
		Watches(&storagev1.StorageClass{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{})).
		Watches(&choristerv1alpha1.ChoApplication{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{}), componentWakers).
		// Somebody may have allowed to delete one without a last backup.
		Watches(&choristerv1alpha1.ChoApplication{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{}),
			builder.WithPredicates(predicate.AnnotationChangedPredicate{})).
		// A way can be for named programs, and opens when one of those is there.
		Watches(&choristerv1alpha1.ChoCompute{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{}),
			builder.WithPredicates(predicate.Funcs{UpdateFunc: func(event.UpdateEvent) bool { return false }})).
		// It names the bucket of the backups.
		Watches(&choristerv1alpha1.ChoCluster{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{}),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("chodatabase").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, r.databaseOf, append([]schema.GroupVersionKind{sgPoolingConfigGVK, sgBackupGVK, roleKind}, madeForDatabases...)...)
}

// databaseOf maps an SGCluster, which is made again if it is gone, its configurations and Roles, and the
// StatefulSet that StackGres makes from it with its pods to their ChoDatabase.
func (r *ChoDatabaseReconciler) databaseOf(ctx context.Context, cluster client.Object) []reconcile.Request {
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, list, client.InNamespace(cluster.GetNamespace())); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list databases for an object of StackGres")
		return nil
	}
	// Its own name counts too: whoever may change an SGCluster can also give it an owner.
	names := []string{cluster.GetName(), cluster.GetLabels()["stackgres.io/cluster-name"]} // of a volume claim
	if owner := metav1.GetControllerOf(cluster); owner != nil && (owner.Kind == sgClusterGVK.Kind || owner.Kind == kindStatefulSet) {
		names = append(names, owner.Name)
	}
	var requests []reconcile.Request
	for i := range list.Items {
		// The metadata of a backup doesn't say of which database it is.
		if slices.Contains(names, sgClusterName(&list.Items[i])) || cluster.GetObjectKind().GroupVersionKind().Kind == sgBackupGVK.Kind {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}
