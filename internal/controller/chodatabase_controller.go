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
	stderrors "errors"
	"fmt"
	"math/big"
	"time"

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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
	"github.com/chorister-dev/chorister/internal/compiler"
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
	sgBackupGVK = schema.GroupVersionKind{
		Group: "stackgres.io", Version: "v1", Kind: "SGBackup",
	}
)

// ChoDatabaseReconciler reconciles a ChoDatabase object
type ChoDatabaseReconciler struct {
	client.Client
	Scheme             *runtime.Scheme
	ControllerRevision string
}

// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=chorister.dev,resources=chodatabases/finalizers,verbs=update
// +kubebuilder:rbac:groups=chorister.dev,resources=choclusters,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=stackgres.io,resources=sgclusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=stackgres.io,resources=sginstanceprofiles,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=stackgres.io,resources=sgbackups,verbs=get;list;watch;create

// Reconcile moves the cluster state to match the desired ChoDatabase spec.
func (r *ChoDatabaseReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	db := &choristerv1alpha1.ChoDatabase{}
	if err := r.Get(ctx, req.NamespacedName, db); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Controller revision labeling — skip if namespace revision doesn't match
	if r.ControllerRevision != "" {
		if skip, err := ShouldSkipForRevision(ctx, r.Client, r.ControllerRevision, db.Namespace); err != nil {
			return ctrl.Result{}, err
		} else if skip {
			log.Info("Skipping reconciliation: revision mismatch", "namespace", db.Namespace, "controllerRevision", r.ControllerRevision)
			return ctrl.Result{}, nil
		}
	}

	if err := markVolumes(ctx, r.Client, db); err != nil {
		return ctrl.Result{}, err
	}

	// Handle deletion via finalizer
	if !db.DeletionTimestamp.IsZero() {
		return r.handleDeletion(ctx, db)
	}

	// Add finalizer if not present
	if !controllerutil.ContainsFinalizer(db, dbFinalizerName) {
		controllerutil.AddFinalizer(db, dbFinalizerName)
		if err := r.Update(ctx, db); err != nil {
			return ctrl.Result{}, err
		}
	}

	if lifecycleOf(db).archived() {
		return reconcileArchived(ctx, r.Client, db)
	}

	// ---- Normal Active reconciliation ----

	// Determine instance count based on HA setting
	instances := int32(1)
	if db.Spec.HA {
		instances = 2
	}

	where, err := chooseDisk(ctx, r.Client, db, "", true, validation.ClaimOfDatabase(db))
	if err != nil {
		return ctrl.Result{}, err
	}
	setCondition(&db.Status.Conditions, where.condition)
	if where.refused {
		db.Status.Ready = false
		setCondition(&db.Status.Conditions, where.ready())
		return ctrl.Result{RequeueAfter: diskCheckInterval}, r.Status().Update(ctx, db)
	}

	// Ensure what StackGres runs the database from. The SGCluster comes last, because StackGres
	// starts nothing while an object that it names is missing.
	clusterName := sgClusterName(db)
	clusterErr := r.ensureSGInstanceProfile(ctx, db, clusterName)
	if clusterErr == nil {
		clusterErr = r.ensureSGCluster(ctx, db, clusterName, clusterName, instances, where.class)
	}
	if clusterErr != nil {
		log.Error(clusterErr, "Failed to ensure the database in StackGres", "name", clusterName)
		// Non-fatal: continue even if StackGres CRDs are not installed
	}

	// Ensure credential secret
	secretName := fmt.Sprintf("%s--database--%s-credentials", db.Spec.Domain, db.Name)
	if err := r.ensureCredentialSecret(ctx, db, secretName); err != nil {
		return ctrl.Result{}, err
	}

	// Update status
	if err := r.Get(ctx, req.NamespacedName, db); err != nil {
		return ctrl.Result{}, err
	}
	db.Status.Instances = instances
	db.Status.CredentialsSecretRef = secretName
	if db.Status.Lifecycle == "" {
		db.Status.Lifecycle = "Active"
	}

	ready := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            fmt.Sprintf("StackGres was asked for %d instance(s). Whether they run isn't checked", instances),
		ObservedGeneration: db.Generation,
	}
	var result ctrl.Result
	if clusterErr != nil {
		ready.Status, ready.Reason = metav1.ConditionFalse, "NotCreated"
		ready.Message = fmt.Sprintf("There is no database: StackGres didn't take the request: %v", clusterErr)
		result.RequeueAfter = time.Minute // StackGres can be installed later.
	}
	lost, err := lostData(ctx, r.Client, db)
	if err != nil {
		return ctrl.Result{}, err
	}
	sayLost(&ready, lost)
	db.Status.Ready = ready.Status == metav1.ConditionTrue
	setCondition(&db.Status.Conditions, ready)
	setCondition(&db.Status.Conditions, where.condition) // Read again above.
	reportNotEnforced(db, &db.Status.Conditions)

	if err := r.Status().Update(ctx, db); err != nil {
		return ctrl.Result{}, err
	}

	log.Info("Reconciled ChoDatabase", "name", db.Name, "instances", instances)
	return result, nil
}

// handleDeletion processes the finalizer on deletion.
func (r *ChoDatabaseReconciler) handleDeletion(ctx context.Context, db *choristerv1alpha1.ChoDatabase) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	if !controllerutil.ContainsFinalizer(db, dbFinalizerName) {
		return ctrl.Result{}, nil
	}

	// Check if in sandbox namespace — immediate deletion
	if r.isInSandbox(ctx, db.Namespace) {
		log.Info("Deleting sandbox ChoDatabase immediately", "name", db.Name)
		if err := r.deleteCluster(ctx, db); err != nil {
			return ctrl.Result{}, err
		}
		controllerutil.RemoveFinalizer(db, dbFinalizerName)
		return ctrl.Result{}, r.Update(ctx, db)
	}

	// Production: trigger StackGres SGBackup before removing finalizer.
	if db.Status.FinalSnapshotRef == "" {
		backupName := fmt.Sprintf("final-%s-%s", db.Name, time.Now().Format("20060102-150405"))
		sgBackup := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "stackgres.io/v1",
				"kind":       "SGBackup",
				"metadata": map[string]any{
					"name":      backupName,
					"namespace": db.Namespace,
				},
				"spec": map[string]any{
					"sgCluster":        sgClusterName(db),
					"managedLifecycle": false,
				},
			},
		}
		if err := r.Create(ctx, sgBackup); err != nil {
			// If the SGBackup already exists or SGCluster is gone, record the name anyway.
			// If StackGres CRDs are not installed, skip the backup gracefully.
			if !errors.IsAlreadyExists(err) && !errors.IsNotFound(err) && !runtime.IsNotRegisteredError(err) && !isNoMatchError(err) {
				return ctrl.Result{}, fmt.Errorf("creating final SGBackup: %w", err)
			}
		}
		db.Status.FinalSnapshotRef = backupName
		if err := r.Status().Update(ctx, db); err != nil {
			return ctrl.Result{}, err
		}
		log.Info("Triggered final SGBackup for ChoDatabase", "name", db.Name, "backup", backupName)
		// Requeue to check backup completion before removing finalizer.
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}

	// Check if backup is complete before removing finalizer.
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(sgBackupGVK)
	if err := r.Get(ctx, types.NamespacedName{Name: db.Status.FinalSnapshotRef, Namespace: db.Namespace}, existing); err == nil {
		phase, _, _ := unstructured.NestedString(existing.Object, "status", "process", "status")
		if phase != "Completed" && phase != "Failed" {
			log.Info("Waiting for final SGBackup to complete", "backup", db.Status.FinalSnapshotRef, "phase", phase)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
	}
	// Backup completed, not found, or failed — proceed with deletion.

	if err := r.deleteCluster(ctx, db); err != nil {
		return ctrl.Result{}, err
	}
	controllerutil.RemoveFinalizer(db, dbFinalizerName)
	return ctrl.Result{}, r.Update(ctx, db)
}

// sgClusterName is the name of the SGCluster of db, and of its SGInstanceProfile.
func sgClusterName(db *choristerv1alpha1.ChoDatabase) string {
	return compiler.StackGresName(db)
}

// deleteCluster deletes what StackGres runs the database from. Neither has an owner, because
// Kubernetes would delete what has one for whoever acts under the name of its garbage
// collector, so nobody else does it.
func (r *ChoDatabaseReconciler) deleteCluster(ctx context.Context, db *choristerv1alpha1.ChoDatabase) error {
	for _, gvk := range []schema.GroupVersionKind{sgClusterGVK, sgInstanceProfileGVK} {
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

// ensureCredentialSecret creates the database credential secret if it doesn't exist.
func (r *ChoDatabaseReconciler) ensureCredentialSecret(ctx context.Context, db *choristerv1alpha1.ChoDatabase, secretName string) error {
	existing := &corev1.Secret{}
	err := r.Get(ctx, types.NamespacedName{Name: secretName, Namespace: db.Namespace}, existing)
	if err == nil {
		// Secret already exists, ensure owner reference
		if !hasOwnerRef(existing, db) {
			if err := controllerutil.SetControllerReference(db, existing, r.Scheme); err != nil {
				return err
			}
			return r.Update(ctx, existing)
		}
		return nil
	}
	if !errors.IsNotFound(err) {
		return err
	}

	// Generate random credentials
	password, err := generatePassword(24)
	if err != nil {
		return fmt.Errorf("generating password: %w", err)
	}

	username := db.Spec.Domain + "_" + db.Name
	host := fmt.Sprintf("%s.%s.svc", db.Name, db.Namespace)
	port := "5432"
	uri := fmt.Sprintf("postgresql://%s:%s@%s:%s/%s", username, password, host, port, db.Name)

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: db.Namespace,
			Labels: map[string]string{
				labelApplication: db.Spec.Application,
				labelDomain:      db.Spec.Domain,
			},
		},
		Data: map[string][]byte{
			"host":     []byte(host),
			"port":     []byte(port),
			"username": []byte(username),
			"password": []byte(password),
			"uri":      []byte(uri),
		},
	}
	if err := controllerutil.SetControllerReference(db, secret, r.Scheme); err != nil {
		return err
	}

	return r.Create(ctx, secret)
}

// ensureSGCluster creates or updates a StackGres SGCluster for the database.
func (r *ChoDatabaseReconciler) ensureSGCluster(ctx context.Context, db *choristerv1alpha1.ChoDatabase, name string, profileName string, instances int32, storageClassName string) error {
	return r.ensureOwnFields(ctx, buildSGCluster(db, name, profileName, instances, storageClassName))
}

// ensureOwnFields creates the object, or writes the fields that it has into the one that is
// there. All others are left as they are: StackGres fills in many when an object is created,
// and refuses one from which they are gone.
func (r *ChoDatabaseReconciler) ensureOwnFields(ctx context.Context, own *unstructured.Unstructured) error {
	there := &unstructured.Unstructured{}
	there.SetGroupVersionKind(own.GroupVersionKind())
	if err := r.Get(ctx, client.ObjectKeyFromObject(own), there); err != nil {
		if !errors.IsNotFound(err) {
			return err
		}
		return r.Create(ctx, own)
	}
	before := there.DeepCopy()
	setFields(there.Object, own.Object)
	if equality.Semantic.DeepEqual(before, there) {
		return nil
	}
	return r.Update(ctx, there)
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
// starts nothing at all while one that is named is missing. So there are no backups yet.
func buildSGCluster(db *choristerv1alpha1.ChoDatabase, name, profileName string, instances int32, storageClassName string) *unstructured.Unstructured {
	volumeSize := dbVolumeSize(db.Spec.Size)

	persistentVolume := map[string]any{
		"size": volumeSize,
	}
	if storageClassName != "" {
		persistentVolume["storageClass"] = storageClassName
	}

	sgCluster := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "stackgres.io/v1",
			"kind":       "SGCluster",
			"metadata": map[string]any{
				"name":      name,
				"namespace": db.Namespace,
				"labels": map[string]any{
					labelApplication:           db.Spec.Application,
					labelDomain:                db.Spec.Domain,
					"chorister.dev/managed-by": "chodatabase-controller",
				},
			},
			"spec": map[string]any{
				"instances": int64(instances),
				"postgres": map[string]any{
					"version": "16",
					"flavor":  "vanilla",
				},
				"sgInstanceProfile": profileName,
				"pods": map[string]any{
					"persistentVolume": persistentVolume,
				},
				"nonProductionOptions": map[string]any{
					"disableClusterPodAntiAffinity": !db.Spec.HA,
				},
			},
		},
	}
	return sgCluster
}

// ensureSGInstanceProfile creates or updates a StackGres SGInstanceProfile.
func (r *ChoDatabaseReconciler) ensureSGInstanceProfile(ctx context.Context, db *choristerv1alpha1.ChoDatabase, name string) error {
	cpu, memory := dbProfileResources(db.Spec.Size)

	desired := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "stackgres.io/v1",
			"kind":       "SGInstanceProfile",
			"metadata": map[string]any{
				"name":      name,
				"namespace": db.Namespace,
				"labels": map[string]any{
					labelApplication:           db.Spec.Application,
					labelDomain:                db.Spec.Domain,
					"chorister.dev/managed-by": "chodatabase-controller",
				},
			},
			"spec": map[string]any{
				"cpu":    cpu,
				"memory": memory,
			},
		},
	}

	return r.ensureOwnFields(ctx, desired)
}

// dbVolumeSize returns the PVC size for the given database sizing tier.
func dbVolumeSize(size string) string {
	switch size {
	case "small":
		return "10Gi"
	case "medium":
		return "50Gi"
	case "large":
		return "200Gi"
	default:
		return "10Gi"
	}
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

// hasOwnerRef checks if the object has an owner reference to the given owner.
func hasOwnerRef(obj metav1.Object, owner metav1.Object) bool {
	for _, ref := range obj.GetOwnerReferences() {
		if ref.UID == owner.GetUID() {
			return true
		}
	}
	return false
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
		For(&choristerv1alpha1.ChoDatabase{}).
		Owns(&corev1.Secret{}).
		Watches(&storagev1.StorageClass{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{})).
		Watches(&choristerv1alpha1.ChoApplication{}, enqueueAll(r.Client, &choristerv1alpha1.ChoDatabaseList{}), componentWakers).
		Named("chodatabase").
		Build(r)
	if err != nil {
		return err
	}
	return watchRules(mgr, c, r.databaseOf, sgClusterGVK)
}

// databaseOf maps an SGCluster to its ChoDatabase, which makes it again if it is gone.
func (r *ChoDatabaseReconciler) databaseOf(ctx context.Context, cluster client.Object) []reconcile.Request {
	list := &choristerv1alpha1.ChoDatabaseList{}
	if err := r.List(ctx, list, client.InNamespace(cluster.GetNamespace())); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list databases for an SGCluster")
		return nil
	}
	for i := range list.Items {
		if sgClusterName(&list.Items[i]) == cluster.GetName() {
			return []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])}}
		}
	}
	return nil
}
