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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChoDatabaseSpec defines the desired state of ChoDatabase.
// +kubebuilder:validation:XValidation:rule="!has(self.restoreTime) || has(self.restoreFrom)",message="restoreTime needs restoreFrom, which says where the backups are"
// +kubebuilder:validation:XValidation:rule="self.application == oldSelf.application && self.domain == oldSelf.domain",message="application and domain can't be changed, because what runs is named after them: delete it, and create it where it belongs"
type ChoDatabaseSpec struct {
	// application is the parent application name.
	Application string `json:"application"`

	// domain is the domain this database belongs to. It becomes part of the name of the database, of its user and of the address.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]*$`
	Domain string `json:"domain"`

	// engine is the database engine.
	// +kubebuilder:validation:Enum=postgres
	// +kubebuilder:default=postgres
	Engine string `json:"engine"`

	// size is small, medium or large. Any other is small.
	// +optional
	Size string `json:"size,omitempty"`

	// ha runs a second instance, on another node. It takes over when the first one stops, and what was
	// written in the last moment before a crash can be lost.
	// +optional
	HA bool `json:"ha,omitempty"`

	// resources defines explicit CPU/memory/storage (instead of the size).
	// Not enforced yet: the size decides.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// restoreFrom is a backup of this database, as status.lastBackup.path names it. Production begins with
	// what is in it, up to the last change that reached the bucket. It counts only for a database that has
	// no data there yet, or none that can come back because its machine or volume is gone for good: a
	// promotion doesn't put it over other data. In a sandbox the database begins empty.
	// +kubebuilder:validation:Pattern=`^s3://[a-z0-9.-]+/sgbackups\.stackgres\.io/[a-z0-9-]+/[a-z0-9-]+/[0-9-]+/[0-9]+$`
	// +kubebuilder:validation:MaxLength=300
	// +optional
	RestoreFrom string `json:"restoreFrom,omitempty"`

	// restoreTime has the database in restoreFrom come back as it was at this time, and not at its last change, for example
	// 2026-12-26T14:30:00Z or 2026-12-26T15:30:00+01:00. chorister takes the newest backup that was complete by then, and
	// the changes after it. It takes no time that the files in the bucket can't lead to.
	// +optional
	RestoreTime *metav1.Time `json:"restoreTime,omitempty"`
}

// UnseenBackups is what chorister knew when it couldn't look for backups any more.
type UnseenBackups struct {
	// lastBackup is what status.lastBackup was then.
	// +optional
	LastBackup *DatabaseBackup `json:"lastBackup,omitempty"`
}

// DatabaseBackup is a complete backup of a database.
type DatabaseBackup struct {
	// name is that of the SGBackup in the namespace of the database.
	Name string `json:"name"`

	// startedAt is when it began. What was written before that is in it.
	StartedAt metav1.Time `json:"startedAt"`

	// finishedAt is when all of it was in the bucket.
	FinishedAt metav1.Time `json:"finishedAt"`

	// path is where it lies, as s3://bucket/folder. It stays there when the database is deleted.
	Path string `json:"path"`
}

// SavedChanges says which changes of a database are in the bucket, besides its last backup. PostgreSQL
// writes them into numbered files, and a restored database ends with the first that is missing.
type SavedChanges struct {
	// until says that all changes up to then are there.
	Until metav1.Time `json:"until"`

	// checkedAt is when chorister last looked, or tried to.
	CheckedAt metav1.Time `json:"checkedAt"`

	// sign is what the primary instance noted last when chorister looked: since when it is the primary one, and the time of
	// its last sign. The clock of its machine can be wrong, so only a change of it counts.
	// +optional
	Sign string `json:"sign,omitempty"`

	// asOf is until when chorister knows how much the database had written. It stands still while no instance takes writes.
	// +optional
	AsOf *metav1.Time `json:"asOf,omitempty"`

	// slow is when PostgreSQL last had an hour for a file that isn't full, because the bucket was away.
	// +optional
	Slow *metav1.Time `json:"slow,omitempty"`

	// file is the last one up to which none is missing, without the end that says how it is compressed.
	File string `json:"file"`

	// missingSince is when chorister found that the one after it isn't there although later ones are or were.
	// If that is still so when it looks again, chorister starts a backup.
	// +optional
	MissingSince *metav1.Time `json:"missingSince,omitempty"`

	// waits is what has to arrive before until gets later.
	// +optional
	Waits *AwaitedChanges `json:"waits,omitempty"`
}

// AwaitedChanges is how far a database was at some time.
type AwaitedChanges struct {
	// segment is the number of the file that it wrote into.
	Segment int64 `json:"segment"`

	// since is when that was.
	Since metav1.Time `json:"since"`
}

// RestoredBackup is the backup that a database began with.
type RestoredBackup struct {
	// path is where it lies, as in spec.restoreFrom.
	Path string `json:"path"`

	// time is spec.restoreTime, if there was one: what changed later isn't in the database.
	// +optional
	Time *metav1.Time `json:"time,omitempty"`

	// backup is the name in the bucket of the one that chorister took for that time. Without a time it is the newest one there.
	// +optional
	Backup string `json:"backup,omitempty"`

	// at is when the database could be used with what was in it.
	At metav1.Time `json:"at"`
}

// DatabaseConsumer is the login that another domain has to a database.
type DatabaseConsumer struct {
	// application and domain are those of the consumer.
	Application string `json:"application"`
	Domain      string `json:"domain"`

	// user is its name in PostgreSQL.
	User string `json:"user"`

	// access is what it may do: read or write.
	Access string `json:"access"`

	// since is when it got this login, or this access.
	Since metav1.Time `json:"since"`

	// secret is the name of the Secret with the login, in the namespace of the consumer. It is
	// empty until the audit log has the login.
	// +optional
	Secret string `json:"secret,omitempty"`

	// works says that PostgreSQL took the user, its password and its rights.
	// +optional
	Works bool `json:"works,omitempty"`

	// admitted says that works was true once since the database began, so the way is open. A database that
	// comes out of a backup knows the logins of that time, until chorister's script has run there.
	// +optional
	Admitted bool `json:"admitted,omitempty"`

	// gone says that the way is closed. The Secret is deleted.
	// +optional
	Gone bool `json:"gone,omitempty"`

	// droppedAt is when chorister saw that PostgreSQL has dropped the user, or that the database is
	// gone. Only the audit log doesn't have that yet.
	// +optional
	DroppedAt *metav1.Time `json:"droppedAt,omitempty"`
}

// PasswordNotes is what a Secret with a login says about its password.
type PasswordNotes struct {
	// changed is when the password in the Secret was made.
	// +optional
	Changed string `json:"changed,omitempty"`

	// works is the time of the password that opens the database.
	// +optional
	Works string `json:"works,omitempty"`

	// askedBy is who asked for the password, with a seal, until the audit log has that it works.
	// +optional
	AskedBy string `json:"askedBy,omitempty"`
}

// ChoDatabaseStatus defines the observed state of ChoDatabase.
type ChoDatabaseStatus struct {
	// conditions represent the current state of the ChoDatabase resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// audited is what the spec was after its last edit. What differs from that without
	// another edit can't be promoted.
	// +optional
	Audited *AuditedState `json:"audited,omitempty"`

	// ready indicates whether the database is fully available.
	// +optional
	Ready bool `json:"ready,omitempty"`

	// credentialsSecretRef is the name of the Secret that opens the database, with the keys uri, host, port,
	// database, username and password. A ChoCompute names it in env. Whoever may change the password in it
	// changes the one of the database.
	// +optional
	CredentialsSecretRef string `json:"credentialsSecretRef,omitempty"`

	// consumers are the other domains that have a login of their own, in production. One whose way
	// is gone stays here until PostgreSQL doesn't know its user any more and the audit log has that.
	// +optional
	Consumers []DatabaseConsumer `json:"consumers,omitempty"`

	// lastBackup is the last one that chorister saw complete in the bucket. The condition BackedUp says whether
	// it is recent enough.
	// +optional
	LastBackup *DatabaseBackup `json:"lastBackup,omitempty"`

	// lostBackup is a later one that StackGres made, and that isn't in the bucket any more, or not all of it, or whose SGBackup is gone. Then
	// lastBackup is the one that a restored database would begin with, if there is one. A new backup that chorister could see there ends that.
	// +optional
	LostBackup *DatabaseBackup `json:"lostBackup,omitempty"`

	// unseen is there from when the ChoCluster names no bucket until there is one again and chorister could look into it. Until then nobody
	// knows whether a backup is still there, so lastBackup is empty, and no deletion goes by one.
	// +optional
	Unseen *UnseenBackups `json:"unseen,omitempty"`

	// changes says up to when the changes since the last backup are in the bucket too. What came later is
	// lost with the volume. The condition ChangesSaved says whether that is as it should be.
	// +optional
	Changes *SavedChanges `json:"changes,omitempty"`

	// restored is set once the database runs with what was in the backup of spec.restoreFrom.
	// That isn't done a second time.
	// +optional
	Restored *RestoredBackup `json:"restored,omitempty"`

	// altered are the objects of StackGres and the Secrets for this database that somebody else changed.
	// +listType=atomic
	// +optional
	Altered []AlteredObject `json:"altered,omitempty"`

	// stackGres has, for each object of StackGres that the database runs from, a hash of what
	// chorister wrote, or of what StackGres made at first and its version then. For a Secret it has the UID and
	// a hash of the names of its entries, and nothing of what they say. If something in an object can be a secret,
	// its hash takes the key of chorister to make, so nobody can find out by it what the secret is.
	// +optional
	StackGres map[string]string `json:"stackGres,omitempty"`

	// passwordNotes has, for each Secret with a login, what chorister last wrote there about its password, or this
	// and what it was about to write. So chorister sees if somebody else changes that or takes it off.
	// +optional
	PasswordNotes map[string][]PasswordNotes `json:"passwordNotes,omitempty"`

	// stackGresFields has, for each of these that StackGres made, a hash of what each field said then. So
	// chorister can name what somebody changes or takes away. It is missing if the fields need too much room.
	// For each object that chorister made it also has a hash of each label that chorister wrote there. A field that chorister
	// was about to write, without knowing yet whether it did, has the hash of before and the one of after.
	// +optional
	StackGresFields map[string]map[string]string `json:"stackGresFields,omitempty"`

	// owners has, for each volume claim and other object that StackGres or Kubernetes gives an owner, the UIDs of the
	// owners that chorister saw on it while they were there, with " controller" after the one that is its controller. An
	// owner that is gone and isn't here is a forged one, and one that is there and that somebody replaced or took off is put back. The key
	// is the kind, the name and the UID of the object.
	// +optional
	Owners map[string][]string `json:"owners,omitempty"`

	// instances is the number of instances StackGres was asked for.
	// +optional
	Instances int32 `json:"instances,omitempty"`

	// lifecycle is the stateful resource lifecycle state.
	// +kubebuilder:validation:Enum=Active;Archived;Deletable
	// +optional
	Lifecycle string `json:"lifecycle,omitempty"`

	// archivedAt is when the resource was archived.
	// +optional
	ArchivedAt *metav1.Time `json:"archivedAt,omitempty"`

	// deletableAfter is when the resource becomes eligible for explicit deletion.
	// +optional
	DeletableAfter *metav1.Time `json:"deletableAfter,omitempty"`

	// compiledWithRevision is the controller revision that compiled this resource.
	// +optional
	CompiledWithRevision string `json:"compiledWithRevision,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Engine",type=string,JSONPath=`.spec.engine`
// +kubebuilder:printcolumn:name="Size",type=string,JSONPath=`.spec.size`
// +kubebuilder:printcolumn:name="HA",type=boolean,JSONPath=`.spec.ha`
// +kubebuilder:printcolumn:name="Ready",type=boolean,JSONPath=`.status.ready`
// +kubebuilder:printcolumn:name="Lifecycle",type=string,JSONPath=`.status.lifecycle`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ChoDatabase is the Schema for the chodatabases API.
type ChoDatabase struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChoDatabaseSpec   `json:"spec,omitempty"`
	Status ChoDatabaseStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ChoDatabaseList contains a list of ChoDatabase.
type ChoDatabaseList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChoDatabase `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChoDatabase{}, &ChoDatabaseList{})
}
