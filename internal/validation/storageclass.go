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

package validation

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"

	choristerv1alpha1 "github.com/chorister-dev/chorister/api/v1alpha1"
)

// Encryption says what a StorageClass tells us about encryption at rest.
type Encryption string

// EncryptedAnnotation, on a StorageClass, is how an administrator declares that its
// provider always encrypts, or never does.
const EncryptedAnnotation = "storageclass.kubernetes.io/is-encrypted"

const (
	// EncryptionOn means the StorageClass asks for encrypted volumes, or an
	// administrator declared it encrypted.
	EncryptionOn Encryption = "encrypted"
	// EncryptionOff means the StorageClass turns encryption off.
	EncryptionOff Encryption = "not encrypted"
	// EncryptionUnknown means the StorageClass doesn't say. Some providers
	// always encrypt, others never do.
	EncryptionUnknown Encryption = "unknown"
)

// encryptingDrivers are the drivers whose documentation says that they encrypt a volume
// because of the parameter "encrypted". Others ignore a parameter they don't know, without
// an error, and make a plain volume.
var encryptingDrivers = []string{
	"ebs.csi.aws.com", "kubernetes.io/aws-ebs",
	"rbd.csi.ceph.com", "cephfs.csi.ceph.com",
	"driver.longhorn.io",
	"diskplugin.csi.alibabacloud.com",
	"csi.scaleway.com",
	"vpc.block.csi.ibm.io",
}

func actsOnEncrypted(driver string) bool {
	return slices.ContainsFunc(encryptingDrivers, func(known string) bool {
		// Rook puts the name of its namespace before that of Ceph's drivers.
		return driver == known || strings.HasSuffix(known, ".csi.ceph.com") && strings.HasSuffix(driver, "."+known)
	})
}

// EncryptionDoubt says why StorageClassEncryption is EncryptionUnknown.
func EncryptionDoubt(sc *storagev1.StorageClass) string {
	if on, _ := strconv.ParseBool(sc.Parameters["encrypted"]); on {
		return fmt.Sprintf("StorageClass %s asks for encrypted volumes, but chorister doesn't know whether its driver %s acts on that", sc.Name, sc.Provisioner)
	}
	return fmt.Sprintf("StorageClass %s doesn't say whether its volumes are encrypted", sc.Name)
}

// ClaimOfStatefulSet recognizes the volume claims that a StatefulSet makes from its
// template "data". Queues and caches have one with their name.
func ClaimOfStatefulSet(name string) func(*corev1.PersistentVolumeClaim) bool {
	return func(claim *corev1.PersistentVolumeClaim) bool {
		number, ok := strings.CutPrefix(claim.Name, "data-"+name+"-")
		_, err := strconv.Atoi(number)
		return ok && err == nil
	}
}

// ClaimOfDatabase recognizes the volume claims of a database.
func ClaimOfDatabase(db *choristerv1alpha1.ChoDatabase) func(*corev1.PersistentVolumeClaim) bool {
	return func(claim *corev1.PersistentVolumeClaim) bool {
		return claim.Labels["stackgres.io/cluster-name"] == db.Spec.Domain+"-"+db.Name
	}
}

// ClaimOfStorage recognizes the volume claim of a block or file storage.
func ClaimOfStorage(storage *choristerv1alpha1.ChoStorage) func(*corev1.PersistentVolumeClaim) bool {
	return func(claim *corev1.PersistentVolumeClaim) bool { return claim.Name == storage.Name }
}

// StorageClassEncryption reads what a StorageClass says about encryption at
// rest. A node-stage secret is no evidence: CSI drivers such as Ceph need one
// to mount any volume, encrypted or not. Neither is the parameter "encrypted" with a
// driver that isn't known to read it, so then the annotation has to say it.
func StorageClassEncryption(sc *storagev1.StorageClass) Encryption {
	declared, ok := sc.Parameters["encrypted"]
	if on, _ := strconv.ParseBool(declared); on && !actsOnEncrypted(sc.Provisioner) {
		ok = false
	}
	if !ok {
		declared, ok = sc.Annotations[EncryptedAnnotation]
	}
	if !ok {
		return EncryptionUnknown
	}
	on, err := strconv.ParseBool(declared)
	switch {
	case err != nil:
		return EncryptionUnknown
	case on:
		return EncryptionOn
	default:
		return EncryptionOff
	}
}
