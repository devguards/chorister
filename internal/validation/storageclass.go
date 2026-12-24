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
	"strconv"

	storagev1 "k8s.io/api/storage/v1"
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

// StorageClassEncryption reads what a StorageClass says about encryption at
// rest. A node-stage secret is no evidence: CSI drivers such as Ceph need one
// to mount any volume, encrypted or not.
func StorageClassEncryption(sc *storagev1.StorageClass) Encryption {
	declared, ok := sc.Parameters["encrypted"]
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
