// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License").
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// TestBpfPinLayout pins BpfPin to the kernel's BPF_OBJ_PIN layout
// (include/uapi/linux/bpf.h) on 64-bit hosts, where pathname is an
// __aligned_u64. Pathname is an unsafe.Pointer so the GC keeps the path
// buffer alive until the syscall; the type must not change the layout.
func TestBpfPinLayout(t *testing.T) {
	var attr BpfPin
	assert.Equal(t, uintptr(0), unsafe.Offsetof(attr.Pathname))
	assert.Equal(t, uintptr(8), unsafe.Offsetof(attr.Fd))
	assert.Equal(t, uintptr(12), unsafe.Offsetof(attr.FileFlags))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(attr))
}
