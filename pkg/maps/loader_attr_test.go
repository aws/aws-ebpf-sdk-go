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

package maps

import (
	"encoding/binary"
	"testing"
	"unsafe"

	constdef "github.com/aws/aws-ebpf-sdk-go/pkg/constants"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBPFMapCreateLayout(t *testing.T) {
	assert.Equal(t, uintptr(44), unsafe.Sizeof(bpfAttrBPFMapCreate{}))
	assert.Equal(t, uintptr(24), unsafe.Offsetof(bpfAttrBPFMapCreate{}.NumaNode))
	assert.Equal(t, uintptr(28), unsafe.Offsetof(bpfAttrBPFMapCreate{}.MapName))
}

func TestBuildMapCreateAttrBytes(t *testing.T) {
	attr := buildMapCreateAttr(CreateEBPFMapInput{
		Type:       0x01020304,
		KeySize:    0x11223344,
		ValueSize:  0x55667788,
		MaxEntries: 0x99aabbcc,
		Flags:      0xddeeff00,
		InnerMapFd: 123,
		NumaNode:   456,
		PinOptions: &BpfMapPinOptions{Type: constdef.PIN_GLOBAL_NS.Index()},
		Name:       "test_map",
	})
	require.Equal(t, uintptr(44), unsafe.Sizeof(attr))
	data := (*[44]byte)(unsafe.Pointer(&attr))

	for _, tt := range []struct {
		name   string
		offset int
		want   uint32
	}{
		{name: "map_type", offset: 0, want: 0x01020304},
		{name: "key_size", offset: 4, want: 0x11223344},
		{name: "value_size", offset: 8, want: 0x55667788},
		{name: "max_entries", offset: 12, want: 0x99aabbcc},
		{name: "map_flags", offset: 16, want: 0xddeeff00},
		{name: "inner_map_fd", offset: 20, want: 0},
		{name: "numa_node", offset: 24, want: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, binary.NativeEndian.Uint32(data[tt.offset:tt.offset+4]))
		})
	}
	assert.Equal(t, []byte("test_map\x00\x00\x00\x00\x00\x00\x00\x00"), data[28:44])
}

func TestBuildMapCreateAttrName(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "short", input: "test_map", want: "test_map"},
		{name: "15 bytes", input: "abcdefghijklmno", want: "abcdefghijklmno"},
		{name: "16 bytes", input: "abcdefghijklmnop", want: "abcdefghijklmno"},
		{name: "long", input: "abcdefghijklmnopqrstuvwxyz", want: "abcdefghijklmno"},
		{name: "empty", input: "", want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attr := buildMapCreateAttr(CreateEBPFMapInput{Name: tt.input})
			assert.Equal(t, tt.want, string(attr.MapName[:len(tt.want)]))
			assert.Equal(t, make([]byte, constdef.BPFObjNameLen-len(tt.want)), attr.MapName[len(tt.want):])
		})
	}
}
