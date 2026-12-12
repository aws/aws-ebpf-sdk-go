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

package progs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	constdef "github.com/aws/aws-ebpf-sdk-go/pkg/constants"
	ebpf_maps "github.com/aws/aws-ebpf-sdk-go/pkg/maps"
	"github.com/aws/aws-ebpf-sdk-go/pkg/metrics"
	"github.com/aws/aws-ebpf-sdk-go/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestVerifierLogString verifies the log is returned up to the first NUL.
func TestVerifierLogString(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{
			name: "message then NUL padding",
			in:   append([]byte("permission denied"), make([]byte, 1024)...),
			want: "permission denied",
		},
		{
			name: "no NUL (whole buffer is message)",
			in:   []byte("full message no terminator"),
			want: "full message no terminator",
		},
		{
			name: "leading NUL yields empty string",
			in:   []byte{0, 'x', 'y'},
			want: "",
		},
		{
			name: "empty buffer",
			in:   []byte{},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := verifierLogString(tt.in)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestVerifierLogStringDoesNotCopyPadding ensures only the prefix is returned,
// not the large NUL padding, when the buffer is mostly empty.
func TestVerifierLogStringDoesNotCopyPadding(t *testing.T) {
	const msg = "BPF program is too large"
	buf := append([]byte(msg), make([]byte, 16*1024*1024)...) // 16 MiB of padding

	got := verifierLogString(buf)

	assert.Equal(t, msg, got)
	assert.Equal(t, len(msg), len(got),
		"returned string must be the prefix only, not the full padded buffer")
	assert.False(t, strings.ContainsRune(got, 0), "result must not contain NUL bytes")
}

// fakeLoader returns a load func that yields errnos from the given sequence,
// one per call, and records how many times it was invoked.
func fakeLoader(fd uintptr, errnos []syscall.Errno) (func() (uintptr, syscall.Errno), *int) {
	calls := 0
	return func() (uintptr, syscall.Errno) {
		e := errnos[calls]
		calls++
		return fd, e
	}, &calls
}

func TestLoadProgWithRetry_SuccessFirstTry(t *testing.T) {
	retriesBefore := metrics.ProgLoadEAGAINRetries()
	exhaustedBefore := metrics.ProgLoadEAGAINExhausted()

	load, calls := fakeLoader(7, []syscall.Errno{0})
	fd, errno := loadProgWithRetry(load)

	assert.Equal(t, uintptr(7), fd)
	assert.Equal(t, syscall.Errno(0), errno)
	assert.Equal(t, 1, *calls, "should not retry on success")
	assert.Equal(t, retriesBefore, metrics.ProgLoadEAGAINRetries())
	assert.Equal(t, exhaustedBefore, metrics.ProgLoadEAGAINExhausted())
}

func TestLoadProgWithRetry_RecoversAfterEAGAIN(t *testing.T) {
	retriesBefore := metrics.ProgLoadEAGAINRetries()
	exhaustedBefore := metrics.ProgLoadEAGAINExhausted()

	// EAGAIN twice, then success on the third attempt.
	load, calls := fakeLoader(9, []syscall.Errno{unix.EAGAIN, unix.EAGAIN, 0})
	fd, errno := loadProgWithRetry(load)

	assert.Equal(t, uintptr(9), fd)
	assert.Equal(t, syscall.Errno(0), errno)
	assert.Equal(t, 3, *calls)
	assert.Equal(t, retriesBefore+2, metrics.ProgLoadEAGAINRetries(), "two retries recorded")
	assert.Equal(t, exhaustedBefore, metrics.ProgLoadEAGAINExhausted(), "no exhaustion on recovery")
}

func TestLoadProgWithRetry_ExhaustsAllAttempts(t *testing.T) {
	retriesBefore := metrics.ProgLoadEAGAINRetries()
	exhaustedBefore := metrics.ProgLoadEAGAINExhausted()

	// EAGAIN on every attempt.
	errnos := make([]syscall.Errno, maxProgLoadAttempts)
	for i := range errnos {
		errnos[i] = unix.EAGAIN
	}
	load, calls := fakeLoader(0, errnos)
	_, errno := loadProgWithRetry(load)

	assert.Equal(t, unix.EAGAIN, errno, "final errno surfaces to caller")
	assert.Equal(t, maxProgLoadAttempts, *calls, "tries exactly maxProgLoadAttempts times")
	// maxProgLoadAttempts-1 retries, then 1 exhaustion.
	assert.Equal(t, retriesBefore+uint64(maxProgLoadAttempts-1), metrics.ProgLoadEAGAINRetries())
	assert.Equal(t, exhaustedBefore+1, metrics.ProgLoadEAGAINExhausted())
}

func TestLoadProgWithRetry_NonEAGAINErrorNotRetried(t *testing.T) {
	retriesBefore := metrics.ProgLoadEAGAINRetries()
	exhaustedBefore := metrics.ProgLoadEAGAINExhausted()

	// A non-EAGAIN error (e.g. EPERM from the JIT path) must not be retried.
	load, calls := fakeLoader(0, []syscall.Errno{unix.EPERM})
	_, errno := loadProgWithRetry(load)

	assert.Equal(t, unix.EPERM, errno)
	assert.Equal(t, 1, *calls, "non-EAGAIN errors are returned immediately")
	assert.Equal(t, retriesBefore, metrics.ProgLoadEAGAINRetries())
	assert.Equal(t, exhaustedBefore, metrics.ProgLoadEAGAINExhausted())
}

// TestProgLoadAttrLayout pins bpfProgLoadAttr to the kernel's BPF_PROG_LOAD
// layout (include/uapi/linux/bpf.h); fd_array must land at offset 120.
// The expected offsets are those of the BPF_PROG_LOAD fields in union bpf_attr
// on 64-bit hosts, where pointer fields are 8-byte aligned __aligned_u64s.
func TestProgLoadAttrLayout(t *testing.T) {
	var attr bpfProgLoadAttr
	assert.Equal(t, uintptr(8), unsafe.Offsetof(attr.insns))
	assert.Equal(t, uintptr(32), unsafe.Offsetof(attr.logBuf))
	assert.Equal(t, uintptr(48), unsafe.Offsetof(attr.progName))
	assert.Equal(t, uintptr(72), unsafe.Offsetof(attr.progBTFFD))
	assert.Equal(t, uintptr(80), unsafe.Offsetof(attr.funcInfo))
	assert.Equal(t, uintptr(96), unsafe.Offsetof(attr.lineInfo))
	assert.Equal(t, uintptr(112), unsafe.Offsetof(attr.attachProgFD))
	assert.Equal(t, uintptr(120), unsafe.Offsetof(attr.fdArray))
	assert.Equal(t, uintptr(128), unsafe.Sizeof(attr))
}

// LoadProg closes the program FD when pinning fails.
func TestLoadProgClosesFDWhenPinFails(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load programs into the kernel")
	}
	notADir := filepath.Join(t.TempDir(), "file")
	assert.NoError(t, os.WriteFile(notADir, nil, 0600))
	pinPath := filepath.Join(notADir, "prog")
	// mov r0, 0; exit
	insns := []byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}
	countFDs := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		assert.NoError(t, err)
		return len(entries)
	}

	before := countFDs()
	fd, err := (&BpfProgram{}).LoadProg(CreateEBPFProgInput{
		ProgType:   "tc_cls",
		ProgData:   insns,
		LicenseStr: "GPL",
		PinPath:    pinPath,
		InsDefSize: 8,
	})
	// The error must come from pinning, not from the load itself.
	assert.ErrorContains(t, err, pinPath)
	assert.Equal(t, -1, fd)
	assert.Equal(t, before, countFDs())
}

// GetProgFromPinPath closes the FD it opened when the info query fails.
func TestGetProgFromPinPathClosesFDOnInfoError(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load programs into the kernel")
	}
	require.NoError(t, utils.Mount_bpf_fs())
	defer utils.Unmount_bpf_fs()
	pinPath := constdef.PROG_BPF_FS + "rk_infoerr_prog"
	// mov r0, 0; exit
	insns := []byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}
	fd, err := (&BpfProgram{}).LoadProg(CreateEBPFProgInput{
		ProgType: "tc_cls", ProgData: insns, LicenseStr: "GPL", PinPath: pinPath, InsDefSize: 8,
	})
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(fd) })

	orig := progInfoByFD
	t.Cleanup(func() { progInfoByFD = orig })
	progInfoByFD = func(int) (BpfProgInfo, error) { return BpfProgInfo{}, errors.New("injected") }
	countFDs := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		return len(entries)
	}

	before := countFDs()
	_, pinnedFD, err := (&BpfProgram{}).GetProgFromPinPath(pinPath)
	assert.ErrorContains(t, err, "injected")
	assert.Equal(t, -1, pinnedFD)
	assert.Equal(t, before, countFDs())
}

// BpfGetMapInfoFromProgInfo closes the temporary map FD it opened via
// GetMapFDFromID when the subsequent map info lookup fails.
func TestBpfGetMapInfoFromProgInfoClosesFDOnInfoError(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load programs and maps into the kernel")
	}

	bpfMap, err := (&ebpf_maps.BpfMap{}).CreateBPFMap(ebpf_maps.CreateEBPFMapInput{
		Type:       uint32(constdef.BPF_MAP_TYPE_HASH),
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
		PinOptions: &ebpf_maps.BpfMapPinOptions{Type: constdef.PIN_NONE.Index()},
		Name:       "rk_infoerr_map",
	})
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(int(bpfMap.MapFD)) })

	// r1 = map_fd (BPF_PSEUDO_MAP_FD); r0 = 0; exit
	insns := (&utils.BPFInsn{Code: 0x18, DstReg: 1, SrcReg: 1, Imm: int32(bpfMap.MapFD)}).ConvertBPFInstructionToByteStream()
	insns = append(insns, make([]byte, 8)...)
	insns = append(insns, 0xb7, 0, 0, 0, 0, 0, 0, 0)
	insns = append(insns, 0x95, 0, 0, 0, 0, 0, 0, 0)

	progFD, err := (&BpfProgram{}).LoadProg(CreateEBPFProgInput{
		ProgType: "tc_cls", ProgData: insns, LicenseStr: "GPL", InsDefSize: 8,
	})
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(progFD) })

	bpfProgInfo, err := GetBPFprogInfo(progFD)
	require.NoError(t, err)
	require.EqualValues(t, 1, bpfProgInfo.NrMapIDs)

	orig := mapInfoByFD
	t.Cleanup(func() { mapInfoByFD = orig })
	mapInfoByFD = func(int) (ebpf_maps.BpfMapInfo, error) { return ebpf_maps.BpfMapInfo{}, errors.New("injected") }

	countFDs := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		return len(entries)
	}

	before := countFDs()
	_, _, err = BpfGetMapInfoFromProgInfo(progFD, bpfProgInfo.NrMapIDs)
	assert.ErrorContains(t, err, "injected")
	assert.Equal(t, before, countFDs())
}
