.PHONY: all build-linux 

export GOPROXY = direct

CURDIR       := $(abspath .)
TESTDATADIR  := $(CURDIR)/test-data
BPFTOOL      := bpftool
CLANG        := clang
LOGFILE_PATH ?= stdout

UNAME_ARCH = $(shell uname -m)
ARCH = $(lastword $(subst :, ,$(filter $(UNAME_ARCH):%,x86_64:x86 aarch64:arm64)))


BUILD_MODE ?= -buildmode=pie
build-linux: BUILD_FLAGS = $(BUILD_MODE) -ldflags '-s -w'
build-linux:    ## Build all packages in /pkg.
	find ./pkg -type d -exec sh -c 'echo "Compiling package in: {}" && cd {} && go build' \;

format:       ## Format all Go source code files.
	@command -v goimports >/dev/null || { echo "ERROR: goimports not installed"; exit 1; }
	@exit $(shell find ./* \
	  -type f \
	  -name '*.go' \
	  -print0 | sort -z | xargs -0 -- goimports $(or $(FORMAT_FLAGS),-w) | wc -l | bc)

# ALLPKGS is the set of packages provided in source.
ALLPKGS = $(shell go list ./...)

# Check formatting of source code files without modification.
check-format: FORMAT_FLAGS = -l
check-format: format

# Run go vet on source code.
vet:    ## Run go vet on source code.
	go vet $(ALLPKGS)


# Build BPF
CLANG_INCLUDE := -I../../..
BPF_CFLAGS := -g -O2 -Wall -fpie -target bpf -DCORE -D__BPF_TRACING__ -D__TARGET_ARCH_$(ARCH) 
TARGETS := \
		  $(TESTDATADIR)/tc.ingress \
		  $(TESTDATADIR)/tc \
		  $(TESTDATADIR)/test.map \
		  $(TESTDATADIR)/test_license \
		  $(TESTDATADIR)/invalid_map \
		  $(TESTDATADIR)/recoverydata \
		  $(TESTDATADIR)/test-kprobe \
		  $(TESTDATADIR)/xdp \
		  $(TESTDATADIR)/ring_buffer \
		  $(TESTDATADIR)/tc.subprog \
		  $(TESTDATADIR)/tc.subprog_chain \
		  $(TESTDATADIR)/tc.subprog_textonly_map \
		  $(TESTDATADIR)/tc.subprog_nomap \
		  $(TESTDATADIR)/tc.subprog_globalmap \
		  $(TESTDATADIR)/tc.subprog_badsection \
		  $(TESTDATADIR)/tc.multi_subprog \
		  $(TESTDATADIR)/tc.multi_prog_one_section \
		  $(TESTDATADIR)/tc.multi_prog_one_section_subprog \
		  $(TESTDATADIR)/tc.kfunc \
		  $(TESTDATADIR)/tc.kfunc_subprog \
		  $(TESTDATADIR)/tc.tailcall \
		  $(TESTDATADIR)/tc.tailcall_target

%.bpf.elf: %.bpf.c
	$(CLANG) $(CLANG_INCLUDE) $(BPF_CFLAGS) -c $< -o $@

## check if the vmlinux exists in /sys/kernel/btf directory
VMLINUX_BTF ?= $(wildcard /sys/kernel/btf/vmlinux)
ifeq ($(VMLINUX_BTF),)
$(error Cannot find a vmlinux)
endif

$(TESTDATADIR)/vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

##@ Run Unit Tests
# Run unit tests (need sudo for few tests, in case sudo doesn't have go in path, then use - sudo env "PATH=$PATH" make unit-test)
unit-test: $(TESTDATADIR)/vmlinux.h
unit-test: $(addsuffix .bpf.elf,$(TARGETS))
unit-test: export AWS_EBPF_SDK_LOG_FILE=$(LOGFILE_PATH)
unit-test:    ## Run unit tests
	# -p 1 runs one package's tests at a time: several packages (elfparser, maps,
	# progs, kprobe, xdp) mount/unmount the real, machine-wide /sys/fs/bpf in their
	# tests, and go test runs separate packages' test binaries concurrently by
	# default, so one package unmounting bpffs can wipe out pins a concurrently
	# running package's test just created.
	go test -p 1 -v -coverprofile=coverage.txt -covermode=atomic ./pkg/...

.PHONY: clean
clean:
	-@rm -f $(TESTDATADIR)/vmlinux.h
	-@rm -f $(TESTDATADIR)/*.elf
