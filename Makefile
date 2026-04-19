# Override if your NDK or dependency tree lives elsewhere (e.g. WSL paths).
NDK ?= $(HOME)/android-ndk-r27c
DEPS ?= $(HOME)/android-ebpf-deps

CLANG := $(NDK)/toolchains/llvm/prebuilt/linux-x86_64/bin/clang

BPF_SRCS := $(wildcard src/*.c)
BPF_OBJS := $(notdir $(BPF_SRCS:.c=.o))
BPF_DEPS := $(BPF_OBJS:.o=.d)

BPF_CFLAGS := \
	--target=bpf \
	-c \
	-nostdlibinc -no-canonical-prefixes -O2 \
	-isystem $(DEPS)/bionic/libc/include \
	-isystem $(DEPS)/bionic/libc/kernel/uapi \
	-isystem $(DEPS)/bionic/libc/kernel/uapi/asm-arm64 \
	-isystem $(DEPS)/bionic/libc/kernel/android/uapi \
	-I $(DEPS)/packages/modules/Connectivity/bpf/headers/include \
	-I $(DEPS)/system/core/libcutils/include \
	-I $(DEPS)/system/bpf/progs/include

.PHONY: all ebpf-build clean

all: ebpf-build

ebpf-build: $(BPF_OBJS)

%.o: src/%.c
	$(CLANG) $(BPF_CFLAGS) -MD -MF $(@:.o=.d) -o $@ $<

clean:
	rm -f $(BPF_OBJS) $(BPF_DEPS)

-include $(BPF_DEPS)
