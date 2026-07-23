# Build the eBPF/XDP N6 datapath object.
#
# Requires: clang >= 12, libbpf-dev, bpftool (for vmlinux.h generation).
# On Debian/Ubuntu:  apt-get install clang llvm libbpf-dev linux-tools-common
#
# The rest of the platform does NOT need this — it is the production line-rate
# datapath. The demo uses the PCAP/synthetic capture sources instead.

CLANG    ?= clang
BPFTOOL  ?= bpftool
ARCH     := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')
TARGET   := n6_dpi

.PHONY: all clean vmlinux

all: $(TARGET).bpf.o

# Generate the kernel BTF header the eBPF program includes.
vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

$(TARGET).bpf.o: $(TARGET).bpf.c vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-Wall -c $(TARGET).bpf.c -o $@
	@echo "Built $@ — load it with control_plane/capture/ebpf_source.py"

clean:
	rm -f $(TARGET).bpf.o vmlinux.h
