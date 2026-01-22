all: vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -c continue.bpf.c -o continue.o
	clang continue.c -o continue -lbpf -lelf -lz

vmlinux.h:
	sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
