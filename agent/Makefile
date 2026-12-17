# NetScope agent — local build (Linux/WSL2 only; eBPF requires Linux)
# Requires: go, clang, libbpf-dev

BPF_OBJ := flowtrack_bpfel.o

.PHONY: all bpf agent clean

all: bpf agent

bpf:
	clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
		-I/usr/include -I/usr/include/x86_64-linux-gnu \
		-c bpf/flowtrack.bpf.c -o $(BPF_OBJ)

agent:
	cd loader && CGO_ENABLED=0 go build -o ../netscope-agent .

clean:
	rm -f $(BPF_OBJ) netscope-agent
