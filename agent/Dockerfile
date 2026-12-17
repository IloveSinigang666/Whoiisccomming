# ---- Stage 1: compile the eBPF kernel object + Go loader ----
FROM golang:1.24-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm libbpf-dev gcc-multilib \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# kernel object (little-endian target)
COPY bpf/flowtrack.bpf.c bpf/
RUN clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
        -I/usr/include -I/usr/include/x86_64-linux-gnu \
        -c bpf/flowtrack.bpf.c -o flowtrack_bpfel.o

# userspace loader
COPY loader/go.mod loader/go.sum* loader/
RUN cd loader && go mod download
COPY loader loader
RUN cd loader && CGO_ENABLED=0 go build -o /out/netscope-agent .

# ---- Stage 2: minimal runtime with the BPF ELF + loader ----
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/netscope
COPY --from=build /out/netscope-agent /usr/local/bin/netscope-agent
COPY --from=build /src/flowtrack_bpfel.o /opt/netscope/flowtrack_bpfel.o

# privileged + host network are REQUIRED to attach XDP
ENTRYPOINT ["/usr/local/bin/netscope-agent"]
