# peer-ban-helper-ebpf

## Build

```shell
# Prepare vmlinux.h
sudo sh -c "bpftool btf dump file /sys/kernel/btf/vmlinux format c > /usr/local/include/vmlinux.h"
# Build
cargo build --bin peer-ban-helper-ebpf --features bin --release
```

To test eBPF kernel side programme, try:

```shell
clang -O3 -g -target bpf \
    -D__TARGET_ARCH_x86 \
    -DCONFIG_BPF_LOG_PREFIX="\"peer-ban-helper\"" \
    -DCONFIG_DEFAULT_BPF_LOG_LEVEL=BPF_LOG_LEVEL_DEBUG \
    -DCONFIG_DEFAULT_VERDICT_FOR_UNKNOWN_PEER_ID=PEER_VERDICT_ALLOWED \
    -DCONFIG_DEFAULT_BITTORRENT_PORT_RANGE_L=52881 \
    -DCONFIG_DEFAULT_BITTORRENT_PORT_RANGE_H=52881 \
    -I crates/peer-ban-helper-ebpf/src/bpf \
    -I third-party/ebpf-toolset/src \
    -Wall \
    -c crates/peer-ban-helper-ebpf/src/bpf/filter.bpf.c \
    -o build/filter.bpf.o
```
