use std::env;

fn main() {
    println!("cargo:rerun-if-changed=../../third-party/ebpf-toolset/src");
    build("filter");
}

fn build(prog: &str) {
    println!("cargo:rerun-if-changed=src/bpf/{prog}.bpf.c");
    println!("cargo:rerun-if-changed=src/bpf/{prog}.h");

    libbpf_cargo::SkeletonBuilder::new()
        .source(format!("src/bpf/{prog}.bpf.c"))
        .clang_args([
            "-O3".as_ref(),
            "-Wall".as_ref(),
            "-DCONFIG_BPF_LOG_PREFIX=\"peer-ban-helper\"".as_ref(),
            "-DCONFIG_BPF_LOG_FORCE_USING_BPF_PRINTK=false".as_ref(),
            "-I".as_ref(),
            vmlinux::include_path_root()
                .join(
                    (env::var("CARGO_CFG_TARGET_ARCH")
                        .expect("`CARGO_CFG_TARGET_ARCH` must have been set"))
                    .as_str(),
                )
                .as_os_str(),
            "-I".as_ref(),
            "../../third-party/ebpf-toolset/src".as_ref(),
        ])
        .build_and_generate(format!(
            "{}/{prog}.skel.rs",
            env::var("OUT_DIR").expect("`OUT_DIR` must have been set")
        ))
        .expect("Build error");
}
