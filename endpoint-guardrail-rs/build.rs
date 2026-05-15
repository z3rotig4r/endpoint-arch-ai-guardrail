fn main() {
    // Provide __isoc23_strtol and friends for prebuilt ONNX Runtime binaries.
    // These C23 glibc symbols are absent on Ubuntu 22.04 (glibc 2.35) but
    // referenced by ONNX Runtime compiled against glibc 2.38+.
    #[cfg(target_os = "linux")]
    {
        cc::Build::new()
            .file("src/compat_glibc.c")
            .compile("compat_glibc");
    }
}
