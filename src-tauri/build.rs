fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-env-changed=TRECOVERY_EMBED_UAC");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        // Restrict implicit DLL dependency search to System32 to defeat Portable DLL hijacking.
        println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
    }

    let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
    let force_uac = std::env::var("TRECOVERY_EMBED_UAC").as_deref() == Ok("1");

    if target_os == "windows" && (is_release || force_uac) {
        let windows = tauri_build::WindowsAttributes::new()
            .app_manifest(include_str!("app.manifest"));
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
            .expect("failed to run tauri-build with Windows UAC manifest");
    } else {
        tauri_build::build();
    }
}
