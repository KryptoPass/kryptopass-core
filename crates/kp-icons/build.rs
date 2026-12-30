//! Compiles the bridge to Qt, only with the feature `qt`.

fn main() {
    #[cfg(feature = "qt")]
    cxx_qt_build::CxxQtBuilder::new()
        .qt_module("Gui")
        .qt_module("Quick")
        .crate_include_root(Some("native".to_owned()))
        .file("src/qt.rs")
        .cpp_file("native/provider.cpp")
        .build();
    #[cfg(not(feature = "qt"))]
    println!("cargo:rerun-if-changed=build.rs");
}
