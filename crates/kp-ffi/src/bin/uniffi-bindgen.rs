//! Generates the Kotlin and Swift bindings from the compiled library
//! (`generate --library <libkryptopass_ffi.so>`).

fn main() {
    uniffi::uniffi_bindgen_main()
}
