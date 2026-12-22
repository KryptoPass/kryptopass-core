//! Size bounds shared by the vault, the stores and backups.

/// Largest plaintext of one item, as encoded for encryption.
pub const MAX_CONTENT_BYTES: usize = 1024 * 1024;

/// Largest ciphertext of one item: the largest plaintext, its OpenPGP armor
/// growth and room for many recipients.
pub const MAX_CIPHERTEXT_BYTES: usize = 2 * MAX_CONTENT_BYTES + 256 * 1024;

/// Largest index of the vault, as plaintext and as an OpenPGP message. An
/// item takes about 250 bytes, so it leaves room for well over 100,000.
pub const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
