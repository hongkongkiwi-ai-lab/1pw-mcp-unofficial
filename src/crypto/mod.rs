pub mod auk;
pub mod bitwarden;
pub mod jwe;
pub mod keyset;
pub mod mac;
pub mod secret_key;
pub mod srp;

/// Best-effort `mlock` so key material never spills to swap. No-op on failure and on
/// non-Unix platforms; `munlock` is handled by the OS at process exit (regions stay locked).
pub fn mlock_best_effort(bytes: &[u8]) {
    #[cfg(unix)]
    {
        if bytes.is_empty() {
            return;
        }
        let addr = bytes.as_ptr();
        // Align down to page boundary so the whole page holding the key is locked.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let aligned = (addr as usize) / page * page;
        let len = (addr as usize - aligned) + bytes.len();
        let rc = unsafe { libc::mlock(aligned as *const libc::c_void, len) };
        if rc != 0 {
            tracing::debug!("mlock of key material failed (best-effort)");
        }
    }
}
