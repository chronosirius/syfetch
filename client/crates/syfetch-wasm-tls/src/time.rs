use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;
use core::time::Duration;

/// Custom time provider for WebAssembly environment using `js_sys::Date::now()`.
/// This enables Rustls and webpki to accurately validate certificate validity windows
/// (notBefore / notAfter) in browsers and JS runtimes where std::time is unavailable.
#[derive(Debug)]
pub struct JsTimeProvider;

impl TimeProvider for JsTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        let millis = js_sys::Date::now();
        if millis.is_nan() || millis <= 0.0 {
            return None;
        }
        Some(UnixTime::since_unix_epoch(Duration::from_millis(millis as u64)))
    }
}
