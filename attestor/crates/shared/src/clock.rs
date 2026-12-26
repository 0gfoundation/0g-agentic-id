use chrono::{DateTime, Duration, Utc};

pub fn now() -> DateTime<Utc> {
    let told = tokio::time::Instant::now().into_std();
    let (real, utc) = (std::time::Instant::now(), Utc::now());
    let apart = |d: std::time::Duration| Duration::from_std(d).unwrap_or_default();
    match told.checked_duration_since(real) {
        Some(ahead) => utc + apart(ahead),
        None => utc - apart(real - told),
    }
}
