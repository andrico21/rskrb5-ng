//! The text of each platform-store failure carries the values it reports.

/// Display of [`rskrb5_ng_os::error::Platform`].
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error, fmt::Write as _};

    use rskrb5_ng_os::error::Platform;

    /// Every variant's text names its cache type, operation, codes or length.
    #[test]
    fn each_failure_text_carries_its_values() -> Result<(), Box<dyn Error>> {
        // Given one failure of each kind with distinct values.
        let cases = [
            (
                Platform::MutationNotAuthorized {
                    cache_type: "MSLSA",
                },
                vec!["MSLSA"],
            ),
            (
                Platform::UnsupportedOperation {
                    cache_type: "MSLSA",
                    operation: "new_unique",
                },
                vec!["MSLSA", "new_unique"],
            ),
            (
                Platform::Kcm {
                    code: -1_765_328_243_i32,
                },
                vec!["-1765328243"],
            ),
            (
                Platform::MalformedReply {
                    cache_type: "KCM",
                    reason: "count",
                },
                vec!["KCM", "count"],
            ),
            (
                Platform::TooLarge {
                    cache_type: "KCM",
                    length: 4097,
                },
                vec!["KCM", "4097"],
            ),
            (Platform::NoServer { code: 1102_i32 }, vec!["1102"]),
            (
                Platform::MachRpc {
                    code: 0x1000_0003_i32,
                },
                vec!["268435459"],
            ),
            (Platform::Ccapi { code: 224_i32 }, vec!["224"]),
            (
                Platform::Lsa {
                    status: 0xc000_005e,
                    sub_status: 0xc000_0001,
                },
                vec!["0xc000005e", "0xc0000001"],
            ),
        ];
        // When each is formatted.
        // Then the text holds every value.
        for (failure, values) in cases {
            let mut text = String::new();
            write!(text, "{failure}")?;
            for value in values {
                assert!(text.contains(value), "{value} missing from {text:?}");
            }
        }
        Ok(())
    }
}
