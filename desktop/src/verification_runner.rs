//! Runtime boundary for explicitly authorized local verification manifests.
//!
//! The core manifest already admits only a small, unique set of numeric
//! loopback endpoints. This adapter makes one HEAD observation per selected
//! endpoint, sequentially, through the existing bounded header checker.
//! No target discovery, retries, redirects, request bodies, or subprocesses.
use crate::live::{self, LiveRequest, LiveResult, ProbeMethod};
use auditglass::verification::{
    LabManifest, LabReport, ProbeResult, cancelled, error, evaluate, report,
};
use std::sync::atomic::{AtomicBool, Ordering};

/// Cancellation takes effect at a request boundary, not by interrupting an
/// in-flight HTTP operation. A failed operation is recorded without exposing
/// its raw cause; the remaining explicitly selected entries are independent.
/// Progress is called once for every resulting entry, including cancellations.
pub fn run(
    manifest: &LabManifest,
    authorized: bool,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&ProbeResult),
) -> Result<LabReport, &'static str> {
    run_with(manifest, authorized, cancel, progress, live::check)
}

// Private injection boundary enables exact call-count, cancellation and
// failure tests without changing the production transport or its scope.
fn run_with(
    manifest: &LabManifest,
    authorized: bool,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&ProbeResult),
    mut check: impl FnMut(LiveRequest) -> Result<LiveResult, &'static str>,
) -> Result<LabReport, &'static str> {
    if !authorized {
        return Err("confirm authorization before verifying a local laboratory");
    }

    let mut results = Vec::with_capacity(manifest.probes().len());
    let mut cancellation_seen = false;
    for spec in manifest.probes() {
        // Once observed, cancellation is sticky for this invocation even if
        // another caller subsequently clears its flag. Do not construct or
        // submit a request for any remaining entry.
        cancellation_seen |= cancel.load(Ordering::Acquire);
        let result = if cancellation_seen {
            cancelled(spec)
        } else {
            let request = LiveRequest {
                url: spec.endpoint(),
                method: ProbeMethod::Head,
                authorized: true,
            };
            match check(request) {
                Ok(observed) if observed.method == ProbeMethod::Head && !observed.https => {
                    // Preserve the actual time to headers (not report assembly
                    // or callback time). Never transfer URL, headers, or body.
                    evaluate(
                        spec,
                        observed.status,
                        observed.elapsed_ms,
                        &observed.findings,
                    )
                    .unwrap_or_else(|_| error(spec))
                }
                // Failed transport or inconsistent observation. Do not expose
                // raw transport/evaluator text or invent an observed duration.
                _ => error(spec),
            }
        };
        progress(&result);
        results.push(result);
    }
    report(manifest, results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditglass::{Finding, Severity, verification::parse_manifest};
    use serde_json::{Value, json};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
        time::{Duration, Instant},
    };

    fn manifest(port: u16, specs: &[(&str, &str, u16)]) -> LabManifest {
        parse_manifest(
            &json!({
                "schema": 1,
                "case_id": "local-verification",
                "probes": specs.iter().map(|(id, path, status)| {
                    json!({
                        "id": id, "port":port, "path":path,
                        "expected_status":status,
                        "expected_rules":["hsts.absent"]
                    })
                }).collect::<Vec<_>>(),
            })
            .to_string(),
        )
        .unwrap()
    }

    fn finding() -> Finding {
        Finding {
            id: "hsts.absent",
            severity: Severity::Info,
            title: "synthetic-title-not-for-report",
            detail: "synthetic-detail-not-for-report".into(),
        }
    }

    fn observed(status: u16, elapsed_ms: u64) -> LiveResult {
        LiveResult {
            status,
            elapsed_ms,
            https: false,
            method: ProbeMethod::Head,
            findings: vec![finding()],
        }
    }

    fn as_json(value: &impl serde::Serialize) -> Value {
        serde_json::to_value(value).unwrap()
    }

    #[test]
    fn exact_request_order_and_failures_do_not_retry_or_leak() {
        let manifest = manifest(
            32123,
            &[
                ("first", "/first", 200),
                ("second", "/second", 200),
                ("third", "/third", 204),
            ],
        );
        let cancel = AtomicBool::new(false);
        let mut requests = Vec::new();
        let mut callbacks = Vec::new();
        let result = run_with(
            &manifest,
            true,
            &cancel,
            &mut |result| callbacks.push(as_json(result)),
            |request| {
                assert!(request.authorized);
                assert_eq!(request.method, ProbeMethod::Head);
                requests.push(request.url);
                match requests.len() {
                    1 => Ok(observed(200, 17)),
                    2 => Err("synthetic-private-transport-error"),
                    3 => Ok(observed(204, 39)),
                    _ => panic!("unexpected extra check"),
                }
            },
        )
        .unwrap();
        assert_eq!(
            requests,
            [
                "http://127.0.0.1:32123/first",
                "http://127.0.0.1:32123/second",
                "http://127.0.0.1:32123/third",
            ]
        );
        let specs = manifest.probes();
        let expected = vec![
            evaluate(&specs[0], 200, 17, &[finding()]).unwrap(),
            error(&specs[1]),
            evaluate(&specs[2], 204, 39, &[finding()]).unwrap(),
        ];
        assert_eq!(callbacks, expected.iter().map(as_json).collect::<Vec<_>>());
        assert_eq!(
            as_json(&result),
            as_json(&report(&manifest, expected).unwrap())
        );
        let serialized = serde_json::to_string(&result).unwrap();
        for omitted in [
            "127.0.0.1",
            "/first",
            "32123",
            "synthetic-private-transport-error",
            "synthetic-title-not-for-report",
            "synthetic-detail-not-for-report",
        ] {
            assert!(
                !serialized.contains(omitted),
                "unexpected raw input retained"
            );
        }
    }

    #[test]
    fn evaluator_rejection_is_a_static_error_and_next_entry_proceeds() {
        let manifest = manifest(
            32124,
            &[
                ("invalid-status", "/invalid-status", 200),
                ("next", "/next", 200),
            ],
        );
        let mut calls = 0;
        let cancel = AtomicBool::new(false);
        let result = run_with(&manifest, true, &cancel, &mut |_| {}, |_| {
            calls += 1;
            // The first result cannot be a final HTTP status and must be
            // rejected by the core evaluator. No retries on that endpoint.
            Ok(observed(if calls == 1 { 100 } else { 200 }, 23))
        })
        .unwrap();
        let specs = manifest.probes();
        assert!(evaluate(&specs[0], 100, 23, &[finding()]).is_err());
        let expected = vec![
            error(&specs[0]),
            evaluate(&specs[1], 200, 23, &[finding()]).unwrap(),
        ];
        assert_eq!(calls, 2);
        assert_eq!(
            as_json(&result),
            as_json(&report(&manifest, expected).unwrap())
        );
    }

    #[test]
    fn cancellation_at_boundary_marks_every_remaining_probe_without_more_calls() {
        let manifest = manifest(
            32125,
            &[
                ("one", "/one", 200),
                ("two", "/two", 200),
                ("three", "/three", 200),
            ],
        );
        let cancel = AtomicBool::new(false);
        let mut calls = 0;
        let mut callbacks = Vec::new();
        let result = run_with(
            &manifest,
            true,
            &cancel,
            &mut |result| {
                callbacks.push(as_json(result));
                if callbacks.len() == 1 {
                    cancel.store(true, Ordering::Release);
                } else if callbacks.len() == 2 {
                    // Even an accidentally reset flag cannot resume a run
                    // after cancellation has already taken effect.
                    cancel.store(false, Ordering::Release);
                }
            },
            |request| {
                calls += 1;
                assert_eq!(request.url, "http://127.0.0.1:32125/one");
                Ok(observed(200, 7))
            },
        )
        .unwrap();
        let specs = manifest.probes();
        let expected = vec![
            evaluate(&specs[0], 200, 7, &[finding()]).unwrap(),
            cancelled(&specs[1]),
            cancelled(&specs[2]),
        ];
        assert_eq!(calls, 1);
        assert_eq!(callbacks, expected.iter().map(as_json).collect::<Vec<_>>());
        assert_eq!(
            as_json(&result),
            as_json(&report(&manifest, expected).unwrap())
        );
    }

    fn listen() -> TcpListener {
        TcpListener::bind(("127.0.0.1", 0)).unwrap()
    }

    fn assert_no_connection(listener: &TcpListener) {
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    fn accept_with_deadline(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let begin = Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    return stream;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && begin.elapsed() < Duration::from_secs(5) =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => panic!("expected local synthetic request was not received"),
            }
        }
    }

    fn read_header(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        while !bytes.ends_with(b"\r\n\r\n") {
            let count = stream.read(&mut chunk).unwrap();
            assert!(count > 0 && bytes.len() + count <= 8192);
            bytes.extend_from_slice(&chunk[..count]);
        }
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn unauthorized_or_pre_cancelled_manifest_never_connects() {
        let listener = listen();
        let port = listener.local_addr().unwrap().port();
        let manifest = manifest(port, &[("held", "/held", 200)]);
        let cancel = AtomicBool::new(false);
        assert!(
            run_with(
                &manifest,
                false,
                &cancel,
                &mut |_| panic!("unauthorized callback"),
                |_| panic!("unauthorized request")
            )
            .is_err()
        );
        assert!(
            run(&manifest, false, &cancel, &mut |_| panic!(
                "unauthorized callback"
            ))
            .is_err()
        );
        assert_no_connection(&listener);
        cancel.store(true, Ordering::Release);
        let mut callbacks = Vec::new();
        let result = run(&manifest, true, &cancel, &mut |res| {
            callbacks.push(as_json(res))
        })
        .unwrap();
        let expected = vec![cancelled(&manifest.probes()[0])];
        assert_eq!(callbacks, expected.iter().map(as_json).collect::<Vec<_>>());
        assert_eq!(
            as_json(&result),
            as_json(&report(&manifest, expected).unwrap())
        );
        assert_no_connection(&listener);
    }

    #[test]
    fn actual_loopback_head_only_once_per_explicit_endpoint_and_no_redirect() {
        // Two selected paths on one ephemeral owned listener; a distinct
        // unselected listener witnesses that redirects are not followed.
        let origin = listen();
        let origin_port = origin.local_addr().unwrap().port();
        let origin_witness = origin.try_clone().unwrap();
        let unselected = listen();
        let unselected_port = unselected.local_addr().unwrap().port();
        let manifest = manifest(
            origin_port,
            &[("first", "/first", 302), ("second", "/second", 200)],
        );
        let worker = thread::spawn(move || {
            let mut observed = Vec::new();
            for response in [
                format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{unselected_port}/unselected\r\nContent-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            ] {
                let mut stream = accept_with_deadline(&origin);
                observed.push(read_header(&mut stream));
                stream.write_all(response.as_bytes()).unwrap();
            }
            observed
        });
        let cancel = AtomicBool::new(false);
        let mut callbacks = Vec::new();
        let checked = run(&manifest, true, &cancel, &mut |res| {
            callbacks.push(res.clone())
        });
        let captured = worker.join().unwrap();
        let result = checked.unwrap();
        assert_eq!(captured.len(), 2);
        for (request, path) in captured.iter().zip(["/first", "/second"]) {
            assert!(request.starts_with(&format!("HEAD {path} HTTP/1.1\r\n")));
            let lower = request.to_ascii_lowercase();
            assert!(lower.contains("connection: close"));
            assert!(!lower.lines().any(|line| matches!(
                line.split_once(':').map(|(name, _)| name),
                Some("authorization" | "proxy-authorization" | "cookie")
            )));
        }
        assert_eq!(callbacks.len(), 2);
        // Distinct exact statuses, matching literal observations, and real
        // measured time are preserved from the two actual loopback responses.
        assert_eq!(
            (result.matched, result.mismatched, result.errors),
            (2, 0, 0)
        );
        assert_eq!(result.probes, callbacks);
        for ((actual, status), spec) in result.probes.iter().zip([302, 200]).zip(manifest.probes())
        {
            let elapsed = actual.elapsed_ms.expect("observed elapsed time");
            let expected = evaluate(spec, status, elapsed, &[finding()]).unwrap();
            assert_eq!(actual, &expected);
        }
        let serialized = serde_json::to_string(&result).unwrap();
        assert!(!serialized.contains("127.0.0.1"));
        assert!(!serialized.contains("/unselected"));
        assert_no_connection(&unselected);
        assert_no_connection(&origin_witness);
    }
}
