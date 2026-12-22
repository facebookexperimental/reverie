use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reverie::GlobalTool;
use reverie::Tid;
use reverie_rpc_transport::ConnectionFailure;
use reverie_rpc_transport::RpcServer;
use tokio::io::AsyncWriteExt;

#[derive(Default)]
struct Panics;
#[async_trait]
impl GlobalTool for Panics {
    type Config = ();
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Tid, _: ()) {
        panic!("retained connection panic");
    }
}

async fn handshake(stream: &mut tokio::net::UnixStream) {
    reverie_rpc_transport::codec::read_message(stream, 1024)
        .await
        .unwrap();
}

#[tokio::test]
async fn actual_mid_frame_error_is_retained_outside_server() {
    let path = format!("/tmp/rli-{}-error", std::process::id());
    let mut server = RpcServer::bind(&path, Arc::new(()), ()).unwrap();
    let monitor = server.retain_connection_issues();
    let task = tokio::spawn(server.serve());
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    handshake(&mut stream).await;
    stream.write_all(&[5, 0]).await.unwrap();
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), monitor.failed())
        .await
        .unwrap();
    monitor.planned_shutdown();
    task.abort();
    let _ = task.await;
    let issues = monitor.snapshot();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].connection, 1);
    let ConnectionFailure::Transport(error) = &issues[0].failure else {
        panic!("{issues:?}");
    };
    assert!(
        matches!(&**error, reverie_rpc_transport::RpcError::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof)
    );
}

#[tokio::test]
async fn actual_tool_panic_and_planned_shutdown_are_distinct() {
    let path = format!("/tmp/rli-{}-panic", std::process::id());
    let mut server = RpcServer::bind(&path, Arc::new(Panics), ()).unwrap();
    let monitor = server.retain_connection_issues();
    let task = tokio::spawn(server.serve());
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    handshake(&mut stream).await;
    let request = reverie_rpc_transport::RequestEnvelope {
        from: Tid::from_raw(1),
        request: (),
    };
    let bytes = reverie_rpc_transport::codec::encode(&request).unwrap();
    reverie_rpc_transport::codec::write_message(&mut stream, &bytes)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), monitor.failed())
        .await
        .unwrap();
    let snapshot = monitor.snapshot();
    let ConnectionFailure::Panicked(payload) = &snapshot[0].failure else {
        panic!("{snapshot:?}");
    };
    assert_eq!(
        payload.0.lock().unwrap().downcast_ref::<&str>(),
        Some(&"retained connection panic")
    );
    monitor.planned_shutdown();
    task.abort();
    let _ = task.await;
    assert_eq!(monitor.snapshot().len(), 1);
}

#[tokio::test]
async fn normal_eof_and_planned_cancellation_do_not_create_rpc_errors() {
    let path = format!("/tmp/rli-{}-clean", std::process::id());
    let mut server = RpcServer::bind(&path, Arc::new(()), ()).unwrap();
    let monitor = server.retain_connection_issues();
    let connections = server.connection_monitor();
    let task = tokio::spawn(server.serve());
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    handshake(&mut stream).await;
    drop(stream);
    connections.wait_for_idle().await;
    let mut live = tokio::net::UnixStream::connect(&path).await.unwrap();
    handshake(&mut live).await;
    monitor.planned_shutdown();
    task.abort();
    let _ = task.await;
    connections.wait_for_idle().await;
    assert!(monitor.snapshot().is_empty());
}

#[tokio::test]
async fn retained_errors_release_slots_without_discarding_any_cause() {
    let path = format!("/tmp/rli-{}-capacity", std::process::id());
    let mut server = RpcServer::bind(&path, Arc::new(()), ()).unwrap();
    let monitor = server.retain_connection_issues();
    let task = tokio::spawn(server.serve());
    for expected in 1..=65 {
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        handshake(&mut stream).await;
        stream.write_all(&[0, 0]).await.unwrap();
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            while monitor.snapshot().len() < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !task.is_finished(),
            "recorded connection failures must not consume every dispatch slot"
        );
    }
    let issues = monitor.snapshot();
    assert_eq!(issues.len(), 65);
    for (index, issue) in issues.iter().enumerate() {
        assert_eq!(issue.connection, index + 1);
        assert!(matches!(issue.failure, ConnectionFailure::Transport(_)));
    }
    monitor.planned_shutdown();
    task.abort();
    let _ = task.await;
}

#[derive(Default)]
struct Reporters {
    entered: std::sync::atomic::AtomicUsize,
    released: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
    reports: std::sync::Mutex<std::collections::BTreeSet<i32>>,
}

#[async_trait]
impl GlobalTool for Reporters {
    type Config = ();
    type Request = ();
    type Response = ();

    async fn receive_rpc(&self, from: Tid, _: ()) {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        loop {
            let released = self.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if self.released.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            released.await;
        }
        self.reports.lock().unwrap().insert(from.as_raw());
    }
}

#[tokio::test]
async fn more_than_sixty_four_simultaneous_reporters_wait_for_slots_and_all_succeed() {
    const REPORTERS: usize = 128;
    let path = format!("/tmp/rli-{}-simultaneous-reporters", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let monitor = server.retain_connection_issues_with_backpressure();
    let connections = server.connection_monitor();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server.serve_until(async move {
        let _ = shutdown_rx.await;
    }));

    // Open every reporter connection before any of them reads its config or
    // sends a report. The first 64 therefore occupy every dispatch slot.
    let mut streams = Vec::with_capacity(REPORTERS);
    for _ in 0..REPORTERS {
        streams.push(tokio::net::UnixStream::connect(&path).await.unwrap());
    }

    let mut reporters = tokio::task::JoinSet::new();
    for (index, mut stream) in streams.into_iter().enumerate() {
        reporters.spawn(async move {
            let reporter = 10_000 + index as i32;
            reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            let request =
                reverie_rpc_transport::codec::encode(&reverie_rpc_transport::RequestEnvelope {
                    from: Tid::from_raw(reporter),
                    request: (),
                })
                .unwrap();
            reverie_rpc_transport::codec::write_message(&mut stream, &request)
                .await
                .unwrap();
            let response = reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            reverie_rpc_transport::codec::decode::<()>(&response).unwrap();
            reporter
        });
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        while global.entered.load(std::sync::atomic::Ordering::Acquire) < 64 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first 64 simultaneous reporters did not reach dispatch");
    assert!(
        !server.is_finished(),
        "statistics server stopped when more than 64 reporters connected"
    );

    global
        .released
        .store(true, std::sync::atomic::Ordering::Release);
    global.release.notify_waiters();

    let mut reported = Vec::with_capacity(REPORTERS);
    while let Some(reporter) = tokio::time::timeout(Duration::from_secs(5), reporters.join_next())
        .await
        .expect("simultaneous reporters did not all complete")
    {
        reported.push(reporter.unwrap());
    }
    reported.sort_unstable();
    assert_eq!(
        reported,
        (10_000..10_000 + REPORTERS as i32).collect::<Vec<_>>()
    );
    assert_eq!(global.reports.lock().unwrap().len(), REPORTERS);
    assert!(monitor.snapshot().is_empty(), "{:?}", monitor.snapshot());

    connections.wait_for_idle().await;
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(monitor.snapshot().is_empty(), "{:?}", monitor.snapshot());
}

/// The default (no backpressure opt-in) keeps the named fail-closed
/// limit for long-lived coordinator servers: with 64 live
/// connections whose handlers are still running, the 65th ends
/// serving with the capacity error instead of waiting silently.
#[tokio::test]
async fn fail_closed_server_refuses_a_sixty_fifth_live_connection_by_name() {
    let path = format!("/tmp/rli-{}-fail-closed", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let _monitor = server.retain_connection_issues();
    let server = tokio::spawn(server.serve());

    // Hold all 64 dispatch slots with live reported connections.
    let mut streams = Vec::new();
    for _ in 0..64 {
        streams.push(tokio::net::UnixStream::connect(&path).await.unwrap());
    }
    let mut reporters = tokio::task::JoinSet::new();
    for (index, mut stream) in streams.into_iter().enumerate() {
        reporters.spawn(async move {
            let _ = reverie_rpc_transport::codec::read_message(&mut stream, 1024).await;
            let request =
                reverie_rpc_transport::codec::encode(&reverie_rpc_transport::RequestEnvelope {
                    from: Tid::from_raw(30_000 + index as i32),
                    request: (),
                })
                .unwrap();
            let _ = reverie_rpc_transport::codec::write_message(&mut stream, &request).await;
            let _ = reverie_rpc_transport::codec::read_message(&mut stream, 1024).await;
        });
    }
    // All 64 live connections are dispatched and running: the
    // server must still be serving before any 65th arrives. (An
    // acquire-before-accept fail-closed variant refuses at the
    // 64th and never reaches this state.)
    tokio::time::timeout(Duration::from_secs(5), async {
        while global.entered.load(std::sync::atomic::Ordering::Acquire) < 64 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first 64 live connections did not all reach dispatch");
    assert!(
        !server.is_finished(),
        "fail-closed server ended before a 65th live connection"
    );
    // The 65th live connection is the one that must refuse serving;
    // it may already reset while connecting, which is the refused
    // dispatch reaching it.
    let _extra = tokio::net::UnixStream::connect(&path).await;
    let error = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("fail-closed server did not end at the 65th live connection")
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("retained RPC issue capacity exhausted"),
        "{error}"
    );
    global
        .released
        .store(true, std::sync::atomic::Ordering::Release);
    global.release.notify_waiters();
    reporters.abort_all();
}

/// Retained failure state is bounded independently of the dispatch
/// slots: past the retention bound, causes are counted behind one
/// named terminal marker, never silently dropped and never returned
/// to the live-slot count (the server keeps dispatching throughout).
#[tokio::test]
async fn retained_issues_are_bounded_with_a_named_terminal_marker() {
    const SENT: usize = 1030;
    let path = format!("/tmp/rli-{}-retention-bound", std::process::id());
    let mut server = RpcServer::bind(&path, Arc::new(()), ()).unwrap();
    let monitor = server.retain_connection_issues();
    let task = tokio::spawn(server.serve());
    for sent in 1..=SENT {
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        handshake(&mut stream).await;
        stream.write_all(&[0, 0]).await.unwrap();
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            // Verbatim causes plus counted overflows; the one marker
            // entry is not itself a cause.
            while monitor.snapshot().len().min(1024) + monitor.unretained_issues() < sent {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !task.is_finished(),
            "retained failures must not end serving or consume dispatch slots"
        );
    }
    let issues = monitor.snapshot();
    // The first 1024 causes verbatim, then the one terminal marker.
    assert_eq!(issues.len(), 1025);
    for (index, issue) in issues[..1024].iter().enumerate() {
        assert_eq!(issue.connection, index + 1);
        assert!(matches!(issue.failure, ConnectionFailure::Transport(_)));
    }
    assert!(
        format!("{:?}", issues[1024].failure).contains("retention exhausted"),
        "{:?}",
        issues[1024].failure
    );
    assert_eq!(monitor.unretained_issues(), SENT - 1024);
    monitor.planned_shutdown();
    task.abort();
    let _ = task.await;
}

/// Queued backpressure connections are accepted and counted, so a
/// drain that waits for the connection monitor to idle proves every
/// reporter dispatched and completed: none is invisible in the
/// listener backlog.
#[tokio::test]
async fn queued_backpressure_connections_are_counted_until_dispatched() {
    const REPORTERS: usize = 72;
    let path = format!("/tmp/rli-{}-queued-counted", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let monitor = server.retain_connection_issues_with_backpressure();
    let connections = server.connection_monitor();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server.serve_until(async move {
        let _ = shutdown_rx.await;
    }));

    let mut streams = Vec::with_capacity(REPORTERS);
    for _ in 0..REPORTERS {
        streams.push(tokio::net::UnixStream::connect(&path).await.unwrap());
    }
    let mut reporters = tokio::task::JoinSet::new();
    for (index, mut stream) in streams.into_iter().enumerate() {
        reporters.spawn(async move {
            let reporter = 20_000 + index as i32;
            reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            let request =
                reverie_rpc_transport::codec::encode(&reverie_rpc_transport::RequestEnvelope {
                    from: Tid::from_raw(reporter),
                    request: (),
                })
                .unwrap();
            reverie_rpc_transport::codec::write_message(&mut stream, &request)
                .await
                .unwrap();
            let response = reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            reverie_rpc_transport::codec::decode::<()>(&response).unwrap();
            reporter
        });
    }

    // Only 64 dispatch; the other 8 wait for slots inside their
    // connection tasks. Every one of the 72 is counted, so idle
    // cannot fire while reporters are still queued.
    tokio::time::timeout(Duration::from_secs(5), async {
        while global.entered.load(std::sync::atomic::Ordering::Acquire) < 64
            || connections.active_connections() < REPORTERS
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("queued reporters were not all accepted and counted");
    assert_eq!(connections.active_connections(), REPORTERS);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), connections.wait_for_idle())
            .await
            .is_err(),
        "idle fired while queued reporters had not dispatched"
    );
    assert!(!server.is_finished());

    global
        .released
        .store(true, std::sync::atomic::Ordering::Release);
    global.release.notify_waiters();
    let mut reported = Vec::with_capacity(REPORTERS);
    while let Some(reporter) = tokio::time::timeout(Duration::from_secs(5), reporters.join_next())
        .await
        .expect("queued reporters did not all complete")
    {
        reported.push(reporter.unwrap());
    }
    reported.sort_unstable();
    assert_eq!(
        reported,
        (20_000..20_000 + REPORTERS as i32).collect::<Vec<_>>()
    );
    assert_eq!(global.reports.lock().unwrap().len(), REPORTERS);
    assert!(monitor.snapshot().is_empty(), "{:?}", monitor.snapshot());

    connections.wait_for_idle().await;
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(monitor.snapshot().is_empty(), "{:?}", monitor.snapshot());
}

/// Shutdown records a still-LIVE reporter as a named incomplete
/// outcome: it was accepted, counted and dispatched, but never
/// completed before shutdown, so the statistics consumer must
/// refuse on the
/// recorded issue instead of accepting a partial aggregate. (On the
/// previous serving loop, shutdown aborted such connections and
/// recorded only Interrupted per connection, never this marker.)
#[tokio::test]
async fn shutdown_records_live_reporters_as_incomplete_by_name() {
    let path = format!("/tmp/rli-{}-shutdown-incomplete", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let monitor = server.retain_connection_issues_with_backpressure();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server.serve_until(async move {
        let _ = shutdown_rx.await;
    }));

    // Fill every dispatch slot with blocked reporters.
    let mut reporters = tokio::task::JoinSet::new();
    for index in 0..64 {
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        reporters.spawn(async move {
            reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            let request =
                reverie_rpc_transport::codec::encode(&reverie_rpc_transport::RequestEnvelope {
                    from: Tid::from_raw(40_000 + index),
                    request: (),
                })
                .unwrap();
            let _ = reverie_rpc_transport::codec::write_message(&mut stream, &request).await;
            let _ = reverie_rpc_transport::codec::read_message(&mut stream, 1024).await;
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while global.entered.load(std::sync::atomic::Ordering::Acquire) < 64 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first 64 reporters did not reach dispatch");

    // Begin shutdown while they are blocked, then connect one more
    // reporter: shutdown was sent first, so the biased select never
    // accepts it; it sits in the backlog for the probe to take. The
    // live arm is still what this test isolates, because the 64
    // dispatched reporters are live at the check either way.
    shutdown.send(()).unwrap();
    let _late = tokio::net::UnixStream::connect(&path).await.unwrap();
    global
        .released
        .store(true, std::sync::atomic::Ordering::Release);
    global.release.notify_waiters();

    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("shutdown did not finish after the drain")
        .unwrap()
        .unwrap();
    let issues = monitor.snapshot();
    assert!(
        issues.iter().any(|issue| format!("{:?}", issue.failure)
            .contains("statistics incomplete: reporter(s) unaccepted at shutdown")),
        "{issues:?}"
    );
    reporters.abort_all();
}

/// Backlog arm alone: with zero live connections, a reporter still
/// unaccepted in the listener backlog at shutdown is recorded as
/// the named incomplete outcome. Shutdown is sent before serving
/// starts, so the biased select takes it before any accept; the
/// pre-connected client can only be in the backlog.
#[tokio::test]
async fn shutdown_records_unaccepted_reporters_as_incomplete_by_name() {
    let path = format!("/tmp/rli-{}-shutdown-backlog", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let monitor = server.retain_connection_issues_with_backpressure();
    // A blocking std connect completes in the kernel backlog with no
    // server running yet, so nothing can accept it first.
    let _late = std::os::unix::net::UnixStream::connect(&path).unwrap();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    shutdown.send(()).unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        server.serve_until(async move {
            let _ = shutdown_rx.await;
        }),
    )
    .await
    .expect("shutdown hung on an empty accepted set")
    .unwrap();
    let issues = monitor.snapshot();
    assert!(
        issues.iter().any(|issue| format!("{:?}", issue.failure)
            .contains("statistics incomplete: reporter(s) unaccepted at shutdown")),
        "{issues:?}"
    );
}

/// Pending bound: queued backpressure connections are accepted and
/// counted only up to one dispatch batch of queue (128 live tasks:
/// 64 dispatched + 64 queued). Past that bound the accept loop pauses
/// and reporters wait in the kernel backlog; nobody is refused, and
/// every reporter still completes once handlers release.
#[tokio::test]
async fn backpressure_pending_queue_is_bounded() {
    const REPORTERS: usize = 160;
    const LIVE_BOUND: usize = 128;
    let path = format!("/tmp/rli-{}-pending-bounded", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let monitor = server.retain_connection_issues_with_backpressure();
    let connections = server.connection_monitor();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server.serve_until(async move {
        let _ = shutdown_rx.await;
    }));

    let mut streams = Vec::with_capacity(REPORTERS);
    for _ in 0..REPORTERS {
        streams.push(tokio::net::UnixStream::connect(&path).await.unwrap());
    }
    let mut reporters = tokio::task::JoinSet::new();
    for (index, mut stream) in streams.into_iter().enumerate() {
        reporters.spawn(async move {
            let reporter = 60_000 + index as i32;
            reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            let request =
                reverie_rpc_transport::codec::encode(&reverie_rpc_transport::RequestEnvelope {
                    from: Tid::from_raw(reporter),
                    request: (),
                })
                .unwrap();
            reverie_rpc_transport::codec::write_message(&mut stream, &request)
                .await
                .unwrap();
            let response = reverie_rpc_transport::codec::read_message(&mut stream, 1024)
                .await
                .unwrap();
            reverie_rpc_transport::codec::decode::<()>(&response).unwrap();
            reporter
        });
    }

    // Fill every dispatch slot and the whole pending queue behind them.
    tokio::time::timeout(Duration::from_secs(5), async {
        while global.entered.load(std::sync::atomic::Ordering::Acquire) < 64
            || connections.active_connections() < LIVE_BOUND
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the pending queue did not fill to its bound");
    // The bound holds at the plateau: no further connection task is
    // admitted while handlers stay blocked.
    let mut peak = connections.active_connections();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        peak = peak.max(connections.active_connections());
    }
    assert!(
        peak <= LIVE_BOUND,
        "pending queue grew past its bound: {peak} live connection tasks"
    );
    assert_eq!(
        global.entered.load(std::sync::atomic::Ordering::Acquire),
        64
    );
    assert!(!server.is_finished());

    global
        .released
        .store(true, std::sync::atomic::Ordering::Release);
    global.release.notify_waiters();
    let mut reported = Vec::with_capacity(REPORTERS);
    while let Some(reporter) = tokio::time::timeout(Duration::from_secs(5), reporters.join_next())
        .await
        .expect("bounded-out reporters did not all complete after release")
    {
        reported.push(reporter.unwrap());
    }
    reported.sort_unstable();
    assert_eq!(
        reported,
        (60_000..60_000 + REPORTERS as i32).collect::<Vec<_>>()
    );
    assert_eq!(global.reports.lock().unwrap().len(), REPORTERS);
    assert!(monitor.snapshot().is_empty(), "{:?}", monitor.snapshot());

    connections.wait_for_idle().await;
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(monitor.snapshot().is_empty(), "{:?}", monitor.snapshot());
}

/// Admission closes at shutdown: once shutdown begins, the listener is
/// dropped before connection teardown, so a fresh connect during
/// teardown is refused by the kernel instead of settling into a
/// still-open backlog after the completeness probe has passed.
#[tokio::test]
async fn connecting_after_shutdown_begins_is_refused() {
    let path = format!("/tmp/rli-{}-shutdown-admission", std::process::id());
    let global = Arc::new(Reporters::default());
    let mut server = RpcServer::bind(&path, global.clone(), ()).unwrap();
    let monitor = server.retain_connection_issues_with_backpressure();
    let connections = server.connection_monitor();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let mut serving = std::pin::pin!(server.serve_until(async move {
        let _ = shutdown_rx.await;
    }));

    // One blocked reporter, dispatched by driving the serving future
    // by hand so shutdown's first poll is observable below.
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let reporter = tokio::spawn(async move {
        let _ = reverie_rpc_transport::codec::read_message(&mut stream, 1024).await;
        let request =
            reverie_rpc_transport::codec::encode(&reverie_rpc_transport::RequestEnvelope {
                from: Tid::from_raw(50_000),
                request: (),
            })
            .unwrap();
        let _ = reverie_rpc_transport::codec::write_message(&mut stream, &request).await;
        let _ = reverie_rpc_transport::codec::read_message(&mut stream, 1024).await;
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let _ = std::future::poll_fn(|context| {
                std::task::Poll::Ready(std::future::Future::poll(serving.as_mut(), context))
            })
            .await;
            if global.entered.load(std::sync::atomic::Ordering::Acquire) >= 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the reporter did not reach dispatch");
    assert_eq!(connections.active_connections(), 1);

    // Begin shutdown and poll once: the shutdown branch runs, live
    // connections are aborted, and the join pends on the aborted task.
    shutdown.send(()).unwrap();
    let first = std::future::poll_fn(|context| {
        std::task::Poll::Ready(std::future::Future::poll(serving.as_mut(), context))
    })
    .await;
    assert!(
        first.is_pending(),
        "shutdown completed in one poll; the teardown window was not observed"
    );
    // Admission is already closed at this point: a fresh connect is
    // refused, not parked in a backlog nobody will accept.
    let late = std::os::unix::net::UnixStream::connect(&path);
    assert!(
        late.is_err(),
        "connect after shutdown began was admitted: {late:?}"
    );

    global
        .released
        .store(true, std::sync::atomic::Ordering::Release);
    global.release.notify_waiters();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match std::future::poll_fn(|context| {
                std::task::Poll::Ready(std::future::Future::poll(serving.as_mut(), context))
            })
            .await
            {
                std::task::Poll::Ready(result) => break result,
                std::task::Poll::Pending => tokio::task::yield_now().await,
            }
        }
    })
    .await
    .expect("shutdown did not finish after admission closed");
    result.unwrap();
    // The blocked reporter never completed: the named incomplete
    // outcome is recorded, as before.
    let issues = monitor.snapshot();
    assert!(
        issues.iter().any(|issue| format!("{:?}", issue.failure)
            .contains("statistics incomplete: reporter(s) unaccepted at shutdown")),
        "{issues:?}"
    );
    reporter.abort();
}
