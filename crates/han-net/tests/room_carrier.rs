//! End-to-end stdio and native iroh, with no relay or home configured.

use std::fs::{self, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use han_core::base64url;
use iroh::endpoint::{ConnectError, ConnectingError, ConnectionError, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use serde_json::{Value, json};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(6);
const A: [u8; 32] = [21; 32];
const B: [u8; 32] = [22; 32];

fn node(seed: &[u8; 32]) -> String {
    base64url::encode(SecretKey::from_bytes(seed).public().as_bytes())
}

struct Keys(PathBuf);

impl Keys {
    fn new() -> Self {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(format!("han-room-test-{}", u64::from_ne_bytes(suffix)));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, seed: &[u8; 32]) -> PathBuf {
        let path = self.0.join(name);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut out = options.open(&path).unwrap();
        for &b in seed {
            write!(out, "{b:02x}").unwrap();
        }
        path
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Bridge {
    child: Child,
    stdin: Option<ChildStdin>,
    events: Receiver<Value>,
}

impl Bridge {
    fn start(key: &Path, peer: &str, bind: &str, direct: Option<&str>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_han-room-carrier"));
        command
            .arg("--key-file")
            .arg(key)
            .args(["--peer", peer, "--bind", bind])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(direct) = direct {
            command.args(["--peer-direct", direct]);
        }
        let mut child = command.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, events) = mpsc::sync_channel(1);
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                if tx
                    .send(serde_json::from_str(&line).expect("carrier stdout is NDJSON"))
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            events,
        }
    }

    fn next(&self, kind: &str) -> Value {
        let event = self
            .events
            .recv_timeout(WAIT)
            .unwrap_or_else(|e| panic!("waiting for {kind}: {e}"));
        assert_eq!(event["type"], kind, "{event}");
        event
    }

    fn ready(&self, local: &[u8; 32], allowed: &[u8; 32]) -> String {
        let event = self.next("ready");
        assert_eq!(event["node"], node(local));
        assert_eq!(event["peer"], node(allowed));
        assert!(event.get("relay").is_none());
        assert_eq!(event["addrs"].as_array().unwrap().len(), 1);
        event["addrs"][0].as_str().unwrap().to_owned()
    }

    fn send(&mut self, session: u64, payload: &[u8]) {
        let input = self.stdin.as_mut().unwrap();
        serde_json::to_writer(
            &mut *input,
            &json!({
                "type": "send", "session": session, "payload": base64url::encode(payload),
            }),
        )
        .unwrap();
        writeln!(input).unwrap();
    }

    fn receive(&self, session: u64, payload: &[u8]) {
        let event = self.next("message");
        assert_eq!(event["session"], session);
        assert!(base64url::decode(event["payload"].as_str().unwrap()).unwrap() == payload);
    }

    fn stop(&mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return;
            }
            assert!(Instant::now() < deadline, "carrier did not stop after stdin EOF");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_pins_the_peer_and_reconnects_across_process_restart() {
    let keys = Keys::new();
    let a_key = keys.write("a.key", &A);
    let b_key = keys.write("b.key", &B);
    let mut b = Bridge::start(&b_key, &node(&A), "127.0.0.1:0", None);
    let address = b.ready(&B, &A);

    // A different real iroh endpoint, using the right address and ALPN, still has no room stream.
    let stranger = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&[23; 32]))
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .unwrap()
        .bind()
        .await
        .unwrap();
    let target =
        EndpointAddr::new(SecretKey::from_bytes(&B).public()).with_ip_addr(address.parse().unwrap());
    assert!(
        timeout(WAIT, stranger.connect(target.clone(), b"han/1"))
            .await
            .unwrap()
            .is_err()
    );
    let reason = timeout(WAIT, async {
        match stranger.connect(target, b"han-room/1").await {
            Ok(conn) => conn.closed().await,
            Err(ConnectError::Connection { source, .. })
            | Err(ConnectError::Connecting {
                source: ConnectingError::ConnectionError { source, .. },
                ..
            }) => source,
            Err(err) => panic!("unexpected wrong-key failure: {err:#?}"),
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(&reason, ConnectionError::ApplicationClosed(close)
            if close.error_code.into_inner() == 1 && close.reason.as_ref() == b"untrusted room peer"),
        "{reason:?}"
    );
    assert_eq!(b.events.try_recv(), Err(mpsc::TryRecvError::Empty));
    stranger.close().await;

    let mut a = Bridge::start(&a_key, &node(&B), "127.0.0.1:0", Some(&address));
    a.ready(&A, &B);
    assert_eq!(a.next("connected")["session"], 1);
    assert_eq!(b.next("connected")["session"], 1);
    let max_payload = vec![0xff; 4 * 1024 * 1024];
    a.send(1, &max_payload);
    b.receive(1, &max_payload);
    b.send(1, b"\0opaque\nreply\xff");
    a.receive(1, b"\0opaque\nreply\xff");

    a.stop();
    assert_eq!(b.next("disconnected")["session"], 1);
    b.send(1, b"offline must not replay");
    let mut replacement = Bridge::start(&a_key, &node(&B), "127.0.0.1:0", Some(&address));
    replacement.ready(&A, &B);
    assert_eq!(replacement.next("connected")["session"], 1);
    assert_eq!(b.next("connected")["session"], 2);
    b.send(1, b"stale session must not cross the new connection");
    b.send(2, b"new connection");
    replacement.receive(1, b"new connection");
    assert_eq!(
        replacement.events.recv_timeout(Duration::from_millis(200)),
        Err(RecvTimeoutError::Timeout)
    );
    b.stop();
    assert_eq!(replacement.next("disconnected")["session"], 1);
    let mut b = Bridge::start(&b_key, &node(&A), &address, None);
    assert_eq!(b.ready(&B, &A), address);
    assert_eq!(replacement.next("connected")["session"], 2);
    assert_eq!(b.next("connected")["session"], 1);
    replacement.send(2, b"automatic redial after listener restart");
    b.receive(1, b"automatic redial after listener restart");
    replacement.stop();
    b.stop();
}
