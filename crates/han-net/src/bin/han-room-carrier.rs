//! A home-free, one-peer iroh carrier for an owner-run room process. The local
//! process owns room authorization, canonical records, and synchronization.
//!
//! Build with `cargo build -p han-net --bin han-room-carrier`. Use two different
//! device keys and mutually pin the peer's canonical HAN NodeId. Key files
//! contain 64 hex seed digits and must be private (e.g. mode 0600 on Unix).
//! Only one peer supplies `--peer-direct IP:PORT` and/or `--peer-relay HTTPS_URL`;
//! it dials, the other accepts. The relay is opt-in; `--relay HTTPS_URL` sets the
//! local relay (defaults to `--peer-relay` if used). A concrete `--bind IP:PORT`
//! restricts the UDP bind; wildcard address candidates in `ready` are loopback
//! addresses for same-machine bootstrapping. Restart to change keys or routes.
//!
//! Stdout starts with `{"type":"ready","node":...,"peer":...,"addrs":[...]}`
//! (optionally with a configured `relay`). Once authenticated, `connected`
//! starts a process-local numeric `session`; `message` and `disconnected`
//! identify that session. A `message` carries `payload` in canonical unpadded
//! base64url. To send, write `{"type":"send","session":1,"payload":"..."}` plus LF.
//! Payloads are opaque 1–4,194,304 bytes. Read stdout and respect stdin write
//! backpressure. EOF stops the bridge; malformed commands fail it. A send for
//! an unavailable or stale session is discarded and there are no delivery
//! acknowledgments. The room process reconciles its history on `connected`.
//! The carrier never forwards the key file or handles room authorization.

use std::borrow::Cow;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use han_core::{base64url, sign::is_node_id};
use iroh::endpoint::{Connection, QuicTransportConfig, RecvStream, SendStream, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

const USAGE: &str = "han-room-carrier --key-file FILE --peer NODE [--bind IP:PORT] \
[--peer-direct IP:PORT] [--relay HTTPS_URL] [--peer-relay HTTPS_URL]";
const ALPN: &[u8] = b"han-room/1";
const PREFACE: &[u8] = b"han-room/1\n";
const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_ENCODED: usize = (MAX_FRAME * 4).div_ceil(3);
const MAX_LINE: usize = MAX_ENCODED + 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);
const REDIAL_DELAY: Duration = Duration::from_millis(500);
const IO_WINDOW: u32 = 512 * 1024;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T, E = Error> = std::result::Result<T, E>;

struct Options {
    key_file: PathBuf,
    peer: PublicKey,
    bind: Option<SocketAddr>,
    peer_direct: Option<SocketAddr>,
    relay: Option<RelayUrl>,
    peer_relay: Option<RelayUrl>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut key_file = None;
        let mut peer = None;
        let mut bind = None;
        let mut peer_direct = None;
        let mut relay = None;
        let mut peer_relay = None;
        while let Some(flag) = args.next() {
            let value = args.next().ok_or_else(|| invalid(USAGE))?;
            let text = || value.to_str().ok_or_else(|| invalid(USAGE));
            match flag.to_str() {
                Some("--key-file") if key_file.is_none() => key_file = Some(PathBuf::from(value)),
                Some("--peer") if peer.is_none() => peer = Some(node_key(text()?)?),
                Some("--bind") if bind.is_none() => bind = Some(text()?.parse()?),
                Some("--peer-direct") if peer_direct.is_none() => {
                    let addr: SocketAddr = text()?.parse()?;
                    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                        return Err(invalid("--peer-direct must be a unicast socket address").into());
                    }
                    peer_direct = Some(addr);
                }
                Some("--relay") if relay.is_none() => relay = Some(relay_url(text()?)?),
                Some("--peer-relay") if peer_relay.is_none() => peer_relay = Some(relay_url(text()?)?),
                _ => return Err(invalid(USAGE).into()),
            }
        }
        Ok(Self {
            key_file: key_file.ok_or_else(|| invalid(USAGE))?,
            peer: peer.ok_or_else(|| invalid(USAGE))?,
            bind,
            peer_direct,
            relay,
            peer_relay,
        })
    }

    fn target(&self) -> Option<EndpointAddr> {
        let mut addr = EndpointAddr::new(self.peer);
        if let Some(direct) = self.peer_direct {
            addr = addr.with_ip_addr(direct);
        }
        if let Some(relay) = &self.peer_relay {
            addr = addr.with_relay_url(relay.clone());
        }
        (!addr.addrs.is_empty()).then_some(addr)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn node_key(text: &str) -> Result<PublicKey> {
    if !is_node_id(text) {
        return Err(invalid("--peer must be a canonical HAN NodeId").into());
    }
    let bytes: [u8; 32] = base64url::decode(text)?
        .try_into()
        .map_err(|_| invalid("--peer must be a canonical HAN NodeId"))?;
    Ok(PublicKey::from_bytes(&bytes)?)
}

fn relay_url(text: &str) -> Result<RelayUrl> {
    let url: RelayUrl = text.parse().map_err(|_| invalid("invalid relay URL"))?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("relay URL must use HTTPS without credentials, query, or fragment").into());
    }
    Ok(url)
}

fn load_key(path: &Path) -> io::Result<SecretKey> {
    // Only a trusted local path is supported; never generate, write, or export key material.
    if !path.metadata()?.is_file() {
        return Err(invalid("device key must be a regular file"));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 128 {
        return Err(invalid("device key must be a regular file of 64 hex digits"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid("device key must not be accessible to group or others"));
        }
    }
    let mut text = String::new();
    file.take(129).read_to_string(&mut text)?;
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("device key must contain exactly 64 hex digits"));
    }
    let mut seed = [0; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| invalid("device key must contain exactly 64 hex digits"))?;
    }
    Ok(SecretKey::from_bytes(&seed))
}

async fn bind_endpoint(
    key: SecretKey,
    bind: Option<SocketAddr>,
    relay: Option<&RelayUrl>,
    dialer: bool,
) -> Result<Endpoint> {
    let config = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(!dialer)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(IO_WINDOW))
        .receive_window(VarInt::from_u32(IO_WINDOW))
        .send_window(u64::from(IO_WINDOW))
        .datagram_receive_buffer_size(None)
        .build();
    let mut builder = Endpoint::builder(presets::Minimal)
        .relay_mode(relay.map_or(RelayMode::Disabled, |r| RelayMode::custom([r.clone()])))
        .secret_key(key)
        .alpns(if dialer { Vec::new() } else { vec![ALPN.to_vec()] })
        .transport_config(config);
    if let Some(bind) = bind {
        builder = builder.clear_ip_transports().bind_addr(bind)?;
    }
    Ok(builder.bind().await?)
}

fn bound_addrs(endpoint: &Endpoint) -> Vec<String> {
    endpoint
        .bound_sockets()
        .into_iter()
        .map(|mut addr| {
            // A wildcard bind is not a dial target. Report the local bootstrap candidates;
            // the operator supplies a routable address for a different machine.
            if addr.ip().is_unspecified() {
                addr.set_ip(match addr.ip() {
                    IpAddr::V4(_) => IpAddr::from([127, 0, 0, 1]),
                    IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                });
            }
            addr.to_string()
        })
        .collect()
}

struct Link {
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
}

async fn negotiate(connection: Connection, peer: PublicKey, dialer: bool) -> Result<Link> {
    if connection.remote_id() != peer || connection.alpn() != ALPN {
        connection.close(VarInt::from_u32(1), b"untrusted room peer");
        return Err(invalid("untrusted room peer").into());
    }
    let (mut send, mut recv) = if dialer {
        connection.open_bi().await?
    } else {
        connection.accept_bi().await?
    };
    if dialer {
        send.write_all(PREFACE).await?;
    }
    let mut preface = [0; PREFACE.len()];
    recv.read_exact(&mut preface).await?;
    if preface != PREFACE {
        return Err(invalid("invalid room stream preface").into());
    }
    if !dialer {
        send.write_all(PREFACE).await?;
    }
    Ok(Link {
        connection,
        send,
        recv,
    })
}

async fn establish(
    endpoint: &Endpoint,
    peer: PublicKey,
    target: Option<&EndpointAddr>,
    redial: bool,
) -> Result<Link> {
    if let Some(target) = target {
        if redial {
            sleep(REDIAL_DELAY).await;
        }
        loop {
            let attempt = async {
                let connection = endpoint.connect(target.clone(), ALPN).await?;
                negotiate(connection, peer, true).await
            };
            if let Ok(Ok(link)) = timeout(HANDSHAKE_TIMEOUT, attempt).await {
                return Ok(link);
            }
            sleep(REDIAL_DELAY).await;
        }
    }
    while let Some(incoming) = endpoint.accept().await {
        // Validate source reachability before allocating handshake state. An address or a
        // successful retry is never identity: only the completed TLS handshake pins the key.
        if !incoming.remote_addr_validated() {
            let _ = incoming.retry();
            continue;
        }
        let attempt = async {
            let connection = incoming.accept()?.await?;
            negotiate(connection, peer, false).await
        };
        if let Ok(Ok(link)) = timeout(HANDSHAKE_TIMEOUT, attempt).await {
            return Ok(link);
        }
    }
    Err(io::Error::other("endpoint stopped").into())
}

async fn write_frame(out: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    if !(1..=MAX_FRAME).contains(&bytes.len()) {
        return Err(invalid("invalid room frame length"));
    }
    out.write_u32(bytes.len() as u32).await?;
    out.write_all(bytes).await
}

async fn read_frame(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    // Idle sessions can remain open; once a frame begins, a stalled peer is disconnected.
    let first = input.read_u8().await?;
    timeout(FRAME_TIMEOUT, async {
        let mut length = [first, 0, 0, 0];
        input.read_exact(&mut length[1..]).await?;
        let length = u32::from_be_bytes(length) as usize;
        if !(1..=MAX_FRAME).contains(&length) {
            return Err(invalid("invalid room frame length"));
        }
        let mut bytes = vec![0; length];
        input.read_exact(&mut bytes).await?;
        Ok(bytes)
    })
    .await?
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Command<'a> {
    Send {
        session: u64,
        #[serde(borrow)]
        payload: Cow<'a, str>,
    },
}

struct Outbound {
    session: u64,
    payload: Vec<u8>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Event {
    Ready {
        node: String,
        peer: String,
        addrs: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        relay: Option<String>,
    },
    Connected {
        session: u64,
    },
    Disconnected {
        session: u64,
    },
    Message {
        session: u64,
        payload: String,
    },
}

fn read_command(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Option<Outbound>> {
    line.clear();
    let length = input
        .take((MAX_LINE + 1) as u64)
        .read_until(b'\n', line)?;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_LINE || line.last() != Some(&b'\n') {
        return Err(invalid("invalid room command line length"));
    }
    let Command::Send { session, payload } =
        serde_json::from_slice(line).map_err(|_| invalid("invalid room command"))?;
    if payload.is_empty() || payload.len() > MAX_ENCODED {
        return Err(invalid("invalid room command payload length"));
    }
    let payload = base64url::decode(&payload).map_err(|_| invalid("invalid room command payload"))?;
    if payload.len() > MAX_FRAME {
        return Err(invalid("invalid room command payload length"));
    }
    Ok(Some(Outbound { session, payload }))
}

fn read_stdin(sender: mpsc::Sender<io::Result<Outbound>>) {
    let mut input = io::stdin().lock();
    let mut line = Vec::new();
    loop {
        match read_command(&mut input, &mut line) {
            Ok(Some(command)) => {
                if sender.blocking_send(Ok(command)).is_err() {
                    return;
                }
            }
            Ok(None) => return,
            Err(error) => {
                let _ = sender.blocking_send(Err(error));
                return;
            }
        }
    }
}

fn write_stdout(mut events: mpsc::Receiver<Event>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    while let Some(event) = events.blocking_recv() {
        serde_json::to_writer(&mut out, &event)?;
        out.write_all(b"\n")?;
        out.flush()?;
    }
    Ok(())
}

async fn send_messages(
    stream: &mut SendStream,
    commands: &mut mpsc::Receiver<io::Result<Outbound>>,
    session: u64,
) -> Result<bool> {
    while let Some(command) = commands.recv().await.transpose()? {
        if command.session == session
            && !matches!(
                timeout(FRAME_TIMEOUT, write_frame(stream, &command.payload)).await,
                Ok(Ok(()))
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn receive_messages(
    stream: &mut RecvStream,
    events: &mpsc::Sender<Event>,
    session: u64,
) -> Result<bool> {
    while let Ok(payload) = read_frame(stream).await {
        events
            .send(Event::Message {
                session,
                payload: base64url::encode(&payload),
            })
            .await?;
    }
    Ok(true)
}

async fn run(
    endpoint: &Endpoint,
    peer: PublicKey,
    target: Option<&EndpointAddr>,
    relay: Option<&RelayUrl>,
    mut commands: mpsc::Receiver<io::Result<Outbound>>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    events
        .send(Event::Ready {
            node: base64url::encode(endpoint.id().as_bytes()),
            peer: base64url::encode(peer.as_bytes()),
            addrs: bound_addrs(endpoint),
            relay: relay.map(ToString::to_string),
        })
        .await?;
    let mut session = 0;
    loop {
        let connecting = establish(endpoint, peer, target, session != 0);
        tokio::pin!(connecting);
        let mut link = loop {
            tokio::select! {
                link = &mut connecting => break link?,
                command = commands.recv() => {
                    if command.transpose()?.is_none() {
                        return Ok(());
                    }
                    // Do not queue old-session commands while the peer is unavailable.
                }
            }
        };
        session += 1;
        events.send(Event::Connected { session }).await?;
        let disconnected = tokio::select! {
            sent = send_messages(&mut link.send, &mut commands, session) => sent,
            received = receive_messages(&mut link.recv, &events, session) => received,
            _ = link.connection.closed() => Ok(true),
        };
        link.connection.close(VarInt::from_u32(0), b"room session ended");
        if !disconnected? {
            return Ok(());
        }
        events.send(Event::Disconnected { session }).await?;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|arg| arg == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let options = Options::parse(args)?;
    let key = load_key(&options.key_file)?;
    if key.public() == options.peer {
        return Err(invalid("--peer must differ from the local device NodeId").into());
    }
    let target = options.target();
    let relay = options.relay.as_ref().or(options.peer_relay.as_ref());
    let endpoint = bind_endpoint(key, options.bind, relay, target.is_some()).await?;

    // The pipe workers each have one bounded slot. Let the OS apply backpressure without
    // making the Tokio runtime wait for a permanently blocked console read at shutdown.
    let (command_tx, commands) = mpsc::channel(1);
    std::thread::Builder::new().name("room-stdin".into()).spawn(|| read_stdin(command_tx))?;
    let (events, event_rx) = mpsc::channel(1);
    let (done_tx, done_rx) = oneshot::channel();
    std::thread::Builder::new().name("room-stdout".into()).spawn(move || {
        let _ = done_tx.send(write_stdout(event_rx));
    })?;
    let result = tokio::select! {
        biased;
        result = run(&endpoint, options.peer, target.as_ref(), relay, commands, events) => result,
        output = done_rx => match output {
            Ok(Err(error)) => Err(error.into()),
            _ => Err(io::Error::other("stdout stopped").into()),
        },
    };
    endpoint.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndjson_requires_canonical_bounded_input() {
        let mut scratch = Vec::new();
        let mut input: &[u8] = b"{\"type\":\"send\",\"session\":7,\"payload\":\"_w\"}\r\n";
        let cmd = read_command(&mut input, &mut scratch).unwrap().unwrap();
        assert_eq!(cmd.session, 7);
        assert_eq!(cmd.payload, [255]);
        assert!(read_command(&mut input, &mut scratch).unwrap().is_none());
        let oversized_input = vec![b'x'; MAX_LINE + 2];
        let bad: [&[u8]; 5] = [
            b"{\"type\":\"send\",\"session\":7,\"payload\":\"_w==\"}\n",
            b"{\"type\":\"send\",\"session\":7,\"payload\":\"_x\"}\n",
            b"{\"type\":\"send\",\"session\":7,\"payload\":\"_w\",\"peer\":\"wrong\"}\n",
            b"{\"type\":\"send\",\"session\":7,\"payload\":\"_w\"}",
            &oversized_input,
        ];
        for mut input in bad {
            assert_eq!(
                read_command(&mut input, &mut scratch).err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(scratch.len(), MAX_LINE + 1);
    }

    #[tokio::test]
    async fn wire_framing_rejects_oversized_and_truncated_lengths() {
        let header = (MAX_FRAME as u32 + 1).to_be_bytes();
        assert_eq!(
            read_frame(&mut header.as_slice()).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut input: &[u8] = b"\0\0\0\x02\xaa";
        assert_eq!(
            read_frame(&mut input).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
