//! Relay behaviour at the wire level. The relay treats payloads as opaque, so
//! these tests use placeholder blobs and no MLS.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use speakeasy::crypto::{RoomKeys, b64, post_digest, random, sign, transcript, unb64};
use speakeasy::proto::{FromRelay, Kind, ToRelay};
use speakeasy::relay::{self, Limits, Relay};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start(limits: Limits) -> (Arc<Relay>, String) {
    let relay = Relay::new(limits);
    let addr = relay::spawn(relay.clone(), "127.0.0.1:0").await.unwrap();
    (relay, format!("ws://{addr}/ws"))
}

struct Client {
    ws: Ws,
    session: SigningKey,
}

impl Client {
    async fn open(url: &str) -> Ws {
        tokio_tungstenite::connect_async(url).await.unwrap().0
    }

    async fn send(&mut self, m: ToRelay) {
        let _ = self
            .ws
            .send(Message::Text(serde_json::to_string(&m).unwrap().into()))
            .await;
    }

    /// Next protocol message, or None when the connection has ended.
    async fn recv(&mut self) -> Option<FromRelay> {
        loop {
            match timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("relay went quiet")
            {
                Some(Ok(Message::Text(t))) => return Some(serde_json::from_str(t.as_str()).unwrap()),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => return None,
            }
        }
    }

    async fn submit(&mut self, id: &str, kind: Kind, after_commit: u64) {
        self.send(ToRelay::Submit {
            id: id.into(),
            kind,
            after_commit,
            data: b64(id.as_bytes()),
            group_info: (kind == Kind::Commit).then(|| format!("gi-after-{id}")),
        })
        .await;
    }

    async fn frame(&mut self) -> (u64, String) {
        match self.recv().await {
            Some(FromRelay::Frame { seq, id, .. }) => (seq, id),
            other => panic!("expected a frame, got {other:?}"),
        }
    }
}

async fn create(url: &str) -> (Client, RoomKeys) {
    let session = SigningKey::from_bytes(&random());
    let spub = session.verifying_key().to_bytes();
    let mut c = Client {
        ws: Client::open(url).await,
        session,
    };
    c.send(ToRelay::Create {
        session_key: b64(&spub),
    })
    .await;
    let Some(FromRelay::Challenge { room, nonce }) = c.recv().await else {
        panic!("no challenge")
    };
    let keys = RoomKeys::derive(&room, &random());
    let t = transcript("create", &room, &unb64(&nonce).unwrap(), &spub, 0);
    c.send(ToRelay::CreateFin {
        verifier: b64(&keys.verifier()),
        sig: sign(&keys.invite_key, &t),
        group_info: "gi-0".into(),
    })
    .await;
    assert!(matches!(c.recv().await, Some(FromRelay::Attached { head: 0, .. })));
    (c, keys)
}

/// Attach using `signer` as the invitation key. Returns the relay's answer.
async fn attach_with(url: &str, room: Uuid, signer: &SigningKey) -> (Client, FromRelay) {
    attach_signing(url, room, signer, "attach").await
}

/// Attach, signing the challenge as if it were for operation `op`.
async fn attach_signing(
    url: &str,
    room: Uuid,
    signer: &SigningKey,
    op: &str,
) -> (Client, FromRelay) {
    let session = SigningKey::from_bytes(&random());
    let spub = session.verifying_key().to_bytes();
    let mut c = Client {
        ws: Client::open(url).await,
        session,
    };
    c.send(ToRelay::Attach {
        room,
        session_key: b64(&spub),
    })
    .await;
    let nonce = match c.recv().await {
        Some(FromRelay::Challenge { nonce, .. }) => nonce,
        Some(other) => return (c, other),
        None => panic!("connection ended"),
    };
    // Requests that take no seat are signed over an empty session key.
    let key: &[u8] = if op == "attach" { &spub } else { &[] };
    let t = transcript(op, &room, &unb64(&nonce).unwrap(), key, 0);
    c.send(ToRelay::Auth { sig: sign(signer, &t) }).await;
    let answer = c.recv().await.expect("no answer to auth");
    (c, answer)
}

async fn attach(url: &str, keys: &RoomKeys) -> (Client, u64) {
    let (c, answer) = attach_with(url, keys.room, &keys.invite_key).await;
    match answer {
        FromRelay::Attached { head, .. } => (c, head),
        other => panic!("attach refused: {other:?}"),
    }
}

async fn resume(url: &str, room: Uuid, session: &SigningKey, cursor: u64) -> (Client, FromRelay) {
    let spub = session.verifying_key().to_bytes();
    let mut c = Client {
        ws: Client::open(url).await,
        session: session.clone(),
    };
    c.send(ToRelay::Resume {
        room,
        session_key: b64(&spub),
        cursor,
    })
    .await;
    let nonce = match c.recv().await {
        Some(FromRelay::Challenge { nonce, .. }) => nonce,
        Some(other) => return (c, other),
        None => panic!("connection ended"),
    };
    let t = transcript("resume", &room, &unb64(&nonce).unwrap(), &spub, cursor);
    c.send(ToRelay::Auth { sig: sign(session, &t) }).await;
    let answer = c.recv().await.expect("no answer to auth");
    (c, answer)
}

#[tokio::test]
async fn attach_requires_the_invitation_key() {
    let (_relay, url) = start(Limits::default()).await;
    let (_creator, keys) = create(&url).await;

    let stranger = SigningKey::from_bytes(&random());
    let (_, answer) = attach_with(&url, keys.room, &stranger).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");

    // A room id the relay never issued is indistinguishable from a closed room.
    let (_, answer) = attach_with(&url, Uuid::new_v4(), &keys.invite_key).await;
    assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
}

#[tokio::test]
async fn submissions_must_name_exactly_the_latest_commit() {
    let (_relay, url) = start(Limits::default()).await;
    let (mut a, keys) = create(&url).await;
    let (mut b, _) = attach(&url, &keys).await;

    a.submit("app1", Kind::App, 0).await;
    assert_eq!(a.frame().await, (1, "app1".into()));
    assert_eq!(b.frame().await, (1, "app1".into()));

    // Two commits race from the same parent: one wins, one is stale. The
    // loser may hear `stale` before or after it sees the winning frame.
    a.submit("commitA", Kind::Commit, 0).await;
    b.submit("commitB", Kind::Commit, 0).await;
    let mut winner = String::new();
    let mut stale = Vec::new();
    for c in [&mut a, &mut b] {
        // Read until this client has seen the winning commit frame.
        loop {
            match c.recv().await {
                Some(FromRelay::Frame { seq: 2, id, .. }) => break winner = id,
                Some(FromRelay::Stale { id }) => stale.push(id),
                other => panic!("got {other:?}"),
            }
        }
    }
    let loser = if winner == "commitA" { "commitB" } else { "commitA" };
    // The loser's `stale` may still be in flight on its own connection.
    if stale.is_empty() {
        let c = if loser == "commitA" { &mut a } else { &mut b };
        match c.recv().await {
            Some(FromRelay::Stale { id }) => stale.push(id),
            other => panic!("got {other:?}"),
        }
    }
    assert_eq!(stale, [loser]);

    // An app message encrypted before that commit is refused...
    a.submit("old-epoch", Kind::App, 0).await;
    assert!(matches!(a.recv().await, Some(FromRelay::Stale { id }) if id == "old-epoch"));
    // ...as is one naming a commit that does not exist yet...
    a.submit("future", Kind::App, 99).await;
    assert!(matches!(a.recv().await, Some(FromRelay::Stale { id }) if id == "future"));
    // ...or the seq of an app frame.
    a.submit("app-seq", Kind::App, 1).await;
    assert!(matches!(a.recv().await, Some(FromRelay::Stale { id }) if id == "app-seq"));
    // Naming the commit itself works.
    a.submit("current", Kind::App, 2).await;
    assert_eq!(a.frame().await, (3, "current".into()));

    // The snapshot is the winner's group info with its commit reference.
    a.send(ToRelay::Snapshot).await;
    match a.recv().await {
        Some(FromRelay::Snapshot {
            last_commit,
            group_info,
        }) => {
            assert_eq!(last_commit, 2);
            assert_eq!(group_info, format!("gi-after-{winner}"));
        }
        other => panic!("got {other:?}"),
    }
}

#[tokio::test]
async fn fresh_attach_sees_only_later_frames_and_resume_replays() {
    let (_relay, url) = start(Limits::default()).await;
    let (mut a, keys) = create(&url).await;
    a.submit("one", Kind::App, 0).await;
    a.frame().await;

    let (mut b, head) = attach(&url, &keys).await;
    assert_eq!(head, 1);
    a.submit("two", Kind::App, 0).await;
    assert_eq!(b.frame().await, (2, "two".into()));

    // B drops; two frames are sequenced while it is away.
    let b_session = b.session.clone();
    drop(b);
    a.submit("three", Kind::App, 0).await;
    a.submit("four", Kind::App, 0).await;

    // B may not rewind to before it attached.
    let (_, answer) = resume(&url, keys.room, &b_session, 0).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
    // A session key that never attached cannot resume.
    let (_, answer) = resume(&url, keys.room, &SigningKey::from_bytes(&random()), 2).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");

    let (mut b, answer) = resume(&url, keys.room, &b_session, 2).await;
    assert!(matches!(answer, FromRelay::Resumed { head: 4 }), "got {answer:?}");
    assert_eq!(b.frame().await, (3, "three".into()));
    assert_eq!(b.frame().await, (4, "four".into()));
}

#[tokio::test]
async fn resume_reports_a_gap_when_needed_frames_were_evicted() {
    let (_relay, url) = start(Limits {
        buffer_frames: 2,
        ..Limits::default()
    })
    .await;
    let (mut a, keys) = create(&url).await;
    let (b, head) = attach(&url, &keys).await;
    let b_session = b.session.clone();
    drop(b);
    for i in 0..5 {
        a.submit(&format!("m{i}"), Kind::App, 0).await;
        a.frame().await;
    }
    let (_, answer) = resume(&url, keys.room, &b_session, head).await;
    assert!(matches!(answer, FromRelay::Gap), "got {answer:?}");
    // The session is gone after a gap; only a fresh attach gets back in.
    let (_, answer) = resume(&url, keys.room, &b_session, 5).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
}

#[tokio::test]
async fn resume_fences_the_connection_it_replaces() {
    let (relay, url) = start(Limits::default()).await;
    let (mut a, keys) = create(&url).await;
    let (mut old, head) = attach(&url, &keys).await;
    let (mut new, answer) = resume(&url, keys.room, &old.session.clone(), head).await;
    assert!(matches!(answer, FromRelay::Resumed { .. }));

    // The replaced connection is cut off: it can neither submit nor panic.
    old.submit("from-old", Kind::App, 0).await;
    old.send(ToRelay::Panic).await;
    assert!(old.recv().await.is_none());
    new.submit("from-new", Kind::App, 0).await;
    assert_eq!(a.frame().await, (1, "from-new".into()));
    assert_eq!(relay.room_count(), 1);
}

#[tokio::test]
async fn panic_closes_the_room_for_everyone_and_nothing_is_sequenced_after() {
    let (relay, url) = start(Limits::default()).await;
    let (mut creator, keys) = create(&url).await;
    let keys = Arc::new(keys);

    // Senders flood the room while joiners keep attaching.
    let mut senders = Vec::new();
    for n in 0..4 {
        let (mut c, head) = attach(&url, &keys).await;
        senders.push(tokio::spawn(async move {
            let mut last_seq = head;
            let mut i = 0u64;
            loop {
                let mine = format!("s{n}-{i}");
                c.submit(&mine, Kind::App, 0).await;
                i += 1;
                // Read everything up to our own echo, so we never fall behind.
                loop {
                    match c.recv().await {
                        Some(FromRelay::Frame { seq, id, .. }) => {
                            assert_eq!(seq, last_seq + 1, "frames must be contiguous");
                            last_seq = seq;
                            if id == mine {
                                break;
                            }
                        }
                        Some(FromRelay::Closed) => {
                            // Closure is terminal: the connection just ends.
                            while let Some(m) = c.recv().await {
                                assert!(matches!(m, FromRelay::Closed), "after close: {m:?}");
                            }
                            return (c.session.clone(), last_seq);
                        }
                        other => panic!("sender got {other:?}"),
                    }
                }
            }
        }));
    }
    let (join_url, join_keys) = (url.clone(), keys.clone());
    let joiner = tokio::spawn(async move {
        loop {
            let (_, answer) =
                attach_with(&join_url, join_keys.room, &join_keys.invite_key).await;
            match answer {
                FromRelay::Attached { .. } => continue,
                other => return other,
            }
        }
    });
    // One participant stops reading entirely; it must not delay closure.
    let (mut stalled, _) = attach(&url, &keys).await;

    tokio::time::sleep(Duration::from_millis(150)).await;
    let (mut panicker, _) = attach(&url, &keys).await;
    panicker.send(ToRelay::Panic).await;

    // Every sender is told, promptly, and none saw a frame after closure.
    let mut sessions = Vec::new();
    for s in senders {
        let (session, last_seq) = timeout(Duration::from_secs(5), s).await.unwrap().unwrap();
        assert!(last_seq > 0);
        sessions.push((session, last_seq));
    }
    // The mid-join participant is refused.
    let refused = timeout(Duration::from_secs(5), joiner).await.unwrap().unwrap();
    assert!(matches!(refused, FromRelay::Closed), "got {refused:?}");
    assert_eq!(relay.room_count(), 0);

    // The creator's backlog ends in closure too.
    loop {
        match creator.recv().await {
            Some(FromRelay::Frame { .. }) => continue,
            Some(FromRelay::Closed) => break,
            other => panic!("creator got {other:?}"),
        }
    }
    // Neither the invitation nor a resume credential works any more.
    let (_, answer) = attach_with(&url, keys.room, &keys.invite_key).await;
    assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
    for (session, last_seq) in &sessions {
        let (_, answer) = resume(&url, keys.room, session, *last_seq).await;
        assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
    }
    // The panicker has now seen the relay confirm closure. A participant
    // that submits after that point, on a connection that was open all
    // along, must never see its submission sequenced.
    loop {
        match panicker.recv().await {
            Some(FromRelay::Frame { .. }) => continue,
            Some(FromRelay::Closed) => break,
            other => panic!("panicker got {other:?}"),
        }
    }
    stalled.submit("after-close", Kind::App, 0).await;
    loop {
        match stalled.recv().await {
            Some(FromRelay::Frame { id, .. }) => assert_ne!(id, "after-close"),
            Some(FromRelay::Closed) | None => break,
            other => panic!("stalled got {other:?}"),
        }
    }
}

#[tokio::test]
async fn empty_rooms_expire() {
    let (relay, url) = start(Limits {
        empty_grace: Duration::from_millis(100),
        ..Limits::default()
    })
    .await;
    let (creator, keys) = create(&url).await;
    assert_eq!(relay.room_count(), 1);
    drop(creator);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(relay.room_count(), 0);
    let (_, answer) = attach_with(&url, keys.room, &keys.invite_key).await;
    assert!(matches!(answer, FromRelay::Closed));
}

#[tokio::test]
async fn a_connection_stuck_on_a_write_can_still_panic() {
    let (relay, url) = start(Limits {
        buffer_bytes: 256 << 20,
        ..Limits::default()
    })
    .await;
    let (mut a, keys) = create(&url).await;
    let (mut stuck, _) = attach(&url, &keys).await;

    // Far more than socket buffers hold, to a participant that is not reading.
    let big = b64(&vec![0u8; 300_000]);
    for i in 0..80 {
        a.send(ToRelay::Submit {
            id: format!("big{i}"),
            kind: Kind::App,
            after_commit: 0,
            data: big.clone(),
            group_info: None,
        })
        .await;
        a.frame().await;
    }
    // Its write is blocked, yet its panic is read and closes the room at once.
    stuck.send(ToRelay::Panic).await;
    let closed = timeout(Duration::from_secs(2), async {
        loop {
            if matches!(a.recv().await, Some(FromRelay::Closed)) {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "panic was stuck behind a blocked write");
    assert_eq!(relay.room_count(), 0);
}

#[tokio::test]
async fn a_room_reoccupied_during_the_grace_period_is_not_expired_by_the_old_timer() {
    let (relay, url) = start(Limits {
        empty_grace: Duration::from_millis(400),
        ..Limits::default()
    })
    .await;
    let (creator, keys) = create(&url).await;
    let session = creator.session.clone();
    drop(creator); // empty: first timer starts
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (back, answer) = resume(&url, keys.room, &session, 0).await;
    assert!(matches!(answer, FromRelay::Resumed { .. }), "got {answer:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(back); // empty again: a second, later timer
    // The first timer fires here and must not close the room early.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(relay.room_count(), 1);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(relay.room_count(), 0);
}

#[tokio::test]
async fn rooms_and_sessions_are_capped() {
    let (_relay, url) = start(Limits {
        max_rooms: 1,
        max_sessions: 2,
        ..Limits::default()
    })
    .await;
    let (_a, keys) = create(&url).await;
    let (_b, _) = attach(&url, &keys).await;
    let (_, answer) = attach_with(&url, keys.room, &keys.invite_key).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");

    // A second room is refused before any state is kept for it.
    let mut c = Client {
        ws: Client::open(&url).await,
        session: SigningKey::from_bytes(&random()),
    };
    c.send(ToRelay::Create {
        session_key: b64(&c.session.verifying_key().to_bytes()),
    })
    .await;
    assert!(matches!(c.recv().await, Some(FromRelay::Error { .. })));
}

#[tokio::test]
async fn connections_beyond_the_cap_are_refused_before_the_upgrade() {
    let (_relay, url) = start(Limits {
        max_connections: 2,
        ..Limits::default()
    })
    .await;
    let (a, keys) = create(&url).await;
    let (_b, _) = attach(&url, &keys).await;
    assert!(tokio_tungstenite::connect_async(&url).await.is_err());
    // A freed slot can be used again.
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (_c, _) = attach(&url, &keys).await;
}

/// Ask the relay to close a room, proving the invitation with `signer` and
/// signing the challenge as if it were for operation `op`.
async fn close_with(url: &str, room: Uuid, signer: &SigningKey, op: &str) -> FromRelay {
    request_signing(url, signer, ToRelay::Close { room }, op, &[]).await
}

#[tokio::test]
async fn the_invitation_alone_closes_a_full_room_and_nothing_else_does() {
    let limits = Limits {
        max_sessions: 1,
        ..Limits::default()
    };
    let (relay, url) = start(limits).await;
    let (mut creator, keys) = create(&url).await;

    // Not a stranger, and not the right key signing for another operation,
    // in either direction.
    let stranger = SigningKey::from_bytes(&random());
    let answer = close_with(&url, keys.room, &stranger, "close").await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
    let answer = close_with(&url, keys.room, &keys.invite_key, "attach").await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
    let (_, answer) = attach_signing(&url, keys.room, &keys.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
    assert_eq!(relay.room_count(), 1);

    // The room has no free seat, and closing it needs none.
    let answer = close_with(&url, keys.room, &keys.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
    assert!(matches!(creator.recv().await, Some(FromRelay::Closed)));
    assert_eq!(relay.room_count(), 0);

    // A room that is gone, or never was, answers the same way at once.
    let answer = close_with(&url, keys.room, &keys.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
}

#[tokio::test]
async fn the_relay_answers_pings() {
    let (_relay, url) = start(Limits::default()).await;
    let (mut creator, _keys) = create(&url).await;
    creator.ws.send(Message::Ping(Default::default())).await.unwrap();
    let answer = timeout(Duration::from_secs(5), creator.ws.next()).await;
    assert!(matches!(answer, Ok(Some(Ok(Message::Pong(_))))), "got {answer:?}");
}

#[tokio::test]
async fn a_room_still_being_created_is_not_reported_closed() {
    let (relay, url) = start(Limits::default()).await;
    let session = SigningKey::from_bytes(&random());
    let spub = session.verifying_key().to_bytes();
    let mut creator = Client {
        ws: Client::open(&url).await,
        session,
    };
    creator
        .send(ToRelay::Create {
            session_key: b64(&spub),
        })
        .await;
    let Some(FromRelay::Challenge { room, nonce }) = creator.recv().await else {
        panic!("no challenge")
    };
    let keys = RoomKeys::derive(&room, &random());

    // The id is issued but the room is not there yet: neither gone nor open.
    let answer = close_with(&url, room, &keys.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
    let (_, answer) = attach_with(&url, room, &keys.invite_key).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");

    let t = transcript("create", &room, &unb64(&nonce).unwrap(), &spub, 0);
    creator
        .send(ToRelay::CreateFin {
            verifier: b64(&keys.verifier()),
            sig: sign(&keys.invite_key, &t),
            group_info: "gi-0".into(),
        })
        .await;
    assert!(matches!(creator.recv().await, Some(FromRelay::Attached { .. })));
    let answer = close_with(&url, room, &keys.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
    assert_eq!(relay.room_count(), 0);

    // A creation that is abandoned leaves an id that never became a room.
    let mut quitter = Client {
        ws: Client::open(&url).await,
        session: SigningKey::from_bytes(&random()),
    };
    quitter
        .send(ToRelay::Create {
            session_key: b64(&spub),
        })
        .await;
    let Some(FromRelay::Challenge { room, .. }) = quitter.recv().await else {
        panic!("no challenge")
    };
    drop(quitter);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let answer = close_with(&url, room, &keys.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Closed), "got {answer:?}");
}

// ------------------------------------------------------------------- board

const P1: &str = "00000000000000a1";
const P2: &str = "00000000000000a2";
const P3: &str = "00000000000000a3";

/// One request that takes no seat, with the challenge signed by `signer` as
/// if it were for operation `op` over `bound`. Returns the relay's answer.
async fn request_signing(
    url: &str,
    signer: &SigningKey,
    first: ToRelay,
    op: &str,
    bound: &[u8],
) -> FromRelay {
    let room = match &first {
        ToRelay::BoardPost { room, .. }
        | ToRelay::Close { room }
        | ToRelay::BoardList { room }
        | ToRelay::BoardDelete { room, .. } => *room,
        other => panic!("not a seatless request: {other:?}"),
    };
    let mut c = Client {
        ws: Client::open(url).await,
        session: SigningKey::from_bytes(&random()),
    };
    c.send(first).await;
    let nonce = match c.recv().await {
        Some(FromRelay::Challenge { nonce, .. }) => nonce,
        Some(other) => return other,
        None => panic!("connection ended"),
    };
    let t = transcript(op, &room, &unb64(&nonce).unwrap(), bound, 0);
    c.send(ToRelay::Auth { sig: sign(signer, &t) }).await;
    let answer = c.recv().await.expect("no answer to auth");
    // One answer, and then the relay hangs up.
    assert!(c.recv().await.is_none());
    answer
}

/// Stands in for a sealed post: any base64 will do for the relay.
fn enc(text: &str) -> String {
    b64(text.as_bytes())
}

async fn post(url: &str, keys: &RoomKeys, id: &str, text: &str) -> FromRelay {
    raw_post(url, keys, id, &enc(text)).await
}

/// Post `data` exactly as given.
async fn raw_post(url: &str, keys: &RoomKeys, id: &str, data: &str) -> FromRelay {
    let first = ToRelay::BoardPost {
        room: keys.room,
        id: id.into(),
        data: data.into(),
    };
    request_signing(url, &keys.invite_key, first, "board_post", &post_digest(id, data)).await
}

/// The board as `(n, id, data)`, or the relay's refusal.
async fn list(url: &str, keys: &RoomKeys) -> Result<Vec<(u64, String, String)>, FromRelay> {
    let first = ToRelay::BoardList { room: keys.room };
    match request_signing(url, &keys.invite_key, first, "board_list", &[]).await {
        FromRelay::Board { posts } => Ok(posts.into_iter().map(|p| (p.n, p.id, p.data)).collect()),
        other => Err(other),
    }
}

async fn delete(url: &str, keys: &RoomKeys, id: &str) -> FromRelay {
    let first = ToRelay::BoardDelete {
        room: keys.room,
        id: id.into(),
    };
    request_signing(url, &keys.invite_key, first, "board_delete", id.as_bytes()).await
}

fn refused(answer: &FromRelay, why: &str) -> bool {
    matches!(answer, FromRelay::Error { msg } if msg.contains(why))
}

#[tokio::test]
async fn posts_are_kept_in_order_and_deleted_by_id_until_the_room_closes() {
    // The board takes no seat, so a room full of sessions is no obstacle.
    let (relay, url) = start(Limits {
        max_sessions: 1,
        ..Limits::default()
    })
    .await;
    let (mut creator, keys) = create(&url).await;
    assert_eq!(list(&url, &keys).await.unwrap(), []);

    for (i, id) in [P1, P2, P3].into_iter().enumerate() {
        let answer = post(&url, &keys, id, &format!("post{i}")).await;
        assert!(matches!(answer, FromRelay::BoardPosted { n } if n == i as u64 + 1), "{answer:?}");
    }
    // A retry of a post that got through is recognisable as one.
    assert!(refused(&post(&url, &keys, P2, "again").await, "duplicate"));

    assert!(matches!(delete(&url, &keys, P2).await, FromRelay::BoardDeleted));
    assert!(refused(&delete(&url, &keys, P2).await, "no such post"));
    let board = list(&url, &keys).await.unwrap();
    assert_eq!(board, [(1, P1.into(), enc("post0")), (3, P3.into(), enc("post2"))]);
    // Numbers are never used twice.
    assert!(matches!(post(&url, &keys, P2, "back").await, FromRelay::BoardPosted { n: 4 }));

    // Ids have one shape.
    for bad in ["", "a1", "00000000000000A1", "00000000000000a1ff"] {
        assert!(refused(&post(&url, &keys, bad, "x").await, "bad post id"), "{bad:?}");
        assert!(refused(&delete(&url, &keys, bad).await, "bad post id"), "{bad:?}");
    }

    // The board takes no seat and does not show up in the room.
    creator.submit("m1", Kind::App, 0).await;
    assert_eq!(creator.frame().await, (1, "m1".into()));

    // Closing the room takes the board with it.
    creator.send(ToRelay::Panic).await;
    assert!(matches!(creator.recv().await, Some(FromRelay::Closed)));
    assert!(matches!(list(&url, &keys).await, Err(FromRelay::Closed)));
    assert!(matches!(post(&url, &keys, P1, "late").await, FromRelay::Closed));
    assert_eq!(relay.room_count(), 0);
}

#[tokio::test]
async fn only_the_invitation_works_the_board_and_a_signature_covers_its_request() {
    let (_relay, url) = start(Limits::default()).await;
    let (_creator, keys) = create(&url).await;
    assert!(matches!(post(&url, &keys, P1, "real").await, FromRelay::BoardPosted { n: 1 }));
    let room = keys.room;
    let key = &keys.invite_key;
    let stranger = SigningKey::from_bytes(&random());
    let post_req = |id: &str, data: &str| ToRelay::BoardPost {
        room,
        id: id.into(),
        data: data.into(),
    };
    let delete_req = |id: &str| ToRelay::BoardDelete { room, id: id.into() };
    let list_req = || ToRelay::BoardList { room };
    let digest = post_digest(P2, "mine");

    let refusals = [
        // A stranger, for each operation.
        request_signing(&url, &stranger, post_req(P2, "mine"), "board_post", &digest).await,
        request_signing(&url, &stranger, list_req(), "board_list", &[]).await,
        request_signing(&url, &stranger, delete_req(P1), "board_delete", P1.as_bytes()).await,
        // The right key, signing for another operation.
        request_signing(&url, key, list_req(), "attach", &[]).await,
        request_signing(&url, key, list_req(), "close", &[]).await,
        request_signing(&url, key, delete_req(P1), "board_list", &[]).await,
        request_signing(&url, key, post_req(P2, "mine"), "board_delete", P2.as_bytes()).await,
        // The right key and operation, signed over a different request.
        request_signing(&url, key, post_req(P2, "swap"), "board_post", &digest).await,
        request_signing(&url, key, post_req(P3, "mine"), "board_post", &digest).await,
        request_signing(&url, key, delete_req(P1), "board_delete", P2.as_bytes()).await,
    ];
    for (i, answer) in refusals.iter().enumerate() {
        assert!(refused(answer, "bad signature"), "case {i}: {answer:?}");
    }
    assert_eq!(list(&url, &keys).await.unwrap(), [(1, P1.into(), enc("real"))]);

    // A board signature does not open the room either.
    let (_, answer) = attach_signing(&url, room, key, "board_list").await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");

    // No such room: the same answer as a closed one.
    let nowhere = RoomKeys::derive(&Uuid::new_v4(), &random());
    assert!(matches!(list(&url, &nowhere).await, Err(FromRelay::Closed)));
}

#[tokio::test]
async fn boards_are_capped_per_post_per_room_and_across_the_relay() {
    let (_relay, url) = start(Limits {
        board_posts: 2,
        board_post_bytes: 100,
        board_bytes: 16 * 2 + 150,
        board_total_bytes: 16 * 3 + 200,
        ..Limits::default()
    })
    .await;
    let (_a, keys) = create(&url).await;
    let big = "A".repeat(100);
    assert!(refused(&raw_post(&url, &keys, P1, &"A".repeat(101)).await, "too large"));
    // Only base64, so a post takes the room on the wire that it was counted as.
    for bad in ["\u{1}\u{1}\u{1}\u{1}", "\"quoted\"", "x", "AAA "] {
        assert!(refused(&raw_post(&url, &keys, P1, bad).await, "not base64"), "{bad:?}");
    }

    // Bytes in one room.
    assert!(matches!(raw_post(&url, &keys, P1, &big).await, FromRelay::BoardPosted { .. }));
    assert!(refused(&raw_post(&url, &keys, P2, &big).await, "board is full"));
    assert!(matches!(raw_post(&url, &keys, P2, "AAAA").await, FromRelay::BoardPosted { .. }));
    // Posts in one room.
    assert!(refused(&raw_post(&url, &keys, P3, "AAAA").await, "board is full"));
    // Deleting makes room.
    assert!(matches!(delete(&url, &keys, P2).await, FromRelay::BoardDeleted));
    assert!(matches!(raw_post(&url, &keys, P3, "AAAA").await, FromRelay::BoardPosted { .. }));

    // Bytes across rooms: 136 are held, so 100 more do not fit in 248.
    let (mut b, other) = create(&url).await;
    assert!(refused(&raw_post(&url, &other, P1, &big).await, "out of board space"));
    assert!(matches!(raw_post(&url, &other, P1, &"A".repeat(60)).await, FromRelay::BoardPosted { .. }));
    // Closing a room gives its share back.
    let (_c, third) = create(&url).await;
    assert!(refused(&raw_post(&url, &third, P1, &"A".repeat(60)).await, "out of board space"));
    let answer = close_with(&url, other.room, &other.invite_key, "close").await;
    assert!(matches!(answer, FromRelay::Closed));
    assert!(matches!(b.recv().await, Some(FromRelay::Closed)));
    assert!(matches!(list(&url, &other).await, Err(FromRelay::Closed)));
    assert!(matches!(raw_post(&url, &third, P1, &"A".repeat(60)).await, FromRelay::BoardPosted { .. }));
}

#[tokio::test]
async fn a_room_with_posts_outlives_its_members_but_its_chat_does_not() {
    let (relay, url) = start(Limits {
        empty_grace: Duration::from_millis(100),
        board_idle: Duration::from_millis(900),
        ..Limits::default()
    })
    .await;
    let (mut a, keys) = create(&url).await;
    a.submit("m1", Kind::App, 0).await;
    a.frame().await;
    assert!(matches!(post(&url, &keys, P1, "stillhere").await, FromRelay::BoardPosted { .. }));
    let session = a.session.clone();
    drop(a);
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Well past the grace period, the room and its board are there.
    assert_eq!(relay.room_count(), 1);
    assert_eq!(list(&url, &keys).await.unwrap(), [(1, P1.into(), enc("stillhere"))]);
    // What was said in the room is not: the old session cannot come back
    // for it, and a new member starts after it.
    let (_, answer) = resume(&url, keys.room, &session, 0).await;
    assert!(matches!(answer, FromRelay::Error { .. }), "got {answer:?}");
    let (mut b, head) = attach(&url, &keys).await;
    assert_eq!(head, 1);
    b.submit("m2", Kind::App, 0).await;
    assert_eq!(b.frame().await, (2, "m2".into()));
    drop(b);

    // Using the board counts as activity...
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(list(&url, &keys).await.is_ok());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(relay.room_count(), 1);
    // ...and without any, the room goes.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(relay.room_count(), 0);
    assert!(matches!(list(&url, &keys).await, Err(FromRelay::Closed)));
}

#[tokio::test]
async fn an_empty_room_whose_last_post_is_deleted_expires_like_any_other() {
    let (relay, url) = start(Limits {
        empty_grace: Duration::from_millis(100),
        ..Limits::default()
    })
    .await;
    let (a, keys) = create(&url).await;
    assert!(matches!(post(&url, &keys, P1, "x").await, FromRelay::BoardPosted { .. }));
    drop(a);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(relay.room_count(), 1);
    assert!(matches!(delete(&url, &keys, P1).await, FromRelay::BoardDeleted));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(relay.room_count(), 0);
}

#[tokio::test]
async fn a_full_board_can_still_be_listed_and_lists_take_turns() {
    let (_relay, url) = start(Limits {
        board_lists: 1,
        ..Limits::default()
    })
    .await;
    let (_a, keys) = create(&url).await;
    // As much as one board holds: 63 posts of the largest size.
    let big = "A".repeat(64 << 10);
    let mut posted = 0;
    loop {
        let id = format!("{:016x}", posted + 1);
        match raw_post(&url, &keys, &id, &big).await {
            FromRelay::BoardPosted { .. } => posted += 1,
            full => break assert!(refused(&full, "board is full"), "{full:?}"),
        }
    }
    assert_eq!(posted, 63);
    let lists = (0..4).map(|_| list(&url, &keys));
    for board in futures_util::future::join_all(lists).await {
        let board = board.unwrap();
        assert_eq!(board.len(), 63);
        assert!(board.iter().all(|(_, _, data)| *data == big));
    }
}
