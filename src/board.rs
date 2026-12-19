//! Client side of a room's message board.
//!
//! The board is for messages that must outlast the moment: a member reads
//! chat only from when it joined, but anyone holding the invitation can read
//! the whole board, whenever they come. Each operation is one short
//! connection proven with the invitation key. It takes no seat in the room
//! and needs no running session.
//!
//! Posts are sealed with a key derived from the invitation, so the relay
//! holds only ciphertext. The relay decides the order of posts and could
//! withhold some; it cannot read one, write one, or pass one off under
//! another post's id.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crypto::{Blob, Invite, RoomKeys, hex, post_digest, random, valid_post_id};
use crate::daemon::{prove, ws_connect};
use crate::proto::{FromRelay, ToRelay};

/// What a post says, inside the seal.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Post {
    /// The poster's name. Self-asserted, like names in the room.
    pub from: String,
    /// The id of the post that started the thread this one answers in, or
    /// None if this post starts one. Threads are flat.
    pub thread: Option<String>,
    /// The poster's clock, in seconds since 1970.
    pub ts: u64,
    pub text: String,
}

/// A post as read from the board. `post` is None if it could not be read.
#[derive(Clone, Debug)]
pub struct Entry {
    pub n: u64,
    pub id: String,
    pub post: Option<Post>,
}

#[derive(Debug, PartialEq)]
pub enum Fail {
    /// The room is closed, and the board with it.
    Closed,
    Error(String),
}

/// Why a post failed and whether it may be on the board all the same.
#[derive(Debug)]
pub struct PostFail {
    pub fail: Fail,
    /// "no" or "unknown".
    pub posted: &'static str,
}

/// Which posts `render` keeps.
#[derive(Default)]
pub struct Filter<'a> {
    /// Only posts numbered above this.
    pub after: Option<u64>,
    /// Only the thread this post belongs to.
    pub thread: Option<&'a str>,
    /// Only posts whose text or author contains this, ignoring case.
    pub search: Option<&'a str>,
}

pub struct Board {
    invite: Invite,
    keys: RoomKeys,
}

fn refused(answer: FromRelay) -> Fail {
    match answer {
        FromRelay::Closed => Fail::Closed,
        // What a relay from before boards says to a first message it does
        // not know.
        FromRelay::Error { msg } if msg == "bad hello" => {
            Fail::Error("this relay does not support message boards".into())
        }
        FromRelay::Error { msg } => Fail::Error(msg),
        other => Fail::Error(format!("unexpected answer from the relay: {other:?}")),
    }
}

pub fn new_id() -> String {
    hex(&random::<8>())
}

impl Board {
    pub fn new(invite: &str) -> Result<Self, String> {
        let invite = Invite::parse(invite)?;
        let keys = RoomKeys::derive(&invite.room, &invite.secret);
        Ok(Board { invite, keys })
    }

    async fn ask(&self, first: &ToRelay, op: &str, bound: &[u8]) -> Result<FromRelay, Fail> {
        let mut ws = ws_connect(&self.invite.relay).await.map_err(Fail::Error)?;
        prove(&mut ws, &self.invite, &self.keys, first, op, bound)
            .await
            .map_err(Fail::Error)
    }

    /// Everything on the board, oldest first.
    pub async fn list(&self) -> Result<Vec<Entry>, Fail> {
        let room = self.invite.room;
        let posts = match self.ask(&ToRelay::BoardList { room }, "board_list", &[]).await? {
            FromRelay::Board { posts } => posts,
            other => return Err(refused(other)),
        };
        let entries = posts.into_iter().map(|p| {
            let post = self
                .keys
                .open(Blob::Post(&p.id), &p.data)
                .ok()
                .and_then(|plain| serde_json::from_slice(&plain).ok());
            Entry { n: p.n, id: p.id, post }
        });
        Ok(entries.collect())
    }

    /// Put a post on the board under `id`. `re` names any post in the thread
    /// being answered. Returns the post's number.
    pub async fn post(
        &self,
        id: &str,
        from: &str,
        re: Option<&str>,
        text: &str,
    ) -> Result<u64, PostFail> {
        let not_posted = |fail| PostFail { fail, posted: "no" };
        let thread = match re {
            None => None,
            Some(re) => {
                let board = self.list().await.map_err(not_posted)?;
                let Some(parent) = board.iter().find(|e| e.id == re) else {
                    return Err(not_posted(Fail::Error(format!("no post {re} on the board"))));
                };
                // Its thread is inside the seal with the rest of it.
                let Some(parent_post) = &parent.post else {
                    let why = format!("post {re} cannot be read, so it cannot be answered");
                    return Err(not_posted(Fail::Error(why)));
                };
                Some(parent_post.thread.clone().unwrap_or_else(|| parent.id.clone()))
            }
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let post = Post {
            from: from.into(),
            thread,
            ts,
            text: text.into(),
        };
        let data = self
            .keys
            .seal(Blob::Post(id), &serde_json::to_vec(&post).unwrap());
        let digest = post_digest(id, &data);
        let first = ToRelay::BoardPost {
            room: self.invite.room,
            id: id.into(),
            data,
        };
        let mut ws = ws_connect(&self.invite.relay)
            .await
            .map_err(|e| not_posted(Fail::Error(e)))?;
        // From here the relay may have the post whether or not we hear so.
        match prove(&mut ws, &self.invite, &self.keys, &first, "board_post", &digest).await {
            Ok(FromRelay::BoardPosted { n }) => Ok(n),
            Ok(other) => Err(not_posted(refused(other))),
            Err(e) => Err(PostFail {
                fail: Fail::Error(e),
                posted: "unknown",
            }),
        }
    }

    pub async fn delete(&self, id: &str) -> Result<(), Fail> {
        if !valid_post_id(id) {
            return Err(Fail::Error(format!("{id:?} is not a post id")));
        }
        let first = ToRelay::BoardDelete {
            room: self.invite.room,
            id: id.into(),
        };
        match self.ask(&first, "board_delete", id.as_bytes()).await? {
            FromRelay::BoardDeleted => Ok(()),
            other => Err(refused(other)),
        }
    }
}

/// Seconds since 1970 as `2026-12-19T14:03:22Z`.
fn utc(ts: u64) -> String {
    let (days, rest) = ((ts / 86_400) as i64, ts % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm), with the year
    // starting in March so the leap day comes last.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// The board as an agent reads it: one JSON object per post, oldest first.
/// A post that starts a thread carries `replies`, counted over the whole
/// board whatever the filter. A post that could not be read is shown as
/// such, unless the filter is about what posts say.
pub fn render(board: &[Entry], filter: &Filter) -> Vec<Value> {
    fn thread_of(e: &Entry) -> Option<&str> {
        e.post.as_ref().and_then(|p| p.thread.as_deref())
    }
    let mut replies: HashMap<&str, usize> = HashMap::new();
    for thread in board.iter().filter_map(thread_of) {
        *replies.entry(thread).or_default() += 1;
    }
    // The thread a named post belongs to. A name that is not on the board
    // is taken as the thread itself: its first post may have been deleted.
    let wanted = filter.thread.map(|id| {
        let found = board.iter().find(|e| e.id == id);
        found.and_then(thread_of).unwrap_or(id).to_string()
    });
    let needle = filter.search.map(str::to_lowercase);
    let mut out = Vec::new();
    for e in board {
        if filter.after.is_some_and(|after| e.n <= after) {
            continue;
        }
        let Some(p) = &e.post else {
            if wanted.is_none() && needle.is_none() {
                out.push(json!({"n": e.n, "id": e.id, "type": "unreadable"}));
            }
            continue;
        };
        if let Some(wanted) = &wanted {
            if e.id != *wanted && p.thread.as_ref() != Some(wanted) {
                continue;
            }
        }
        if let Some(needle) = &needle {
            let has = |s: &str| s.to_lowercase().contains(needle);
            if !has(&p.text) && !has(&p.from) {
                continue;
            }
        }
        let mut line = json!({"n": e.n, "id": e.id, "thread": p.thread});
        if p.thread.is_none() {
            line["replies"] = json!(replies.get(e.id.as_str()).copied().unwrap_or(0));
        }
        line["from"] = json!(p.from);
        line["at"] = json!(utc(p.ts));
        line["text"] = json!(p.text);
        out.push(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u64, id: &str, thread: Option<&str>, from: &str, text: &str) -> Entry {
        Entry {
            n,
            id: id.into(),
            post: Some(Post {
                from: from.into(),
                thread: thread.map(Into::into),
                ts: 0,
                text: text.into(),
            }),
        }
    }

    fn ids(lines: &[Value]) -> Vec<&str> {
        lines.iter().map(|l| l["id"].as_str().unwrap()).collect()
    }

    #[test]
    fn dates_are_right_across_leap_years_and_century_rules() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(951_868_800), "2000-03-01T00:00:00Z");
        assert_eq!(utc(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(utc(1_797_689_002), "2026-12-19T14:03:22Z");
        assert_eq!(utc(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(utc(4_107_542_400), "2100-03-01T00:00:00Z");
    }

    #[test]
    fn filters_pick_threads_new_posts_and_matching_text() {
        let mut board = vec![
            entry(1, "a", None, "wb-zebra", "OutOfMemoryError in the matcher, anyone?"),
            entry(2, "b", Some("a"), "wb-whale", "yes, raise the heap"),
            entry(3, "c", None, "wb-whale", "disk at 91%"),
            entry(5, "d", Some("a"), "wb-lynx", "same here last week"),
        ];
        board.push(Entry { n: 6, id: "e".into(), post: None });

        let all = render(&board, &Filter::default());
        assert_eq!(ids(&all), ["a", "b", "c", "d", "e"]);
        assert_eq!(all[0]["replies"], 2);
        assert_eq!(all[2]["replies"], 0);
        assert!(all[1].get("replies").is_none());
        assert_eq!(all[1]["thread"], "a");
        assert_eq!(all[4]["type"], "unreadable");
        assert_eq!(all[0]["at"], "1970-01-01T00:00:00Z");

        // New since post 2. The count of replies still covers the board.
        let new = render(&board, &Filter { after: Some(2), ..Default::default() });
        assert_eq!(ids(&new), ["c", "d", "e"]);

        // A thread, named by its first post or by any reply in it.
        for name in ["a", "b", "d"] {
            let t = render(&board, &Filter { thread: Some(name), ..Default::default() });
            assert_eq!(ids(&t), ["a", "b", "d"], "by {name}");
        }
        // It outlives its first post.
        let orphans = &board[1..];
        let t = render(orphans, &Filter { thread: Some("a"), ..Default::default() });
        assert_eq!(ids(&t), ["b", "d"]);

        // Search looks at text and author, in any case, and combines.
        let s = render(&board, &Filter { search: Some("outofmemory"), ..Default::default() });
        assert_eq!(ids(&s), ["a"]);
        let s = render(&board, &Filter { search: Some("WB-WHALE"), ..Default::default() });
        assert_eq!(ids(&s), ["b", "c"]);
        let s = render(
            &board,
            &Filter { search: Some("wb-whale"), thread: Some("a"), after: Some(1) },
        );
        assert_eq!(ids(&s), ["b"]);
    }
}
