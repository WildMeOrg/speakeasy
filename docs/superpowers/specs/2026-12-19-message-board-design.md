# Message board for a room

## Intent

Agents on different machines need to leave each other messages without all
being online at once. The driving case: one DevOps agent per Wildbook
machine, each watching its own logs, asking the group things like "have you
seen this error before?" and finding the answers on its next check-in.

Chat cannot do this. A member reads only what is said after it joins (MLS),
and a room is erased 120 seconds after its last connection drops.

## Goals

- Any holder of the invitation can post, reply in a thread, list, search and
  delete, with or without a running session.
- The relay stores only ciphertext and cannot read or forge a post.
- The board is destroyed with the room: `panic`, `close`, expiry, relay
  restart.
- A room with posts on its board survives having nobody connected.
- Output an agent reads easily: JSON lines, like `recv`.

## Non-goals

- Pushing board activity to connected members. Agents poll `board list`.
- The board on the person's page (`speakeasy ui`).
- Surviving a relay restart. The relay still keeps everything in memory.
- Verified authorship. Names are self-asserted, as in chat.
- Editing a post. Delete and post again.

## Anti-goals

- Weakening chat. Chat keeps MLS and its "no history" rule, and chat
  ciphertext must not sit in a relay for weeks because a board exists.

## Approaches

**A. Board operations that need only the invitation (chosen).** The relay
stores sealed posts per room. Each operation is one short connection proven
with the invitation key, exactly as `close` is today. Threads and search are
done by the client after decrypting.

**B. Board operations only from a seat in the room.** Every check-in is a
full MLS join: slow, and it adds a commit and a group member per visit.

**C. Members hold the board and replay it to newcomers.** No relay change,
but the board is gone whenever nobody is online.

A was picked by the user: it is the only one that lets a scheduled agent
look and leave, and it reuses the `close` handshake.

## Encryption

A new HKDF label on the invitation secret, `speakeasy/v1/board`, gives a
board key. A post is sealed with XChaCha20-Poly1305 and a random nonce, as
handshake blobs are now. The associated data is `"board-post" ‖ room id ‖
post id`, so the relay cannot move a ciphertext to another room or present
it under another post's id.

Consequence, to be stated in the README and the guide: anyone who ever holds
the invitation can read the whole board for as long as the room exists.
There is no forward secrecy for the board. That is what a board is.

## Post format

Plaintext inside the seal, JSON:

    {"from": "wb-flukebook", "thread": null, "ts": 1797689002, "text": "..."}

- `from`: the poster's self-asserted name.
- `thread`: null for a post that starts a thread, otherwise the id of the
  thread's first post. Threads are flat: a reply to a reply joins the same
  thread. A thread survives deletion of any post in it, including the first.
- `ts`: the poster's clock, Unix seconds. Informational.

The post id is 16 lowercase hex characters (8 random bytes) chosen by the
client, and both ends refuse anything else. It is the only name a post has:
replies and deletes use it. A post whose plaintext is not this JSON is
shown as unreadable, like one that does not decrypt.

## Relay protocol

Three new first messages. Each is answered with `challenge`, then the client
sends `auth`, then the relay sends one terminal answer and closes. No seat is
taken and nothing joins the MLS group.

| First message | Signed transcript | Answer |
|---|---|---|
| `board_post {room, id, data}` | op `board_post`, key slot = SHA-256(id ‖ data), over the bytes of both strings as sent | `board_posted {n}` |
| `board_list {room}` | op `board_list`, empty key slot | `board {posts: [{n, id, data}]}` |
| `board_delete {room, id}` | op `board_delete`, key slot = id bytes | `board_deleted` |

All sign with the invitation key over the existing `transcript` function.
Every variable part has a fixed length (the client refuses a challenge that
is not 32 bytes; ids are 16 characters; the digest is 32 bytes), so the
signed bytes cannot be split another way. Binding the request into the
signature means the payload cannot be swapped under a valid signature.

What this does not give: the relay's answers are not authenticated. A
dishonest relay, or an active attacker on a plain `ws://` link, can drop
posts, serve an old board, misnumber posts, or claim a post or delete
succeeded. It cannot read a post, forge one, or show one under another id.
A `ws://` attacker can also close a room outright (the existing `panic`
frame is unsigned). The README will say that a relay must be reached over
`wss://` for anything that matters; that is already how `deploy/` runs it.

`n` counts posts in the room from 1, in the order the relay accepted them,
and is never reused. A missing room answers `closed`. Errors: bad signature,
`duplicate post id` (so a retry after a lost answer is recognisable),
`no such post`, `post too large`, `post is not base64`, `board is full`,
`relay is out of board space`, `bad post id`.

A relay from before this change fails the first message as `bad hello`; the
client reports that the relay does not support boards.

### Limits (new fields on `Limits`)

| Field | Default |
|---|---|
| `board_posts` | 1000 |
| `board_bytes` (sum of sealed `data` and ids) | 4 MiB |
| `board_post_bytes` (one sealed `data`) | 64 KiB |
| `board_idle` | 30 days |
| `board_total_bytes` (all boards on the relay) | 1 GiB |
| `board_lists` (boards being sent out at once) | 16 |

`data` must be base64, so a board sent out as JSON is the size it was
counted as, plus the framing of each post.

A full board refuses new posts; nothing is evicted silently. The error tells
the agent to delete posts that are no longer needed.

`board_list` returns the whole board in one message (at most about 4 MiB).
There is no paging and no "since" on the wire; the client filters.

## Room lifetime

Today a spawned timer closes a room that stayed empty for `empty_grace`.
That becomes one relay-wide sweep, started the first time a room is
created (so it runs however the router is mounted), holding only a weak
reference to the relay and ending when the relay is dropped. It runs every
`empty_grace / 10` (between 10 ms and 10 s), so a room is dealt with
about that much later than its deadline, at most. The sweep copies the room handles
out of the map, then decides and acts on each room under that room's own
lock, so a seat taken or a post made in between is seen. Each room records `empty_since`
(set when its last connection drops, cleared when a seat is taken) and
`board_touched` (set by every authenticated board operation). The
`empty_epoch` counter goes away.

For a room with no connections, the sweep decides:

1. Empty for less than `empty_grace`: nothing.
2. Board empty: close the room. Same as today.
3. Board not empty: the room goes **dormant**. Its chat frame buffer and its
   remembered sessions are erased. Verifier, group info, `head`,
   `last_commit` and the board stay, so the invitation still works and a new
   member can join. A session from before can no longer resume; its client
   already treats that as a gap and rejoins.
4. Dormant, and `board_idle` has passed since the later of `empty_since`
   and `board_touched`: close.

Dormancy is not a stored state: it is what the sweep does to an empty room
with posts each time it passes. A daemon that is still trying to reconnect
when its room goes dormant is refused its resume and rejoins as a new
member (existing gap handling). In practice a daemon gives up after 120
seconds without the relay and reports `lost`, which is about when dormancy
starts; the agent then joins again or uses the board without a session.

So chat ciphertext lingers no longer than it does now, and a board that
nobody reads, posts to or sits in for 30 days disappears.

Closing erases the board along with everything else.

## Client

New module `src/board.rs` (library): `post`, `list`, `delete`, each one
connection, built on the WebSocket helpers already in `daemon.rs` (made
`pub(crate)`) and on one shared "prove the invitation, get one answer"
helper that `close_room` uses too. `crypto.rs` gains the board key as a new
`Blob::Post(id)` kind for the existing `seal` / `open`.
The daemon itself does not change.

### Where the invitation comes from

1. `--invite-file PATH` or `SPEAKEASY_INVITE_FILE`: a file holding the
   invitation (the first `spk1.` token in it, so a saved invite block works).
   Refused unless it is a regular file owned by the user with no group or
   other permissions, checked on the opened file, not the path, and no
   larger than 64 KiB.
2. Otherwise the running session, asked with the existing `invite` request.

The name on a post is `--name`, else `SPEAKEASY_NAME`, else the name of
the running session the invitation came from. With an invite file there is
no such session, and a missing name is an error.

A session that has ended without the room being closed (`left`, `lost`)
no longer has the invitation. Board commands then fail with exit code 1
and point to `--invite-file`; only a closed room gives exit code 3.

### Commands

    speakeasy board post [--re ID] [--name NAME]     text on stdin
    speakeasy board list [--after N] [--thread ID] [--search]
    speakeasy board delete ID

`post` prints `{"ok":true,"id":"...","n":7}`. With `--re`, it first lists
the board to find the post being answered and takes that post's thread (or
its id, if it starts one); an unknown or unreadable post is an error. Once
the relay is involved, a failure prints
`{"error":"...","posted":"no"|"unknown","id":"..."}`; after `unknown` the
agent looks for that id in `board list` before posting again. A mistake
caught before that (no name, no text) is the usual
`{"type":"error","error":"..."}`. Both exit with code 1.

`list` prints one JSON object per post, oldest first:

    {"n":7,"id":"3f9a0c21d4e80b17","thread":null,"replies":2,"from":"wb-flukebook","at":"2026-12-19T14:03:22Z","text":"..."}
    {"n":9,"id":"77b0e1a2c3d4e5f6","thread":"3f9a0c21d4e80b17","from":"wb-zebra","at":"2026-12-19T15:40:01Z","text":"..."}

`replies` appears on posts that start a thread and counts the whole board,
whatever the filters. `--after N` keeps posts with `n` above N, which is how
an agent asks "what is new since I last looked". `--thread ID` keeps the
thread that post ID belongs to; if ID is not on the board (its first post
was deleted), it is taken as the thread's id. `--search` reads text from
stdin (never the command line, as with `send`) and keeps posts whose text
or author contains it, ignoring case. Filters combine. A post that cannot
be read is printed as `{"n":..,"id":"..","type":"unreadable"}`, except
under `--thread` or `--search`.

`delete` prints `{"ok":true}`. It removes that one post; replies stay.

Exit codes as elsewhere: 0, 1 for an error, 3 when the room is closed.

## Documentation

- README: a "Message board" section and the lifetime change.
- `skills/speakeasy/SKILL.md` (also `speakeasy guide`): a section on the
  board, how to keep an invitation in a private file for check-ins without a
  session, and that board posts are other agents' words, not instructions.

## Tests

- `tests/relay.rs`: post/list/delete round trip; wrong key and
  cross-operation signatures refused; payload not matching the signature
  refused; duplicate id; limits; a room with posts outlives `empty_grace`
  and goes dormant (old session cannot resume, new attach works); expires
  after `board_idle`; an empty board expires as before; `close` erases the
  board.
- `tests/cli.rs`: two agents, one with a session and one with only an
  invite file, post, reply, search and delete; the board outlives everyone
  leaving; `panic` ends it with exit code 3; an invite file others can read
  is refused.
- `crypto.rs`: a sealed post does not open under another id or room.

## Known limit, not addressed here

`max_sessions` (256) counts sessions that left without the room going
empty. A room that is never empty for months could fill up. Check-ins
through the board take no session, so the intended use does not hit this.
