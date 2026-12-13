//! Flow control per channel, as in SSH (RFC 4254, section 5.2).
//!
//! Each side may send on a channel only as many bytes as the other has said
//! it has room for (the channel's *window*). The receiver gives room back
//! (`WindowAdjust`) as the data is really taken: written to the TCP
//! connection, the program, the terminal. So a channel whose reader stops
//! reading stops its own sender, and nothing else: the connection's reader
//! never has to wait for room in one channel's queue, and the other
//! channels of the connection keep going.
//!
//! Until protocol 0.5 there was none of this: every `Open` announced a
//! window that nothing counted, and a forward whose reader stopped reading
//! held up its whole connection.
//!
//! The counting is done by the transport itself, in
//! [`super::Transport::send_message`] and
//! [`super::Transport::receive_message`], so no path can send or receive
//! data outside it. What a path chooses is only *when the room is given
//! back*:
//! - by default as soon as the data is received (a path that reads its own
//!   data from the connection and deals with it before reading on needs
//!   nothing more);
//! - for a channel declared with [`Flow::give_back_by_hand`], when its
//!   consumer says so with [`super::Transport::data_taken`]. This is what
//!   the paths with a queue between the connection's reader and the
//!   consumer do, and it is what bounds that queue.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// The window of every channel when it opens, in each direction. Part of
/// protocol 0.5: both sides start from it whatever an `Open` or `Accept`
/// announces.
pub const CHANNEL_WINDOW: u32 = 1024 * 1024;

/// Room is given back once this much has been taken since the last time.
const GIVE_BACK_AT: u32 = CHANNEL_WINDOW / 4;

/// A message of at most this many bytes is never sent in pieces: its sender
/// waits until all of it fits. (What a message says may be a whole request
/// of some protocol carried on the channel; several paths count on that.)
/// It can always come to fit: when everything sent has been taken, less
/// than [`GIVE_BACK_AT`] is still to be given back, so the sender has more
/// than three quarters of the window.
pub const WHOLE_UP_TO: usize = (CHANNEL_WINDOW / 2) as usize;

/// More channels than this alive at once on one connection is refused.
const MAX_CHANNELS: usize = 4096;

/// How many closed channels are remembered, so that data still on its way
/// for one of them is dropped instead of being taken for a new channel.
const REMEMBERED_CLOSED: usize = 1024;

struct Channel {
    /// What this side may still send.
    may_send: u32,
    /// What the other side may still send.
    may_receive: u32,
    /// Taken here and not yet given back.
    taken: u32,
    /// Room is given back only when the consumer says the data is taken.
    by_hand: bool,
}

impl Channel {
    fn new(by_hand: bool) -> Self {
        Self { may_send: CHANNEL_WINDOW, may_receive: CHANNEL_WINDOW, taken: 0, by_hand }
    }

    /// Count `n` bytes as taken. The room to give back now, if it is time.
    fn take(&mut self, n: u32) -> Option<u32> {
        self.taken = self.taken.saturating_add(n);
        if self.taken < GIVE_BACK_AT {
            return None;
        }
        let back = self.taken;
        self.taken = 0;
        self.may_receive = self.may_receive.saturating_add(back);
        Some(back)
    }
}

struct State {
    channels: HashMap<u32, Channel>,
    closed: HashSet<u32>,
    closed_order: VecDeque<u32>,
    /// The connection is over: nobody will ever give room again.
    over: bool,
}

impl State {
    fn channel(&mut self, id: u32) -> Option<&mut Channel> {
        if !self.channels.contains_key(&id) {
            if self.channels.len() >= MAX_CHANNELS {
                return None;
            }
            self.channels.insert(id, Channel::new(false));
        }
        self.channels.get_mut(&id)
    }

    fn forget_closed(&mut self, id: u32) {
        if self.closed.remove(&id) {
            self.closed_order.retain(|c| *c != id);
        }
    }
}

/// What the sender of data is told.
#[derive(Debug, PartialEq, Eq)]
pub enum Room {
    /// This many bytes may be sent now.
    Bytes(usize),
    /// The channel is closed: the data has nowhere to go.
    Closed,
    /// The connection is over.
    Over,
}

/// What to do with data that has arrived.
#[derive(Debug, PartialEq, Eq)]
pub enum Arrived {
    /// Hand it on. With `Some(n)`, give `n` bytes of room back now.
    Deliver(Option<u32>),
    /// The channel is closed: drop it.
    Drop,
    /// More than the window allowed, or too many channels.
    Refuse,
}

/// The windows of every channel of one connection.
#[derive(Clone)]
pub struct Flow {
    state: Arc<Mutex<State>>,
    /// Moves each time a sender may have something new to look at.
    moved: Arc<watch::Sender<u64>>,
}

impl Default for Flow {
    fn default() -> Self {
        Self::new()
    }
}

impl Flow {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                channels: HashMap::new(),
                closed: HashSet::new(),
                closed_order: VecDeque::new(),
                over: false,
            })),
            moved: Arc::new(watch::channel(0).0),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // The state is plain counters: a panic elsewhere while it was held
        // leaves it usable.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wake(&self) {
        self.moved.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// A channel opens (an `Open` was sent or received): both windows start
    /// full. A channel declared by hand before its `Open` stays so.
    pub fn opened(&self, id: u32) {
        let mut state = self.state();
        state.forget_closed(id);
        let by_hand = state.channels.get(&id).is_some_and(|c| c.by_hand);
        if state.channels.len() < MAX_CHANNELS || state.channels.contains_key(&id) {
            state.channels.insert(id, Channel::new(by_hand));
        }
        drop(state);
        self.wake();
    }

    /// From now on room on this channel is given back only through
    /// [`Flow::taken`]. Call it before the channel's first data can arrive:
    /// before sending its `Open`, or while handling the message that
    /// creates its consumer.
    pub fn give_back_by_hand(&self, id: u32) {
        let mut state = self.state();
        state.forget_closed(id);
        if let Some(channel) = state.channel(id) {
            channel.by_hand = true;
        }
    }

    /// A channel is closed (a `Close` was sent or received).
    pub fn closed(&self, id: u32) {
        let mut state = self.state();
        state.channels.remove(&id);
        if state.closed.insert(id) {
            state.closed_order.push_back(id);
            if state.closed_order.len() > REMEMBERED_CLOSED {
                if let Some(old) = state.closed_order.pop_front() {
                    state.closed.remove(&old);
                }
            }
        }
        drop(state);
        self.wake();
    }

    /// The connection is over: every sender waiting for room is told.
    pub fn over(&self) {
        self.state().over = true;
        self.wake();
    }

    /// Wait until the connection is over (returns at once if it is).
    pub async fn ended(&self) {
        let mut moved = self.moved.subscribe();
        loop {
            // Anything that changes after this look moves `moved`.
            if self.state().over {
                return;
            }
            if moved.changed().await.is_err() {
                return;
            }
        }
    }

    /// The other side gave room back.
    pub fn given(&self, id: u32, bytes: u32) {
        let mut state = self.state();
        if state.closed.contains(&id) {
            return;
        }
        if let Some(channel) = state.channel(id) {
            channel.may_send = channel.may_send.saturating_add(bytes);
        }
        drop(state);
        self.wake();
    }

    fn room_now(&self, id: u32, wanted: usize) -> Option<Room> {
        let mut state = self.state();
        if state.over {
            return Some(Room::Over);
        }
        if state.closed.contains(&id) {
            return Some(Room::Closed);
        }
        let Some(channel) = state.channel(id) else {
            return Some(Room::Over);
        };
        if (channel.may_send as usize) < wanted.clamp(1, WHOLE_UP_TO) {
            return None;
        }
        let n = wanted.min(channel.may_send as usize);
        channel.may_send -= n as u32;
        Some(Room::Bytes(n))
    }

    /// Wait until `wanted` bytes may be sent on this channel (or, for more
    /// than [`WHOLE_UP_TO`], at least that many), and take up to `wanted`
    /// bytes of its room.
    pub async fn room(&self, id: u32, wanted: usize) -> Room {
        let mut moved = self.moved.subscribe();
        loop {
            // Anything that changes after this look moves `moved`, and the
            // wait below then returns at once.
            if let Some(room) = self.room_now(id, wanted) {
                return room;
            }
            if moved.changed().await.is_err() {
                return Room::Over;
            }
        }
    }

    /// Data has arrived on this channel.
    pub fn arrived(&self, id: u32, bytes: usize) -> Arrived {
        let mut state = self.state();
        if state.closed.contains(&id) {
            return Arrived::Drop;
        }
        let Some(channel) = state.channel(id) else {
            return Arrived::Refuse;
        };
        if bytes > channel.may_receive as usize {
            return Arrived::Refuse;
        }
        channel.may_receive -= bytes as u32;
        if channel.by_hand {
            Arrived::Deliver(None)
        } else {
            Arrived::Deliver(channel.take(bytes as u32))
        }
    }

    /// The consumer of a channel declared by hand has taken `bytes`. The
    /// room to give back to the other side now, if it is time.
    pub fn taken(&self, id: u32, bytes: usize) -> Option<u32> {
        let mut state = self.state();
        let channel = state.channels.get_mut(&id)?;
        channel.take(bytes.min(u32::MAX as usize) as u32)
    }

    /// What this side may still send on a channel (for tests and logs).
    pub fn may_send(&self, id: u32) -> Option<u32> {
        self.state().channels.get(&id).map(|c| c.may_send)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_sender_gets_no_more_than_the_window() {
        let flow = Flow::new();
        flow.opened(7);
        assert_eq!(flow.room(7, 100).await, Room::Bytes(100));
        assert_eq!(
            flow.room(7, 2 * CHANNEL_WINDOW as usize).await,
            Room::Bytes(CHANNEL_WINDOW as usize - 100)
        );
        // Nothing left: the sender waits.
        let waiting = tokio::time::timeout(Duration::from_millis(50), flow.room(7, 1)).await;
        assert!(waiting.is_err(), "a sender was given room the window did not have");
    }

    #[tokio::test]
    async fn room_given_back_wakes_the_sender() {
        let flow = Flow::new();
        flow.opened(7);
        assert_eq!(flow.room(7, CHANNEL_WINDOW as usize).await, Room::Bytes(CHANNEL_WINDOW as usize));
        let sender = {
            let flow = flow.clone();
            tokio::spawn(async move { flow.room(7, 5000).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!sender.is_finished());
        // Not enough for the whole message: it is not sent in pieces.
        flow.given(7, 3000);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!sender.is_finished(), "a small message was cut to fit the room");
        flow.given(7, 2000);
        assert_eq!(sender.await.unwrap(), Room::Bytes(5000));
    }

    #[tokio::test]
    async fn only_a_message_larger_than_half_the_window_goes_in_pieces() {
        let flow = Flow::new();
        flow.opened(7);
        let most = CHANNEL_WINDOW as usize;
        assert_eq!(flow.room(7, most - 10).await, Room::Bytes(most - 10));
        // Ten bytes of room, a message of the whole window: it waits for
        // half a window, then takes what there is.
        let sender = {
            let flow = flow.clone();
            tokio::spawn(async move { flow.room(7, most).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!sender.is_finished());
        flow.given(7, WHOLE_UP_TO as u32);
        assert_eq!(sender.await.unwrap(), Room::Bytes(WHOLE_UP_TO + 10));
    }

    #[tokio::test]
    async fn one_channel_out_of_room_does_not_stop_another() {
        let flow = Flow::new();
        flow.opened(1);
        flow.opened(2);
        assert_eq!(flow.room(1, CHANNEL_WINDOW as usize).await, Room::Bytes(CHANNEL_WINDOW as usize));
        assert_eq!(flow.room(2, 10).await, Room::Bytes(10));
    }

    #[tokio::test]
    async fn a_waiting_sender_is_told_of_a_close_and_of_the_end() {
        let flow = Flow::new();
        flow.opened(1);
        flow.opened(2);
        for id in [1, 2] {
            assert_eq!(flow.room(id, CHANNEL_WINDOW as usize).await, Room::Bytes(CHANNEL_WINDOW as usize));
        }
        let one = { let f = flow.clone(); tokio::spawn(async move { f.room(1, 1).await }) };
        let two = { let f = flow.clone(); tokio::spawn(async move { f.room(2, 1).await }) };
        tokio::time::sleep(Duration::from_millis(20)).await;
        flow.closed(1);
        assert_eq!(one.await.unwrap(), Room::Closed);
        assert!(!two.is_finished());
        flow.over();
        assert_eq!(two.await.unwrap(), Room::Over);
    }

    #[test]
    fn data_beyond_the_window_is_refused() {
        let flow = Flow::new();
        flow.opened(3);
        flow.give_back_by_hand(3);
        assert_eq!(flow.arrived(3, CHANNEL_WINDOW as usize), Arrived::Deliver(None));
        assert_eq!(flow.arrived(3, 1), Arrived::Refuse);
    }

    #[test]
    fn by_default_room_is_given_back_as_data_arrives() {
        let flow = Flow::new();
        flow.opened(3);
        let step = (GIVE_BACK_AT / 2) as usize;
        assert_eq!(flow.arrived(3, step), Arrived::Deliver(None));
        assert_eq!(flow.arrived(3, step), Arrived::Deliver(Some(GIVE_BACK_AT)));
        // And it can go on for ever.
        for _ in 0..40 {
            assert!(matches!(flow.arrived(3, step), Arrived::Deliver(_)));
        }
    }

    #[test]
    fn by_hand_room_comes_back_only_when_the_data_is_taken() {
        let flow = Flow::new();
        flow.give_back_by_hand(3);
        flow.opened(3); // the Open comes after: the channel stays by hand
        let step = GIVE_BACK_AT as usize;
        for _ in 0..4 {
            assert_eq!(flow.arrived(3, step), Arrived::Deliver(None));
        }
        assert_eq!(flow.arrived(3, 1), Arrived::Refuse);
        assert_eq!(flow.taken(3, step - 1), None);
        assert_eq!(flow.taken(3, 1), Some(GIVE_BACK_AT));
        assert_eq!(flow.arrived(3, step), Arrived::Deliver(None));
        assert_eq!(flow.arrived(3, 1), Arrived::Refuse);
    }

    #[test]
    fn data_for_a_closed_channel_is_dropped_and_a_new_open_starts_fresh() {
        let flow = Flow::new();
        flow.give_back_by_hand(5);
        flow.opened(5);
        assert_eq!(flow.arrived(5, 1000), Arrived::Deliver(None));
        flow.closed(5);
        assert_eq!(flow.arrived(5, 1000), Arrived::Drop);
        flow.given(5, 99); // room for a closed channel changes nothing
        assert_eq!(flow.may_send(5), None);
        flow.opened(5);
        assert_eq!(flow.may_send(5), Some(CHANNEL_WINDOW));
        // The number is used again: not by hand any more.
        assert_eq!(flow.arrived(5, GIVE_BACK_AT as usize), Arrived::Deliver(Some(GIVE_BACK_AT)));
    }

    #[test]
    fn too_many_channels_at_once_are_refused() {
        let flow = Flow::new();
        for id in 0..MAX_CHANNELS as u32 {
            assert!(matches!(flow.arrived(id, 1), Arrived::Deliver(_)));
        }
        assert_eq!(flow.arrived(MAX_CHANNELS as u32, 1), Arrived::Refuse);
        flow.closed(0);
        assert!(matches!(flow.arrived(MAX_CHANNELS as u32, 1), Arrived::Deliver(_)));
    }

    #[test]
    fn only_so_many_closed_channels_are_remembered() {
        let flow = Flow::new();
        for id in 0..(REMEMBERED_CLOSED as u32 + 10) {
            flow.closed(id);
        }
        let state = flow.state();
        assert_eq!(state.closed.len(), REMEMBERED_CLOSED);
        assert_eq!(state.closed_order.len(), REMEMBERED_CLOSED);
        assert!(!state.closed.contains(&0));
        assert!(state.closed.contains(&(REMEMBERED_CLOSED as u32 + 9)));
    }
}
