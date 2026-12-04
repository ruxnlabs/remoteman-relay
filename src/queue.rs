//! Bounded drop-oldest packet queue for TLS/TCP relay peers.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

pub const DEFAULT_QUEUE_CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Enqueued,
    DroppedOldest,
    Closed,
}

#[derive(Debug)]
struct Inner {
    buf: VecDeque<Vec<u8>>,
    closed: bool,
    dropped: u64,
}

#[derive(Debug, Clone)]
pub struct DropOldestQueue {
    capacity: usize,
    inner: Arc<(Mutex<Inner>, Notify)>,
}

impl Default for DropOldestQueue {
    fn default() -> Self {
        Self::new(DEFAULT_QUEUE_CAPACITY)
    }
}

impl DropOldestQueue {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            inner: Arc::new((
                Mutex::new(Inner {
                    buf: VecDeque::with_capacity(cap),
                    closed: false,
                    dropped: 0,
                }),
                Notify::new(),
            )),
        }
    }

    pub fn push(&self, item: Vec<u8>) -> PushOutcome {
        let (lock, notify) = &*self.inner;
        let outcome = {
            let mut guard = lock.lock().unwrap();
            if guard.closed {
                return PushOutcome::Closed;
            }
            let outcome = if guard.buf.len() >= self.capacity {
                guard.buf.pop_front();
                guard.dropped += 1;
                PushOutcome::DroppedOldest
            } else {
                PushOutcome::Enqueued
            };
            guard.buf.push_back(item);
            outcome
        };
        notify.notify_one();
        outcome
    }

    pub async fn pop(&self) -> Option<Vec<u8>> {
        let (lock, notify) = &*self.inner;
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut guard = lock.lock().unwrap();
                if let Some(item) = guard.buf.pop_front() {
                    return Some(item);
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        let (lock, notify) = &*self.inner;
        lock.lock().unwrap().closed = true;
        notify.notify_waiters();
    }

    pub fn dropped(&self) -> u64 {
        self.inner.0.lock().unwrap().dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drops_oldest_and_preserves_fifo() {
        let q = DropOldestQueue::new(3);
        assert_eq!(q.push(vec![1]), PushOutcome::Enqueued);
        assert_eq!(q.push(vec![2]), PushOutcome::Enqueued);
        assert_eq!(q.push(vec![3]), PushOutcome::Enqueued);
        assert_eq!(q.push(vec![4]), PushOutcome::DroppedOldest);
        assert_eq!(q.push(vec![5]), PushOutcome::DroppedOldest);
        assert_eq!(q.dropped(), 2);

        assert_eq!(q.pop().await, Some(vec![3]));
        assert_eq!(q.pop().await, Some(vec![4]));
        assert_eq!(q.pop().await, Some(vec![5]));

        q.close();
        assert_eq!(q.pop().await, None);
        assert_eq!(q.push(vec![6]), PushOutcome::Closed);
    }
}
