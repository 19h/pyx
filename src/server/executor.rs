//! Runs the requests of one connection in the connection's own task.
//!
//! As separate tasks, they would compete for the connection's lock from several threads.

use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use parking_lot::Mutex;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A panic ends only the task it happens in.
fn task(future: impl Future + Send + 'static) -> Task {
    Box::pin(AssertUnwindSafe(future).catch_unwind().map(drop))
}

/// Tasks that run while [`Tasks::poll_run`] is polled
#[derive(Default)]
pub struct Tasks(FuturesUnordered<Task>);

impl Tasks {
    pub fn spawn(&mut self, future: impl Future + Send + 'static) {
        self.0.push(task(future));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Let all tasks proceed that can. Ready once none is left.
    pub fn poll_run(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        while let Some(()) = std::task::ready!(self.0.poll_next_unpin(cx)) {}
        Poll::Ready(())
    }
}

/// Executor for a `hyper` connection. Its tasks run as part of [`WithTasks`].
#[derive(Clone, Default)]
pub struct ConnectionExecutor(Arc<Mutex<Vec<Task>>>);

impl<F: Future + Send + 'static> hyper::rt::Executor<F> for ConnectionExecutor {
    fn execute(&self, future: F) {
        self.0.lock().push(task(future));
    }
}

/// A connection together with the tasks it starts
pub struct WithTasks<C> {
    pub connection: C,
    spawned: ConnectionExecutor,
    tasks: Tasks,
}

impl<C> WithTasks<C> {
    /// `executor` must be the one that `connection` uses.
    pub fn new(connection: C, executor: ConnectionExecutor) -> Self {
        Self { connection, spawned: executor, tasks: Tasks::default() }
    }
}

impl<C: Future + Unpin> Future for WithTasks<C> {
    type Output = C::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<C::Output> {
        let this = &mut *self;
        if let Poll::Ready(result) = this.connection.poll_unpin(cx) {
            return Poll::Ready(result);
        }
        this.tasks.0.extend(this.spawned.0.lock().drain(..));
        // Tasks wake the connection when they have something to send.
        let _ = this.tasks.poll_run(cx);
        Poll::Pending
    }
}
