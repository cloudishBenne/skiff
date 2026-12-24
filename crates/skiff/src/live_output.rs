//! Dedicated live output sink for streaming stdout and stderr without per-chunk Tokio
//! `spawn_blocking` dispatches or `O_NONBLOCK` mutations on inherited terminal descriptors.

use crate::ssh::ShutdownSignal;
use std::io::{self, Write};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};

/// Bounded chunk queue depth applying backpressure to SSH/mux readers on slow terminals.
pub(crate) const LIVE_SINK_CAPACITY: usize = 64;

/// Target stream for a live output chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutputStream {
    Stdout,
    Stderr,
}

struct OutputChunk {
    stream: OutputStream,
    data: Vec<u8>,
}

/// Asynchronous handle to a dedicated `std::thread` that drains queued stdout/stderr chunks
/// directly to locked writers and flushes once per drained burst.
pub(crate) struct LiveOutputSink {
    tx: Option<mpsc::Sender<OutputChunk>>,
    done_rx: Option<oneshot::Receiver<io::Result<()>>>,
    thread: Option<JoinHandle<()>>,
}

impl LiveOutputSink {
    /// Spawns a dedicated writer thread bound to locked process `stdout` and `stderr`.
    pub(crate) fn spawn_stdio() -> Result<Self, String> {
        Self::spawn_with_factory(
            || (io::stdout().lock(), io::stderr().lock()),
            LIVE_SINK_CAPACITY,
        )
    }

    /// Spawns a dedicated writer thread bound to custom writers (for deterministic tests).
    #[cfg(test)]
    pub(crate) fn spawn_with_writers<WOut, WErr>(
        stdout: WOut,
        stderr: WErr,
        capacity: usize,
    ) -> Result<Self, String>
    where
        WOut: Write + Send + 'static,
        WErr: Write + Send + 'static,
    {
        Self::spawn_with_factory(move || (stdout, stderr), capacity)
    }

    fn spawn_with_factory<F, WOut, WErr>(factory: F, capacity: usize) -> Result<Self, String>
    where
        F: FnOnce() -> (WOut, WErr) + Send + 'static,
        WOut: Write,
        WErr: Write,
    {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let (done_tx, done_rx) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("skiff-live-out".to_owned())
            .spawn(move || {
                let (stdout, stderr) = factory();
                let res = run_writer_loop(rx, stdout, stderr);
                let _ = done_tx.send(res);
            })
            .map_err(|err| format!("failed to spawn live output thread: {err}"))?;
        Ok(Self {
            tx: Some(tx),
            done_rx: Some(done_rx),
            thread: Some(thread),
        })
    }

    /// Enqueues a chunk for live output, applying backpressure when full while remaining
    /// responsive to `signal` and propagating early writer errors (such as `BrokenPipe`).
    pub(crate) async fn write(
        &mut self,
        stream: OutputStream,
        data: Vec<u8>,
        signal: &ShutdownSignal,
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let Some(tx) = self.tx.as_ref() else {
            return Err("live output sink already closed".to_owned());
        };
        let chunk = match tx.try_send(OutputChunk { stream, data }) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Closed(_)) => return self.finish().await,
            Err(TrySendError::Full(chunk)) => chunk,
        };

        let mut tick = tokio::time::interval(Duration::from_millis(25));
        let closed = loop {
            if signal.exit_code().is_some() {
                return Ok(());
            }
            tokio::select! {
                permit = tx.reserve() => {
                    match permit {
                        Ok(permit) => {
                            permit.send(chunk);
                            return Ok(());
                        }
                        Err(_) => break true,
                    }
                }
                _ = tick.tick() => {}
            }
        };
        if closed {
            return self.finish().await;
        }
        Ok(())
    }

    /// Closes the input queue, waits for all buffered chunks to flush, joins the writer thread,
    /// and returns any write or flush error.
    pub(crate) async fn finish(&mut self) -> Result<(), String> {
        self.tx.take();
        let res = if let Some(rx) = self.done_rx.take() {
            match rx.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(err.to_string()),
                Err(_) => Err("live output writer thread terminated unexpectedly".to_owned()),
            }
        } else {
            Ok(())
        };
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        res
    }
}

impl Drop for LiveOutputSink {
    fn drop(&mut self) {
        self.tx.take();
    }
}

fn write_chunk<WOut: Write, WErr: Write>(
    chunk: &OutputChunk,
    stdout: &mut WOut,
    stderr: &mut WErr,
    dirty_stdout: &mut bool,
    dirty_stderr: &mut bool,
) -> io::Result<()> {
    match chunk.stream {
        OutputStream::Stdout => {
            if *dirty_stderr {
                stderr.flush()?;
                *dirty_stderr = false;
            }
            stdout.write_all(&chunk.data)?;
            *dirty_stdout = true;
        }
        OutputStream::Stderr => {
            if *dirty_stdout {
                stdout.flush()?;
                *dirty_stdout = false;
            }
            stderr.write_all(&chunk.data)?;
            *dirty_stderr = true;
        }
    }
    Ok(())
}

fn run_writer_loop<WOut: Write, WErr: Write>(
    mut rx: mpsc::Receiver<OutputChunk>,
    mut stdout: WOut,
    mut stderr: WErr,
) -> io::Result<()> {
    while let Some(first) = rx.blocking_recv() {
        let mut dirty_stdout = false;
        let mut dirty_stderr = false;
        write_chunk(
            &first,
            &mut stdout,
            &mut stderr,
            &mut dirty_stdout,
            &mut dirty_stderr,
        )?;
        while let Ok(next) = rx.try_recv() {
            write_chunk(
                &next,
                &mut stdout,
                &mut stderr,
                &mut dirty_stdout,
                &mut dirty_stderr,
            )?;
        }
        if dirty_stdout {
            stdout.flush()?;
        }
        if dirty_stderr {
            stderr.flush()?;
        }
    }
    stdout.flush()?;
    stderr.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LIVE_SINK_CAPACITY, LiveOutputSink, OutputStream};
    use crate::ssh::ShutdownSignal;
    use std::fmt::Write as _;
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Clone, Default)]
    struct RecordingWriter {
        buf: Arc<Mutex<Vec<u8>>>,
        flushes: Arc<AtomicUsize>,
    }

    impl Write for RecordingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf
                .lock()
                .expect("writer lock")
                .extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn preserves_ordering_per_stream_and_flushes_all_bytes_before_exit() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let out = RecordingWriter::default();
            let err = RecordingWriter::default();
            let mut sink =
                LiveOutputSink::spawn_with_writers(out.clone(), err.clone(), LIVE_SINK_CAPACITY)
                    .expect("spawn sink");
            let signal = ShutdownSignal::new();

            for i in 0..32_u32 {
                sink.write(
                    OutputStream::Stdout,
                    format!("out-{i}\n").into_bytes(),
                    &signal,
                )
                .await
                .expect("write stdout");
                sink.write(
                    OutputStream::Stderr,
                    format!("err-{i}\n").into_bytes(),
                    &signal,
                )
                .await
                .expect("write stderr");
            }
            sink.finish().await.expect("finish sink");

            let mut expected_out = String::new();
            let mut expected_err = String::new();
            for i in 0..32_u32 {
                let _ = writeln!(expected_out, "out-{i}");
                let _ = writeln!(expected_err, "err-{i}");
            }
            assert_eq!(*out.buf.lock().expect("out lock"), expected_out.as_bytes());
            assert_eq!(*err.buf.lock().expect("err lock"), expected_err.as_bytes());
            assert!(out.flushes.load(Ordering::SeqCst) >= 1);
            assert!(err.flushes.load(Ordering::SeqCst) >= 1);
        });
    }

    #[test]
    fn propagates_broken_pipe_without_hanging_on_shutdown_signal() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let err_writer = RecordingWriter::default();
            let mut sink = LiveOutputSink::spawn_with_writers(BrokenPipeWriter, err_writer, 4)
                .expect("spawn sink");
            let signal = ShutdownSignal::new();
            signal.trigger_sigterm();

            let result = tokio::time::timeout(Duration::from_secs(2), async {
                sink.write(OutputStream::Stdout, b"hello".to_vec(), &signal)
                    .await?;
                sink.finish().await
            })
            .await
            .expect("must not hang on broken pipe with ShutdownSignal");

            let err = result.unwrap_err();
            assert!(
                err.to_ascii_lowercase().contains("broken pipe"),
                "expected broken pipe error, got: {err}"
            );
        });
    }
}
