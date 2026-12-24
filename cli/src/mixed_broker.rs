//! Parent trusted broker for native v6 mixed transaction.
use super::{fail, poll, wait_input, ChildGuard, PollFd, Result};
use std::{
    io::{Read, Write},
    os::unix::io::AsRawFd,
    process::{ChildStdin, ChildStdout},
    time::{Duration, Instant},
};
use xeo_compiler::{
    db::{LogicalType, Scalar},
    db_mixed_child::{self as wire, Phase, Status},
};
use xeo_postgres::{
    begin_read_insert, ApprovedReadInsert, MixedError as E, MixedFailure as F, Password,
    ReadInsertTransaction, RollbackCertainty as R, TypedValue,
};
enum ReceiveError {
    Eof,
    Invalid,
}
struct Pipes {
    input: Option<ChildStdin>,
    output: ChildStdout,
}
impl Pipes {
    fn new(child: &mut ChildGuard) -> Result<Self> {
        Ok(Self {
            input: Some(
                child
                    .0
                    .stdin
                    .take()
                    .ok_or_else(|| fail("missing staged child input"))?,
            ),
            output: child
                .0
                .stdout
                .take()
                .ok_or_else(|| fail("missing staged child output"))?,
        })
    }
    fn receive(
        &mut self,
        child: &mut ChildGuard,
        plan: &[u8; 32],
        phase: Phase,
    ) -> std::result::Result<u64, ReceiveError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut data = [0u8; wire::REQUEST_BYTES + 1];
        let mut n = 0;
        while n < wire::REQUEST_BYTES {
            wait_input(self.output.as_raw_fd(), deadline).map_err(|_| ReceiveError::Invalid)?;
            let k = self
                .output
                .read(&mut data[n..])
                .map_err(|_| ReceiveError::Invalid)?;
            if k == 0 {
                return Err(if n == 0 {
                    ReceiveError::Eof
                } else {
                    ReceiveError::Invalid
                });
            }
            n += k;
            if n > wire::REQUEST_BYTES {
                return Err(ReceiveError::Invalid);
            }
        }
        let word = wire::parse_request(plan, phase, &data[..n]).ok_or(ReceiveError::Invalid)?;
        if phase == Phase::Commit {
            // No COMMIT until exact final phase frame AND request EOF.
            wait_input(self.output.as_raw_fd(), deadline).map_err(|_| ReceiveError::Invalid)?;
            if self
                .output
                .read(&mut data[..1])
                .map_err(|_| ReceiveError::Invalid)?
                != 0
            {
                return Err(ReceiveError::Invalid);
            }
        } else {
            // A genuine child waits for its reply before emitting the next
            // frame. Reject queued bytes, early EOF, or other pipe state.
            let mut p = PollFd {
                fd: self.output.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            if unsafe { poll(&mut p, 1, 0) } != 0 {
                return Err(ReceiveError::Invalid);
            }
        }
        if child
            .0
            .try_wait()
            .map_err(|_| ReceiveError::Invalid)?
            .is_some()
        {
            return Err(ReceiveError::Invalid);
        }
        Ok(word)
    }
    fn send(
        &mut self,
        plan: &[u8; 32],
        phase: Phase,
        status: Status,
        word: u64,
        terminal: bool,
    ) -> Result<()> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| fail("missing staged child response pipe"))?;
        input
            .write_all(&wire::response(plan, phase, status, word))
            .map_err(|_| fail("staged child response pipe failed"))?;
        if terminal {
            self.input.take();
        }
        Ok(())
    }
    fn eof(&mut self) -> Result<()> {
        wait_input(
            self.output.as_raw_fd(),
            Instant::now() + Duration::from_secs(3),
        )?;
        let mut b = [0; 1];
        if self
            .output
            .read(&mut b)
            .map_err(|_| fail("staged child EOF failed"))?
            != 0
        {
            return Err(fail("extra staged child bytes"));
        }
        Ok(())
    }
}
fn wait_exit(child: &mut ChildGuard) -> Result<i32> {
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        if let Some(s) = child
            .0
            .try_wait()
            .map_err(|_| fail("staged child wait failed"))?
        {
            return s.code().ok_or_else(|| fail("staged child terminated"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(fail("staged child did not finish"))
}

fn lost(status: Status) -> i32 {
    eprintln!("error[DB-016]: database outcome: {}; native phase/receipt failed; do not retry automatically",status.description());
    89
}
fn terminal(
    p: &mut Pipes,
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    phase: Phase,
    status: Status,
) -> i32 {
    let r = (|| {
        p.send(fp, phase, status, 0, true)?;
        p.eof()?;
        let exit = wait_exit(child)?;
        if Some(exit) != status.exit_code() {
            return Err(fail("mixed native receipt mismatch"));
        }
        Ok(exit)
    })();
    let Ok(exit) = r else { return lost(status) };
    if status == Status::Committed {
        println!("Native mixed DB transaction confirmed committed (plan SHA-256 {hash}; affected rows [1]).")
    } else {
        eprintln!(
            "error[DB-016]: database outcome: {} (native status {exit}; no automatic retry)",
            status.description()
        )
    }
    exit
}
fn operation_status(e: E, stage: Phase) -> Status {
    eprintln!("error[DB-016]: {e}");
    match e {
        E::Connect(_) => Status::NoDispatch,
        E::Begin {
            cleanup_confirmed: true,
        } => Status::BeginFailed,
        E::CommitUnknown => Status::CommitUnknown,
        E::Operation {
            failure: F::SerializationFailure,
            rollback: R::Confirmed,
        } => Status::Serialization,
        E::Operation {
            failure: F::RequiredRowMissing,
            rollback: R::Confirmed,
        } => Status::Missing,
        E::Operation {
            rollback: R::Confirmed,
            ..
        }
        | E::RollbackOnly {
            rollback: R::Confirmed,
            ..
        }
        | E::Incomplete {
            rollback: R::Confirmed,
            ..
        } => {
            if stage == Phase::Lookup {
                Status::LookupFailed
            } else {
                Status::InsertFailed
            }
        }
        _ => Status::RollbackUnconfirmed,
    }
}
fn cleanup(tx: ReadInsertTransaction, trap: bool) -> i32 {
    if tx.rollback().is_ok() {
        if trap {
            eprintln!("error[DB-016]: native calculation arithmetic failure; rollback confirmed before any COMMIT (status 70; no automatic retry)");
            70
        } else {
            eprintln!("error[DB-016]: native phase/receipt failed; rollback confirmed before any COMMIT; do not retry automatically");
            89
        }
    } else {
        eprintln!("error[DB-016]: native phase/receipt failed; rollback unconfirmed; connection discarded; no COMMIT sent; do not retry automatically");
        89
    }
}
pub(super) fn run(
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    approved: &ApprovedReadInsert,
    password: &Password,
    lookup: &[TypedValue],
    mut literals: Vec<TypedValue>,
    projection: &LogicalType,
    target: &LogicalType,
) -> Result<i32> {
    let mut p = Pipes::new(child)?;
    if p.receive(child, fp, Phase::Begin).is_err() {
        return Err(fail(
            "invalid mixed begin request; no transaction dispatched",
        ));
    }
    let mut tx = match begin_read_insert(approved, password) {
        Ok(tx) => tx,
        Err(e) => {
            return Ok(terminal(
                &mut p,
                child,
                fp,
                hash,
                Phase::Begin,
                operation_status(e, Phase::Begin),
            ))
        }
    };
    if p.send(fp, Phase::Begin, Status::Ack, 0, false).is_err()
        || p.receive(child, fp, Phase::Lookup).is_err()
    {
        return Ok(cleanup(tx, false));
    }
    let v = match tx.lookup_required(lookup) {
        Ok(v) => v,
        Err(e) => {
            return Ok(terminal(
                &mut p,
                child,
                fp,
                hash,
                Phase::Lookup,
                operation_status(e, Phase::Lookup),
            ))
        }
    };
    let Scalar::Integer(input) = projection.scalar else {
        return Ok(cleanup(tx, false));
    };
    let Some(word) = super::word(v.value())
        .filter(|w| wire::integer_word(input, *w).is_some() && v.logical_type() == projection)
    else {
        return Ok(cleanup(tx, false));
    };
    if p.send(fp, Phase::Lookup, Status::Ack, word, false).is_err() {
        return Ok(cleanup(tx, false));
    }
    let w = match p.receive(child, fp, Phase::Insert) {
        Ok(w) => w,
        Err(ReceiveError::Eof) => {
            let trap = wait_exit(child).ok() == Some(70);
            return Ok(cleanup(tx, trap));
        }
        Err(ReceiveError::Invalid) => return Ok(cleanup(tx, false)),
    };
    let Scalar::Integer(output) = target.scalar else {
        return Ok(cleanup(tx, false));
    };
    let Some(n) = wire::integer_word(output, w) else {
        return Ok(cleanup(tx, false));
    };
    let Ok(v) = super::value(target, n) else {
        return Ok(cleanup(tx, false));
    };
    literals.push(v);
    if let Err(e) = tx.insert_next(&literals) {
        return Ok(terminal(
            &mut p,
            child,
            fp,
            hash,
            Phase::Insert,
            operation_status(e, Phase::Insert),
        ));
    }
    if p.send(fp, Phase::Insert, Status::Ack, 0, false).is_err()
        || p.receive(child, fp, Phase::Commit).is_err()
    {
        return Ok(cleanup(tx, false));
    }
    let status = match tx.commit() {
        Ok(_) => Status::Committed,
        Err(e) => operation_status(e, Phase::Commit),
    };
    Ok(terminal(&mut p, child, fp, hash, Phase::Commit, status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    fn standin(bytes: &[u8], close: bool) -> ChildGuard {
        let literal = bytes
            .iter()
            .map(|b| format!("\\{:03o}", b))
            .collect::<String>();
        let script = format!(
            "printf '{literal}'; {} exec sleep 5",
            if close { "exec 1>&-;" } else { "" }
        );
        let child = ChildGuard(
            Command::new("sh")
                .args(["-c", &script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        // When simulating premature EOF, establish that the peer really
        // closed its writing end before testing the protocol. Otherwise
        // the receiver may legitimately observe the complete frame before
        // the shell executes close, and the negative test is a race.
        if close {
            let fd = child.0.stdout.as_ref().unwrap().as_raw_fd();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let mut p = PollFd {
                    fd,
                    events: 1,
                    revents: 0,
                };
                assert!(unsafe { poll(&mut p, 1, 0) } >= 0);
                if p.revents & 0x10 != 0 {
                    // POLLHUP
                    break;
                }
                assert!(Instant::now() < deadline, "test peer did not close stdout");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        child
    }
    #[test]
    fn mixed_phase_gate_rejects_noncanonical_and_premature_frames() {
        let fp = [3; 32];
        for (phase, word, close) in [
            (Phase::Begin, 0, false),
            (Phase::Lookup, 0, false),
            (Phase::Insert, u64::MAX, false),
            (Phase::Commit, 0, true),
        ] {
            let mut c = standin(&wire::request(&fp, phase, word), close);
            let mut p = Pipes::new(&mut c).unwrap();
            assert_eq!(p.receive(&mut c, &fp, phase).ok(), Some(word));
        }
        let mut extra = wire::request(&fp, Phase::Commit, 0).to_vec();
        extra.push(1);
        for (data, phase, close) in [
            (
                wire::request(&fp, Phase::Begin, 1).to_vec(),
                Phase::Begin,
                false,
            ),
            (
                wire::request(&fp, Phase::Lookup, 0).to_vec(),
                Phase::Begin,
                false,
            ),
            (
                wire::request(&[0; 32], Phase::Begin, 0).to_vec(),
                Phase::Begin,
                false,
            ),
            (
                wire::request(&fp, Phase::Insert, 5).to_vec(),
                Phase::Insert,
                true,
            ),
            (
                wire::request(&fp, Phase::Commit, 0).to_vec(),
                Phase::Commit,
                false,
            ),
            (extra, Phase::Commit, true),
            (vec![0; 5], Phase::Begin, true),
        ] {
            let mut c = standin(&data, close);
            let mut p = Pipes::new(&mut c).unwrap();
            assert!(p.receive(&mut c, &fp, phase).is_err());
        }
    }
    #[test]
    fn mixed_outcomes_distinguish_serialization_and_uncertainty() {
        assert_eq!(
            operation_status(
                E::Operation {
                    failure: F::SerializationFailure,
                    rollback: R::Confirmed
                },
                Phase::Insert
            ),
            Status::Serialization
        );
        assert_eq!(
            operation_status(
                E::Operation {
                    failure: F::SerializationFailure,
                    rollback: R::Unconfirmed
                },
                Phase::Insert
            ),
            Status::RollbackUnconfirmed
        );
        assert_eq!(
            operation_status(
                E::Operation {
                    failure: F::RequiredRowMissing,
                    rollback: R::Confirmed
                },
                Phase::Lookup
            ),
            Status::Missing
        );
        assert_eq!(
            operation_status(E::CommitUnknown, Phase::Commit),
            Status::CommitUnknown
        );
    }
}
