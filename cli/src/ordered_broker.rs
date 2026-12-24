//! Trusted host for one checked native ordered transaction. No evaluator,
//! arbitrary SQL, or query-selection authority is exposed to the child.
use super::{fail, poll, wait_input, ChildGuard, PollFd, Result};
use std::{
    io::{Read, Write},
    os::unix::io::AsRawFd,
    process::{ChildStdin, ChildStdout},
    time::{Duration, Instant},
};
use xeo_compiler::{
    db::{OrderedApplication, OrderedArgument, OrderedKind, Scalar},
    db_ordered_child::{self as wire, Status},
};
use xeo_postgres::{
    begin_transaction_plan, ApprovedTransactionPlan, MixedFailure as F, OwnedTransactionPlan,
    Password, PlanError as E, RollbackCertainty as R, TypedValue,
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
        step: usize,
        dynamic: &[bool; wire::WORDS],
        terminal: bool,
    ) -> std::result::Result<[u64; wire::WORDS], ReceiveError> {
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
        let word =
            wire::parse_request(plan, step, &data[..n], dynamic).ok_or(ReceiveError::Invalid)?;
        if terminal {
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
        step: usize,
        status: Status,
        word: u64,
        terminal: bool,
    ) -> Result<()> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| fail("missing staged child response pipe"))?;
        input
            .write_all(&wire::response(plan, step, status, word))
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
    eprintln!("error[DB-017]: database outcome: {}; native phase/receipt failed; do not retry automatically",status.description());
    89
}
fn terminal(
    p: &mut Pipes,
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    step: usize,
    status: Status,
    counts: Option<(usize, usize)>,
) -> i32 {
    let result = (|| {
        p.send(fp, step, status, 0, true)?;
        p.eof()?;
        let exit = wait_exit(child)?;
        if Some(exit) != status.exit_code() {
            return Err(fail("ordered native receipt mismatch"));
        }
        Ok(exit)
    })();
    let Ok(exit) = result else {
        return lost(status);
    };
    if status == Status::Committed {
        let (lookups, inserts) = counts.expect("confirmed receipt");
        println!("Native ordered DB transaction confirmed committed (plan SHA-256 {hash}; lookups {lookups}; affected rows {inserts}).")
    } else {
        eprintln!(
            "error[DB-017]: database outcome: {} (native status {exit}; no automatic retry)",
            status.description()
        )
    }
    exit
}
fn operation_status(e: E, kind: Option<OrderedKind>) -> Status {
    eprintln!("error[DB-017]: {e}");
    match e {
        E::Connect(_) => Status::NoDispatch,
        E::Begin {
            cleanup_confirmed: true,
        } => Status::BeginFailed,
        E::CommitUnknown => Status::CommitUnknown,
        E::Operation {
            failure,
            rollback: R::Confirmed,
        } if failure.reason == F::SerializationFailure => Status::Serialization,
        E::Operation {
            failure,
            rollback: R::Confirmed,
        } if failure.reason == F::RequiredRowMissing => Status::Missing,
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
            if kind == Some(OrderedKind::Lookup) {
                Status::LookupFailed
            } else {
                Status::InsertFailed
            }
        }
        _ => Status::RollbackUnconfirmed,
    }
}
fn cleanup(tx: OwnedTransactionPlan, trap: bool) -> i32 {
    if tx.rollback().is_ok() {
        if trap {
            eprintln!("error[DB-017]: native calculation arithmetic failure; rollback confirmed before any COMMIT (status 70; no automatic retry)");
            70
        } else {
            eprintln!("error[DB-017]: native phase/receipt failed; rollback confirmed before any COMMIT; do not retry automatically");
            89
        }
    } else {
        eprintln!("error[DB-017]: native phase/receipt failed; rollback unconfirmed; connection discarded; no COMMIT sent; do not retry automatically");
        89
    }
}
fn receive_or_cleanup(
    p: &mut Pipes,
    child: &mut ChildGuard,
    fp: &[u8; 32],
    step: usize,
    mask: &[bool; wire::WORDS],
    terminal: bool,
) -> std::result::Result<[u64; wire::WORDS], bool> {
    match p.receive(child, fp, step, mask, terminal) {
        Ok(w) => Ok(w),
        Err(ReceiveError::Eof) => Err(wait_exit(child).ok() == Some(70)),
        Err(ReceiveError::Invalid) => Err(false),
    }
}
pub(super) fn run(
    child: &mut ChildGuard,
    fp: &[u8; 32],
    hash: &str,
    approved: &ApprovedTransactionPlan,
    password: &Password,
    app: &OrderedApplication,
    static_args: Vec<Vec<Option<TypedValue>>>,
) -> Result<i32> {
    let mut p = Pipes::new(child)?;
    if p.receive(child, fp, 0, &[false; wire::WORDS], false)
        .is_err()
    {
        return Err(fail(
            "invalid ordered begin request; no transaction dispatched",
        ));
    }
    let mut tx = match begin_transaction_plan(approved, password) {
        Ok(t) => t,
        Err(e) => {
            return Ok(terminal(
                &mut p,
                child,
                fp,
                hash,
                0,
                operation_status(e, None),
                None,
            ))
        }
    };
    if p.send(fp, 0, Status::Ack, 0, false).is_err() {
        return Ok(cleanup(tx, false));
    }
    for (i, (step, statics)) in app.steps().iter().zip(static_args).enumerate() {
        let number = i + 1;
        let mut mask = [false; wire::WORDS];
        for (j, arg) in step.arguments().iter().enumerate() {
            mask[j] = matches!(arg, OrderedArgument::Slot(_))
        }
        let words = match receive_or_cleanup(&mut p, child, fp, number, &mask, false) {
            Ok(w) => w,
            Err(trap) => return Ok(cleanup(tx, trap)),
        };
        let mut args = Vec::with_capacity(step.parameters().len());
        for (j, (param, literal)) in step.parameters().iter().zip(statics).enumerate() {
            if let Some(v) = literal {
                args.push(v)
            } else {
                let Scalar::Integer(ty) = param.ty.scalar else {
                    return Ok(cleanup(tx, false));
                };
                let Some(value) = wire::integer_word(ty, words[j]) else {
                    return Ok(cleanup(tx, false));
                };
                let Ok(value) = super::value(&param.ty, value) else {
                    return Ok(cleanup(tx, false));
                };
                args.push(value)
            }
        }
        let payload = match step.kind() {
            OrderedKind::Lookup => match tx.lookup_next(&args) {
                Ok(v) => {
                    let ty = &app.slots()[step.result_slot().unwrap()];
                    let Scalar::Integer(integer) = ty.scalar else {
                        return Ok(cleanup(tx, false));
                    };
                    let Some(word) = super::word(v.value()).filter(|w| {
                        wire::integer_word(integer, *w).is_some() && v.logical_type() == ty
                    }) else {
                        return Ok(cleanup(tx, false));
                    };
                    word
                }
                Err(e) => {
                    return Ok(terminal(
                        &mut p,
                        child,
                        fp,
                        hash,
                        number,
                        operation_status(e, Some(step.kind())),
                        None,
                    ))
                }
            },
            OrderedKind::Insert => match tx.insert_next(&args) {
                Ok(()) => 0,
                Err(e) => {
                    return Ok(terminal(
                        &mut p,
                        child,
                        fp,
                        hash,
                        number,
                        operation_status(e, Some(step.kind())),
                        None,
                    ))
                }
            },
        };
        if p.send(fp, number, Status::Ack, payload, false).is_err() {
            return Ok(cleanup(tx, false));
        }
    }
    let end = app.steps().len() + 1;
    if let Err(trap) = receive_or_cleanup(&mut p, child, fp, end, &[false; wire::WORDS], true) {
        return Ok(cleanup(tx, trap));
    }
    let (status, counts) = match tx.commit() {
        Ok(r) => (Status::Committed, Some((r.lookups(), r.affected_rows()))),
        Err(e) => (operation_status(e, None), None),
    };
    Ok(terminal(&mut p, child, fp, hash, end, status, counts))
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
    fn ordered_request_masks_exact_indices_and_commit_eof() {
        let fp = [8; 32];
        let zero = [0; wire::WORDS];
        let none = [false; wire::WORDS];
        let mut mask = none;
        mask[0] = true;
        mask[15] = true;
        let mut words = zero;
        words[0] = 7;
        words[15] = u64::MAX;
        for (step, w, m, terminal) in [
            (0, zero, none, false),
            (4, words, mask, false),
            (17, zero, none, true),
        ] {
            let mut c = standin(&wire::request(&fp, step, w), terminal);
            let mut p = Pipes::new(&mut c).unwrap();
            assert_eq!(p.receive(&mut c, &fp, step, &m, terminal).ok(), Some(w))
        }
        let mut extra = wire::request(&fp, 17, zero).to_vec();
        extra.push(1);
        let mut unused = words;
        unused[1] = 1;
        for (bytes, step, m, terminal, close) in [
            (wire::request(&fp, 5, words).to_vec(), 4, mask, false, false),
            (
                wire::request(&fp, 4, unused).to_vec(),
                4,
                mask,
                false,
                false,
            ),
            (wire::request(&fp, 4, words).to_vec(), 4, none, false, false),
            (
                wire::request(&[0; 32], 4, words).to_vec(),
                4,
                mask,
                false,
                false,
            ),
            (wire::request(&fp, 17, zero).to_vec(), 17, none, true, false),
            (wire::request(&fp, 4, words).to_vec(), 4, mask, false, true),
            (extra, 17, none, true, true),
            (vec![0; 12], 0, none, false, true),
        ] {
            let mut c = standin(&bytes, close);
            let mut p = Pipes::new(&mut c).unwrap();
            assert!(p.receive(&mut c, &fp, step, &m, terminal).is_err());
        }
    }
    #[test]
    fn ordered_status_protects_confirmed_vs_unknown() {
        use xeo_postgres::{PlanFailure, StepKind};
        let failure = PlanFailure {
            step: 4,
            expected: Some(StepKind::Insert),
            attempted: Some(StepKind::Insert),
            reason: F::SerializationFailure,
        };
        assert_eq!(
            operation_status(
                E::Operation {
                    failure,
                    rollback: R::Confirmed
                },
                Some(OrderedKind::Insert)
            ),
            Status::Serialization
        );
        assert_eq!(
            operation_status(
                E::Operation {
                    failure,
                    rollback: R::Unconfirmed
                },
                Some(OrderedKind::Insert)
            ),
            Status::RollbackUnconfirmed
        );
        assert_eq!(
            operation_status(E::CommitUnknown, None),
            Status::CommitUnknown
        );
    }
}
