//! Trusted host for staged v5 native transaction requests. No SQL or arbitrary
//! operation comes from a pipe. Every actual operation consumes the compiler's
//! immutable approval and the actual owned transaction lifecycle.
use super::{fail, poll, wait_input, ChildGuard, PollFd, Result};
use std::{
    io::{Read, Write},
    os::unix::io::AsRawFd,
    process::{ChildStdin, ChildStdout},
    time::{Duration, Instant},
};
use xeo_compiler::{
    db_rollback_child::Reason,
    db_staged_child::{self as wire, Phase, Status},
};
use xeo_postgres::{
    begin_write, ApprovedWritePair, Password, RollbackCertainty as R, TransactionError as E,
    TransactionFailure as F, TypedValue, WriteReason, WriteStage, WriteTransaction,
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
        allowed: &[Phase],
    ) -> std::result::Result<Phase, ReceiveError> {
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
        let phase = wire::parse_request(plan, &data[..n])
            .filter(|p| allowed.contains(p))
            .ok_or(ReceiveError::Invalid)?;
        if phase.terminal() {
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
        Ok(phase)
    }
    fn send(
        &mut self,
        plan: &[u8; 32],
        phase: Phase,
        status: Status,
        reason: Option<Reason>,
        terminal: bool,
    ) -> Result<()> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| fail("missing staged child response pipe"))?;
        input
            .write_all(&wire::response(plan, phase, status, reason))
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
fn reason(r: WriteReason) -> Reason {
    match r {
        WriteReason::Unique => Reason::Unique,
        WriteReason::ForeignKey => Reason::ForeignKey,
        WriteReason::Check => Reason::Check,
        WriteReason::NotNull => Reason::NotNull,
        WriteReason::PermissionDenied => Reason::PermissionDenied,
        WriteReason::Other => Reason::Other,
        WriteReason::AffectedRows => Reason::AffectedRows,
    }
}
fn receipt_loss(status: Status, why: Option<Reason>) -> i32 {
    let why = why
        .map(|r| format!("; reason {}", r.name()))
        .unwrap_or_default();
    eprintln!("error[DB-014]: database outcome: {}{why}; native phase/receipt failed; do not retry automatically",status.description());
    89
}
fn terminal(
    pipes: &mut Pipes,
    child: &mut ChildGuard,
    plan: &[u8; 32],
    hash: &str,
    phase: Phase,
    status: Status,
    why: Option<Reason>,
) -> i32 {
    let result = (|| {
        pipes.send(plan, phase, status, why, true)?;
        pipes.eof()?;
        let code = wait_exit(child)?;
        if Some(code) != status.exit_code() {
            return Err(fail("staged child status mismatch"));
        }
        Ok(code)
    })();
    let Ok(code) = result else {
        return receipt_loss(status, why);
    };
    if status == Status::Committed {
        println!("Native staged DB transaction confirmed committed (plan SHA-256 {hash}; affected rows [1, 1]).");
    } else {
        let reason = why
            .map(|r| format!("; reason {}", r.name()))
            .unwrap_or_default();
        let detail = match status {
            Status::CommitRefused => {
                "; typed rollback handler accepted; consuming commit returned RollbackOnly"
            }
            Status::RollbackResolved => {
                "; typed rollback handler declined; consuming rollback returned RollbackOnly"
            }
            _ => "",
        };
        eprintln!("error[DB-014]: database outcome: {}{reason}{detail} (native status {code}; no automatic retry)",status.description());
    }
    code
}
fn cleanup_healthy(tx: WriteTransaction) -> i32 {
    let outcome = if tx.rollback().is_ok() {
        "rollback confirmed before any COMMIT"
    } else {
        "rollback unconfirmed; no COMMIT issued; connection discarded"
    };
    eprintln!("error[DB-014]: database outcome: {outcome}; native phase IPC failed; do not retry automatically");
    89
}
fn failed_status(error: E, step: Phase) -> (Status, Option<Reason>) {
    match error {
        E::Operation {
            failure:
                F::Statement {
                    stage: WriteStage::First,
                    reason: r,
                },
            rollback: R::Confirmed,
        } => (Status::FirstRolledBack, Some(reason(r))),
        E::Operation {
            failure:
                F::Statement {
                    stage: WriteStage::Second,
                    reason: r,
                },
            rollback: R::Confirmed,
        } => (Status::SecondRolledBack, Some(reason(r))),
        E::Operation {
            rollback: R::Confirmed,
            ..
        } if step == Phase::First => (Status::FirstRolledBack, Some(Reason::Other)),
        E::Operation {
            rollback: R::Confirmed,
            ..
        }
        | E::Incomplete {
            rollback: R::Confirmed,
            ..
        }
        | E::RollbackOnly {
            rollback: R::Confirmed,
            ..
        } => (Status::SecondBypass, None),
        E::CommitUnknown => (Status::CommitUnknown, None),
        _ => (Status::RollbackUnconfirmed, None),
    }
}
fn begin_status(e: E) -> Status {
    match e {
        E::Connect(_) => Status::NoDispatch,
        E::Begin {
            cleanup_confirmed: true,
        } => Status::BeginFailed,
        _ => Status::RollbackUnconfirmed,
    }
}
fn sticky_expected(f: F) -> E {
    E::RollbackOnly {
        failure: f,
        rollback: R::Confirmed,
    }
}
fn after_second_failure(
    mut pipes: Pipes,
    child: &mut ChildGuard,
    plan: &[u8; 32],
    hash: &str,
    tx: WriteTransaction,
    error: E,
) -> i32 {
    let (status, why) = failed_status(error, Phase::Second);
    // Only a confirmed actual second statement rollback can reach catch.
    let E::Operation {
        failure: f @ F::Statement {
            stage: WriteStage::Second,
            ..
        },
        rollback: R::Confirmed,
    } = error
    else {
        let _ = tx.rollback();
        return terminal(&mut pipes, child, plan, hash, Phase::Second, status, why);
    };
    let why = why.expect("actual confirmed second statement reason");
    if pipes
        .send(
            plan,
            Phase::Second,
            Status::SecondRolledBack,
            Some(why),
            false,
        )
        .is_err()
    {
        let _ = tx.rollback();
        return receipt_loss(Status::SecondRolledBack, Some(why));
    }
    match pipes.receive(child, plan, &[Phase::Commit, Phase::Rollback]) {
        Ok(Phase::Commit) => {
            // Actual consuming commit on the already-poisoned owned handle.
            // A matching RollbackOnly proves no SQL COMMIT was sent.
            match tx.commit() {
                Err(e) if e == sticky_expected(f) => terminal(
                    &mut pipes,
                    child,
                    plan,
                    hash,
                    Phase::Commit,
                    Status::CommitRefused,
                    Some(why),
                ),
                Ok(_) => receipt_loss(Status::Committed, None),
                Err(E::CommitUnknown) => receipt_loss(Status::CommitUnknown, None),
                Err(_) => receipt_loss(Status::SecondRolledBack, Some(why)),
            }
        }
        Ok(Phase::Rollback) => match tx.rollback() {
            Err(e) if e == sticky_expected(f) => terminal(
                &mut pipes,
                child,
                plan,
                hash,
                Phase::Rollback,
                Status::RollbackResolved,
                Some(why),
            ),
            _ => receipt_loss(Status::SecondRolledBack, Some(why)),
        },
        Err(ReceiveError::Eof) => {
            let resolved = matches!(tx.rollback(),Err(e) if e==sticky_expected(f));
            if resolved && matches!(wait_exit(child), Ok(70)) {
                eprintln!("error[DB-014]: database outcome: second INSERT failed; rollback confirmed; reason {}; typed rollback handler arithmetic failure (native status 70; no automatic retry)",why.name());
                70
            } else {
                receipt_loss(Status::SecondRolledBack, Some(why))
            }
        }
        _ => {
            let _ = tx.rollback();
            receipt_loss(Status::SecondRolledBack, Some(why))
        }
    }
}
pub(super) fn run(
    child: &mut ChildGuard,
    plan: &[u8; 32],
    hash: &str,
    approved: &ApprovedWritePair,
    password: &Password,
    first: &[TypedValue],
    second: &[TypedValue],
) -> Result<i32> {
    let mut pipes = Pipes::new(child)?;
    pipes
        .receive(child, plan, &[Phase::Begin])
        .map_err(|_| fail("invalid staged BEGIN request; no database dispatched"))?;
    let mut tx = match begin_write(approved, password) {
        Ok(tx) => tx,
        Err(e) => {
            eprintln!("error[DB-014]: {e}");
            return Ok(terminal(
                &mut pipes,
                child,
                plan,
                hash,
                Phase::Begin,
                begin_status(e),
                None,
            ));
        }
    };
    if pipes
        .send(plan, Phase::Begin, Status::Ack, None, false)
        .is_err()
        || pipes.receive(child, plan, &[Phase::First]).is_err()
    {
        return Ok(cleanup_healthy(tx));
    }
    if let Err(e) = tx.insert_next(first) {
        eprintln!("error[DB-014]: {e}");
        let (status, why) = failed_status(e, Phase::First);
        let _ = tx.rollback();
        return Ok(terminal(
            &mut pipes,
            child,
            plan,
            hash,
            Phase::First,
            status,
            why,
        ));
    }
    if pipes
        .send(plan, Phase::First, Status::Ack, None, false)
        .is_err()
        || pipes.receive(child, plan, &[Phase::Second]).is_err()
    {
        return Ok(cleanup_healthy(tx));
    }
    if let Err(e) = tx.insert_next(second) {
        eprintln!("error[DB-014]: {e}");
        return Ok(after_second_failure(pipes, child, plan, hash, tx, e));
    }
    if pipes
        .send(plan, Phase::Second, Status::Ack, None, false)
        .is_err()
        || pipes.receive(child, plan, &[Phase::Commit]).is_err()
    {
        return Ok(cleanup_healthy(tx));
    }
    // Exactly two healthy steps; exact commit request and EOF observed.
    let (status, why) = match tx.commit() {
        Ok(_) => (Status::Committed, None),
        Err(e) => {
            eprintln!("error[DB-014]: {e}");
            failed_status(e, Phase::Commit)
        }
    };
    Ok(terminal(
        &mut pipes,
        child,
        plan,
        hash,
        Phase::Commit,
        status,
        why,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    fn standin(bytes: &[u8], close: bool) -> ChildGuard {
        // Test-only pipe peer. Every byte is escaped octal; no input is
        // executed as code by the application or broker.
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
    fn staged_frame_requires_exact_phase_digest_and_terminal_eof() {
        let plan = [7; 32];
        let mut c = standin(&wire::request(&plan, Phase::Begin), false);
        let mut p = Pipes::new(&mut c).unwrap();
        assert!(matches!(
            p.receive(&mut c, &plan, &[Phase::Begin]),
            Ok(Phase::Begin)
        ));
        let mut c = standin(&wire::request(&plan, Phase::Commit), true);
        let mut p = Pipes::new(&mut c).unwrap();
        assert!(matches!(
            p.receive(&mut c, &plan, &[Phase::Commit]),
            Ok(Phase::Commit)
        ));
        let mut extra = wire::request(&plan, Phase::Commit).to_vec();
        extra.push(0);
        for (bytes, phase, close) in [
            (
                wire::request(&plan, Phase::Second).to_vec(),
                Phase::First,
                false,
            ),
            (
                wire::request(&[0; 32], Phase::Begin).to_vec(),
                Phase::Begin,
                false,
            ),
            (
                wire::request(&plan, Phase::Begin).to_vec(),
                Phase::Begin,
                true,
            ),
            (extra, Phase::Commit, true),
            (vec![0; 10], Phase::Begin, true),
        ] {
            let mut c = standin(&bytes, close);
            let mut p = Pipes::new(&mut c).unwrap();
            assert!(p.receive(&mut c, &plan, &[phase]).is_err());
        }
        // Terminal bytes without EOF cannot authorize COMMIT.
        let mut c = standin(&wire::request(&plan, Phase::Commit), false);
        let mut p = Pipes::new(&mut c).unwrap();
        assert!(p.receive(&mut c, &plan, &[Phase::Commit]).is_err());
    }
    #[test]
    fn staged_mapping_distinguishes_confirmed_actual_second_statement_only() {
        let f = F::Statement {
            stage: WriteStage::Second,
            reason: WriteReason::ForeignKey,
        };
        assert_eq!(
            failed_status(
                E::Operation {
                    failure: f,
                    rollback: R::Confirmed
                },
                Phase::Second
            ),
            (Status::SecondRolledBack, Some(Reason::ForeignKey))
        );
        assert_eq!(
            failed_status(
                E::Operation {
                    failure: f,
                    rollback: R::Unconfirmed
                },
                Phase::Second
            ),
            (Status::RollbackUnconfirmed, None)
        );
        let f = F::Binding {
            stage: WriteStage::Second,
            error: xeo_postgres::Error::ParameterType,
        };
        assert_eq!(
            failed_status(
                E::Operation {
                    failure: f,
                    rollback: R::Confirmed
                },
                Phase::Second
            ),
            (Status::SecondBypass, None)
        );
        let f = F::Statement {
            stage: WriteStage::First,
            reason: WriteReason::Unique,
        };
        assert_eq!(
            failed_status(
                E::Operation {
                    failure: f,
                    rollback: R::Confirmed
                },
                Phase::First
            ),
            (Status::FirstRolledBack, Some(Reason::Unique))
        );
        assert_eq!(
            failed_status(E::CommitUnknown, Phase::Commit),
            (Status::CommitUnknown, None)
        );
        assert_eq!(
            begin_status(E::Begin {
                cleanup_confirmed: false
            }),
            Status::RollbackUnconfirmed
        );
        assert_eq!(
            begin_status(E::Begin {
                cleanup_confirmed: true
            }),
            Status::BeginFailed
        );
        assert!(
            matches!(sticky_expected(f),E::RollbackOnly{failure,rollback:R::Confirmed} if f==failure)
        );
    }
}
