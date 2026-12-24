//! Independent runtime cross-check of actually decoded/bound values for one
//! compiler-sealed two-row conservation scope. No SQL, no replay, no
//! fallback; the owner rolls back before any mismatch receipt.
use xeo_compiler::db::{CheckedConservationSpec, LogicalType, Scalar};
use xeo_postgres::{TypedValue, Value};
#[derive(Default)]
struct LegState {
    old: Option<u64>,
    version: Option<(LogicalType, u64)>,
    expected: Option<u64>,
    applied: bool,
    readback: Option<u64>,
}
pub(super) struct RuntimeConservation<'a> {
    spec: &'a CheckedConservationSpec,
    legs: [LegState; 2],
}
type Mismatch = std::result::Result<(), ()>;
fn exact_u64(v: &TypedValue, nominal: bool) -> Option<u64> {
    if v.logical_type().nominal.is_some() != nominal
        || !matches!(v.logical_type().scalar,Scalar::Integer(i) if !i.signed&&i.bits==64)
    {
        return None;
    }
    match v.value() {
        Value::U64(n) => Some(*n),
        _ => None,
    }
}
impl<'a> RuntimeConservation<'a> {
    pub(super) fn new(spec: &'a CheckedConservationSpec) -> Self {
        Self {
            spec,
            legs: std::array::from_fn(|_| LegState::default()),
        }
    }
    pub(super) fn observe(&mut self, step: usize, v: &TypedValue) -> Mismatch {
        let both_applied = self.legs.iter().all(|l| l.applied);
        let first_readback = self.legs[0].readback.is_some();
        for (i, (leg, state)) in self.spec.legs().iter().zip(&mut self.legs).enumerate() {
            if step == leg.old_balance_step() {
                if state.old.is_some() || state.applied {
                    return Err(());
                }
                state.old = Some(exact_u64(v, false).ok_or(())?);
                return Ok(());
            }
            if step == leg.old_version_step() {
                if state.version.is_some() || state.applied {
                    return Err(());
                }
                state.version = Some((v.logical_type().clone(), exact_u64(v, true).ok_or(())?));
                return Ok(());
            }
            if step == leg.readback_step() {
                if !both_applied || state.readback.is_some() || (i == 1 && !first_readback) {
                    return Err(());
                }
                let read = exact_u64(v, false).ok_or(())?;
                if Some(read) != state.expected {
                    return Err(());
                }
                state.readback = Some(read);
                // Once both actual readbacks arrive, prove the observed
                // mathematical total explicitly before acknowledging the last.
                if self.legs.iter().all(|l| l.readback.is_some()) && !self.complete() {
                    return Err(());
                }
                return Ok(());
            }
        }
        Err(())
    }
    pub(super) fn validate_cas(&mut self, step: usize, args: &[TypedValue]) -> Mismatch {
        if !self
            .legs
            .iter()
            .all(|l| l.old.is_some() && l.version.is_some())
        {
            return Err(());
        }
        let i = self
            .spec
            .legs()
            .iter()
            .position(|l| l.cas_step() == step)
            .ok_or(())?;
        if i == 1 && !self.legs[0].applied {
            return Err(());
        }
        let leg = &self.spec.legs()[i];
        let state = &mut self.legs[i];
        if state.expected.is_some() || state.applied {
            return Err(());
        }
        let old = i128::from(state.old.ok_or(())?);
        let (lo, hi) = leg.admitted();
        if old < lo || old > hi {
            return Err(());
        }
        let expected = u64::try_from(old.checked_add(leg.delta()).ok_or(())?).map_err(|_| ())?;
        let observed_set = exact_u64(args.get(leg.set_parameter()).ok_or(())?, false).ok_or(())?;
        let actual_version = args.get(leg.version_parameter()).ok_or(())?;
        let observed_version = state.version.as_ref().ok_or(())?;
        if expected != observed_set
            || actual_version.logical_type() != &observed_version.0
            || exact_u64(actual_version, true) != Some(observed_version.1)
        {
            return Err(());
        }
        state.expected = Some(expected);
        Ok(())
    }
    pub(super) fn applied(&mut self, step: usize) -> Mismatch {
        let i = self
            .spec
            .legs()
            .iter()
            .position(|l| l.cas_step() == step)
            .ok_or(())?;
        let state = &mut self.legs[i];
        if state.expected.is_none() || state.applied {
            return Err(());
        }
        state.applied = true;
        Ok(())
    }
    pub(super) fn complete(&self) -> bool {
        if !self.legs.iter().all(|l| {
            l.applied
                && l.version.is_some()
                && l.old.is_some()
                && l.expected.is_some()
                && l.readback == l.expected
        }) {
            return false;
        }
        let old = self
            .legs
            .iter()
            .map(|l| u128::from(l.old.expect("checked old balance")))
            .try_fold(0u128, u128::checked_add);
        let new = self
            .legs
            .iter()
            .map(|l| u128::from(l.readback.expect("checked final balance")))
            .try_fold(0u128, u128::checked_add);
        old.is_some() && old == new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xeo_compiler::db::{self, OrderedApplication};
    const SOURCE: &str =
        include_str!("../../examples/postgresql_native_verified_conservation_checked/billing.xeo");
    fn v(ty: &LogicalType, n: u64) -> TypedValue {
        TypedValue::new(ty, Value::U64(n)).unwrap()
    }
    fn app() -> OrderedApplication {
        db::parse_checked_conservation_ordered_application(SOURCE).unwrap()
    }
    fn args(app: &OrderedApplication, i: usize, version: u64, balance: u64) -> Vec<TypedValue> {
        let leg = &app.checked_conservation().unwrap().legs()[i];
        let step = &app.steps()[leg.cas_step() - 1];
        step.parameters()
            .iter()
            .enumerate()
            .map(|(j, p)| {
                if j == leg.set_parameter() {
                    v(&p.ty, balance)
                } else if j == leg.version_parameter() {
                    v(&p.ty, version)
                } else {
                    TypedValue::new(&p.ty, Value::Uuid([7 + i as u8; 16])).unwrap()
                }
            })
            .collect()
    }
    fn observations<'a>(
        app: &'a OrderedApplication,
        old: [u64; 2],
        version: [u64; 2],
    ) -> RuntimeConservation<'a> {
        let spec = app.checked_conservation().unwrap();
        let mut r = RuntimeConservation::new(spec);
        for (i, l) in spec.legs().iter().enumerate() {
            let balance = app.steps()[l.old_balance_step() - 1].result_slot().unwrap();
            let vers = app.steps()[l.old_version_step() - 1].result_slot().unwrap();
            assert!(r
                .observe(l.old_balance_step(), &v(&app.slots()[balance], old[i]))
                .is_ok());
            assert!(r
                .observe(l.old_version_step(), &v(&app.slots()[vers], version[i]))
                .is_ok());
        }
        r
    }
    #[test]
    fn runtime_checker_refuses_forged_set_version_missing_observation_and_order() {
        let a = app();
        let legs = a.checked_conservation().unwrap().legs();
        let mut empty = RuntimeConservation::new(a.checked_conservation().unwrap());
        assert!(empty
            .validate_cas(legs[0].cas_step(), &args(&a, 0, 3, 32))
            .is_err());
        let mut r = observations(&a, [42, 58], [3, 4]);
        assert!(r.applied(legs[0].cas_step()).is_err());
        let ty = &a.slots()[a.steps()[legs[0].old_balance_step() - 1]
            .result_slot()
            .unwrap()];
        let vty = &a.slots()[a.steps()[legs[0].old_version_step() - 1]
            .result_slot()
            .unwrap()];
        assert!(r.observe(legs[0].old_balance_step(), &v(ty, 42)).is_err());
        assert!(r.observe(legs[0].old_version_step(), &v(vty, 3)).is_err());
        assert!(r.observe(legs[0].readback_step(), &v(ty, 32)).is_err());
        assert!(r
            .validate_cas(legs[1].cas_step(), &args(&a, 1, 4, 68))
            .is_err());
        assert!(r
            .validate_cas(legs[0].cas_step(), &args(&a, 0, 3, 33))
            .is_err());
        assert!(r
            .validate_cas(legs[0].cas_step(), &args(&a, 0, 4, 32))
            .is_err());
        let mut wrong = args(&a, 0, 3, 32);
        let ty = LogicalType {
            nominal: Some("WrongVersion".into()),
            scalar: wrong[legs[0].version_parameter()]
                .logical_type()
                .scalar
                .clone(),
        };
        wrong[legs[0].version_parameter()] = v(&ty, 3);
        assert!(r.validate_cas(legs[0].cas_step(), &wrong).is_err());
        assert!(r
            .validate_cas(legs[0].cas_step(), &args(&a, 0, 3, 32))
            .is_ok());
        assert!(r
            .validate_cas(legs[0].cas_step(), &args(&a, 0, 3, 32))
            .is_err());
        assert!(r.applied(legs[0].cas_step()).is_ok());
        assert!(r.applied(legs[0].cas_step()).is_err());
        assert!(r
            .validate_cas(legs[1].cas_step(), &args(&a, 1, 4, 69))
            .is_err());
        assert!(r
            .validate_cas(legs[1].cas_step(), &args(&a, 1, 3, 68))
            .is_err());
        assert!(r
            .validate_cas(legs[1].cas_step(), &args(&a, 1, 4, 68))
            .is_ok());
    }
    #[test]
    fn runtime_checker_requires_both_actual_readbacks_and_total() {
        let a = app();
        let legs = a.checked_conservation().unwrap().legs();
        for (old, new) in [
            ([42, 58], [32, 68]),
            ([u64::MAX, u64::MAX - 10], [u64::MAX - 10, u64::MAX]),
        ] {
            let mut r = observations(&a, old, [3, 4]);
            for i in 0..2 {
                assert!(r
                    .validate_cas(legs[i].cas_step(), &args(&a, i, 3 + i as u64, new[i]))
                    .is_ok());
                assert!(r.applied(legs[i].cas_step()).is_ok());
            }
            assert!(!r.complete());
            let ty = &a.slots()[a.steps()[legs[0].readback_step() - 1]
                .result_slot()
                .unwrap()];
            assert!(r.observe(legs[1].readback_step(), &v(ty, new[1])).is_err());
            // Swapped values preserve aggregate but violate individual leg.
            assert!(r.observe(legs[0].readback_step(), &v(ty, new[1])).is_err());
            assert!(r
                .observe(legs[0].readback_step(), &v(ty, new[0] - 1))
                .is_err());
            assert!(r.observe(legs[0].readback_step(), &v(ty, new[0])).is_ok());
            assert!(r.observe(legs[0].readback_step(), &v(ty, new[0])).is_err());
            assert!(!r.complete());
            assert!(r
                .observe(legs[1].readback_step(), &v(ty, new[1] - 1))
                .is_err());
            assert!(r.observe(legs[1].readback_step(), &v(ty, new[1])).is_ok());
            assert!(r.complete());
        }
        let mut r = observations(&a, [42, u64::MAX], [3, 4]);
        assert!(r
            .validate_cas(legs[0].cas_step(), &args(&a, 0, 3, 32))
            .is_ok());
        assert!(r.applied(legs[0].cas_step()).is_ok());
        assert!(r
            .validate_cas(legs[1].cas_step(), &args(&a, 1, 4, 0))
            .is_err());
        assert!(!r.complete());
    }
}
