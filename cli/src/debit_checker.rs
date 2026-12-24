//! Independent validation of actual checked values in a sealed dynamic debit.
use xeo_compiler::db::{InputDebitSpec, InputTransferSpec, LogicalType, Scalar};
use xeo_postgres::{TypedValue, Value};
type Mismatch = std::result::Result<(), ()>;
pub(super) struct RuntimeDebit<'a> {
    spec: &'a InputDebitSpec,
    key: TypedValue,
    amount: u64,
    old: Option<u64>,
    version: Option<(LogicalType, u64)>,
    expected: Option<u64>,
    applied: bool,
    readback: Option<u64>,
}
fn exact(v: &TypedValue, nominal: bool) -> Option<u64> {
    if v.logical_type().nominal.is_some() != nominal
        || !matches!(v.logical_type().scalar,Scalar::Integer(i) if i.bits==64 && !i.signed)
    {
        return None;
    }
    match v.value() {
        Value::U64(n) => Some(*n),
        _ => None,
    }
}
impl<'a> RuntimeDebit<'a> {
    pub(super) fn new(spec: &'a InputDebitSpec, key: TypedValue, amount: u64) -> Self {
        Self {
            spec,
            key,
            amount,
            old: None,
            version: None,
            expected: None,
            applied: false,
            readback: None,
        }
    }
    pub(super) fn validate_key(&self, step: usize, args: &[TypedValue]) -> Mismatch {
        let index = if step == 1 {
            return Ok(());
        } else if [
            self.spec.old_balance_step(),
            self.spec.old_version_step(),
            self.spec.readback_step(),
        ]
        .contains(&step)
        {
            0
        } else if step == self.spec.cas_step() {
            self.spec.key_parameter()
        } else {
            return Err(());
        };
        let actual = args.get(index).ok_or(())?;
        if actual.logical_type() != self.key.logical_type() || actual.value() != self.key.value() {
            return Err(());
        }
        Ok(())
    }
    pub(super) fn observe(&mut self, step: usize, v: &TypedValue) -> Mismatch {
        match step {
            n if n == self.spec.old_balance_step()
                && self.old.is_none()
                && self.version.is_none()
                && !self.applied =>
            {
                self.old = Some(exact(v, false).ok_or(())?);
                Ok(())
            }
            n if n == self.spec.old_version_step()
                && self.old.is_some()
                && self.version.is_none()
                && !self.applied =>
            {
                self.version = Some((v.logical_type().clone(), exact(v, true).ok_or(())?));
                Ok(())
            }
            n if n == self.spec.readback_step() && self.applied && self.readback.is_none() => {
                let actual = exact(v, false).ok_or(())?;
                if Some(actual) != self.expected {
                    return Err(());
                }
                self.readback = Some(actual);
                Ok(())
            }
            _ => Err(()),
        }
    }
    pub(super) fn validate_cas(&mut self, step: usize, args: &[TypedValue]) -> Mismatch {
        if step != self.spec.cas_step()
            || self.expected.is_some()
            || self.applied
            || self.amount == 0
        {
            return Err(());
        }
        self.validate_key(step, args)?;
        let old = self.old.ok_or(())?;
        let expected = if self.spec.is_credit() {
            old.checked_add(self.amount)
        } else {
            old.checked_sub(self.amount)
        }
        .ok_or(())?;
        let v = args.get(self.spec.version_parameter()).ok_or(())?;
        let (ty, n) = self.version.as_ref().ok_or(())?;
        if v.logical_type() != ty
            || exact(v, true) != Some(*n)
            || exact(args.get(self.spec.set_parameter()).ok_or(())?, false) != Some(expected)
        {
            return Err(());
        }
        self.expected = Some(expected);
        Ok(())
    }
    pub(super) fn applied(&mut self, step: usize) -> Mismatch {
        if step != self.spec.cas_step() || self.expected.is_none() || self.applied {
            return Err(());
        }
        self.applied = true;
        Ok(())
    }
    pub(super) fn complete(&self) -> bool {
        self.applied && self.expected.is_some() && self.readback == self.expected
    }
}

pub(super) struct RuntimeTransfer<'a> {
    legs: [RuntimeDebit<'a>; 2],
}
impl<'a> RuntimeTransfer<'a> {
    pub(super) fn new(
        spec: &'a InputTransferSpec,
        keys: [TypedValue; 2],
        amount: u64,
    ) -> std::result::Result<Self, ()> {
        let [a, b] = keys;
        if a.logical_type() != b.logical_type()
            || !matches!(a.value(), Value::Uuid(_))
            || !matches!(b.value(), Value::Uuid(_))
            || a.value() == b.value()
        {
            return Err(());
        }
        let [sa, sb] = spec.legs();
        Ok(Self {
            legs: [
                RuntimeDebit::new(sa, a, amount),
                RuntimeDebit::new(sb, b, amount),
            ],
        })
    }
    fn leg(&self, step: usize) -> std::result::Result<usize, ()> {
        self.legs
            .iter()
            .position(|l| {
                [
                    l.spec.old_balance_step(),
                    l.spec.old_version_step(),
                    l.spec.cas_step(),
                    l.spec.readback_step(),
                ]
                .contains(&step)
            })
            .ok_or(())
    }
    pub(super) fn validate_key(&self, step: usize, args: &[TypedValue]) -> Mismatch {
        if step == 1 {
            return Ok(());
        }
        self.legs[self.leg(step)?].validate_key(step, args)
    }
    pub(super) fn observe(&mut self, step: usize, v: &TypedValue) -> Mismatch {
        let i = self.leg(step)?;
        if step == self.legs[i].spec.readback_step() {
            if !self.legs.iter().all(|l| l.applied) || (i == 1 && self.legs[0].readback.is_none()) {
                return Err(());
            }
        } else if self.legs.iter().any(|l| l.applied) || (i == 1 && self.legs[0].version.is_none())
        {
            return Err(());
        }
        self.legs[i].observe(step, v)?;
        if self.legs.iter().all(|l| l.readback.is_some()) && !self.complete() {
            return Err(());
        }
        Ok(())
    }
    pub(super) fn validate_cas(&mut self, step: usize, args: &[TypedValue]) -> Mismatch {
        let i = self.leg(step)?;
        if !self
            .legs
            .iter()
            .all(|l| l.old.is_some() && l.version.is_some())
            || (i == 1 && !self.legs[0].applied)
        {
            return Err(());
        }
        self.legs[i].validate_cas(step, args)
    }
    pub(super) fn applied(&mut self, step: usize) -> Mismatch {
        let i = self.leg(step)?;
        self.legs[i].applied(step)
    }
    pub(super) fn complete(&self) -> bool {
        if !self.legs.iter().all(RuntimeDebit::complete) {
            return false;
        }
        let old = u128::from(self.legs[0].old.unwrap()) + u128::from(self.legs[1].old.unwrap());
        let new =
            u128::from(self.legs[0].readback.unwrap()) + u128::from(self.legs[1].readback.unwrap());
        old == new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xeo_compiler::db::{self, OrderedApplication};
    fn app() -> OrderedApplication {
        db::parse_input_relational_row_ordered_application(include_str!(
            "../../examples/postgresql_native_input_relational_row/billing.xeo"
        ))
        .unwrap()
    }
    fn key(a: &OrderedApplication, n: u8) -> TypedValue {
        TypedValue::new(&a.inputs()[0].ty, Value::Uuid([n; 16])).unwrap()
    }
    fn v(ty: &LogicalType, n: u64) -> TypedValue {
        TypedValue::new(ty, Value::U64(n)).unwrap()
    }
    fn values(a: &OrderedApplication, key_num: u8, version: u64, set: u64) -> Vec<TypedValue> {
        let p = a.steps()[3].parameters();
        vec![key(a, key_num), v(&p[1].ty, version), v(&p[2].ty, set)]
    }
    #[test]
    fn checker_rejects_wrong_actual_key_amount_set_version_and_readback() {
        let a = app();
        let spec = a.input_debit().unwrap();
        let p = a.steps()[3].parameters();
        let mut r = RuntimeDebit::new(spec, key(&a, 7), 10);
        assert!(!r.complete());
        assert!(r.validate_cas(4, &values(&a, 7, 5, 32)).is_err());
        assert!(r.validate_key(2, &[key(&a, 8)]).is_err());
        assert!(r.observe(3, &v(&p[1].ty, 5)).is_err());
        assert!(r.observe(2, &v(&p[2].ty, 42)).is_ok());
        assert!(r.observe(2, &v(&p[2].ty, 42)).is_err());
        assert!(r.observe(3, &v(&p[1].ty, 5)).is_ok());
        assert!(r.validate_cas(4, &values(&a, 7, 6, 32)).is_err());
        assert!(r.validate_cas(4, &values(&a, 7, 5, 31)).is_err());
        assert!(r.validate_cas(4, &values(&a, 8, 5, 32)).is_err());
        let mut wrong = values(&a, 7, 5, 32);
        let mut other = p[1].ty.clone();
        other.nominal = Some("WrongVersion".into());
        wrong[1] = v(&other, 5);
        assert!(r.validate_cas(4, &wrong).is_err());
        assert!(r.applied(4).is_err());
        assert!(r.observe(5, &v(&p[2].ty, 32)).is_err());
        assert!(r.validate_cas(4, &values(&a, 7, 5, 32)).is_ok());
        assert!(r.applied(4).is_ok());
        assert!(r.observe(5, &v(&p[2].ty, 33)).is_err());
        assert!(!r.complete());
        assert!(r.observe(5, &v(&p[2].ty, 32)).is_ok());
        assert!(r.complete());
        assert!(r.observe(5, &v(&p[2].ty, 32)).is_err());
        for amount in [0, 43] {
            let mut r = RuntimeDebit::new(spec, key(&a, 7), amount);
            assert!(r.observe(2, &v(&p[2].ty, 42)).is_ok());
            assert!(r.observe(3, &v(&p[1].ty, 5)).is_ok());
            assert!(r.validate_cas(4, &values(&a, 7, 5, 0)).is_err());
        }
    }
}

#[cfg(test)]
mod transfer_tests {
    use super::*;
    use xeo_compiler::db::{self, OrderedApplication};
    fn app() -> OrderedApplication {
        db::parse_input_relational_transfer_ordered_application(include_str!(
            "../../examples/postgresql_native_input_relational_transfer/billing.xeo"
        ))
        .unwrap()
    }
    fn key(a: &OrderedApplication, n: u8) -> TypedValue {
        TypedValue::new(&a.inputs()[0].ty, Value::Uuid([n; 16])).unwrap()
    }
    fn v(t: &LogicalType, n: u64) -> TypedValue {
        TypedValue::new(t, Value::U64(n)).unwrap()
    }
    fn args(a: &OrderedApplication, key_n: u8, version: u64, set: u64) -> Vec<TypedValue> {
        let p = a.steps()[5].parameters();
        vec![key(a, key_n), v(&p[1].ty, version), v(&p[2].ty, set)]
    }
    #[test]
    fn independent_transfer_checker_rejects_alias_bad_order_set_version_and_readback() {
        let a = app();
        let spec = a.input_transfer().unwrap();
        let p = a.steps()[5].parameters();
        assert!(RuntimeTransfer::new(spec, [key(&a, 7), key(&a, 7)], 10).is_err());
        let mut r = RuntimeTransfer::new(spec, [key(&a, 7), key(&a, 8)], 10).unwrap();
        assert!(r.validate_key(4, &[key(&a, 7)]).is_err());
        assert!(r.observe(4, &v(&p[2].ty, 58)).is_err());
        for (step, n) in [(2, 42), (3, 5), (4, 58), (5, 6)] {
            assert!(r
                .observe(
                    step,
                    &v(&p[if step == 3 || step == 5 { 1 } else { 2 }].ty, n)
                )
                .is_ok());
        }
        assert!(r.validate_cas(7, &args(&a, 8, 6, 68)).is_err());
        assert!(r.validate_cas(6, &args(&a, 7, 5, 31)).is_err());
        assert!(r.validate_cas(6, &args(&a, 8, 5, 32)).is_err());
        assert!(r.validate_cas(6, &args(&a, 7, 5, 32)).is_ok());
        assert!(r.applied(6).is_ok());
        assert!(r.observe(8, &v(&p[2].ty, 32)).is_err());
        assert!(r.validate_cas(7, &args(&a, 8, 5, 68)).is_err());
        assert!(r.validate_cas(7, &args(&a, 8, 6, 67)).is_err());
        assert!(r.validate_cas(7, &args(&a, 8, 6, 68)).is_ok());
        assert!(r.applied(7).is_ok());
        assert!(r.observe(9, &v(&p[2].ty, 68)).is_err());
        assert!(r.observe(8, &v(&p[2].ty, 68)).is_err());
        assert!(r.observe(8, &v(&p[2].ty, 32)).is_ok());
        assert!(!r.complete());
        assert!(r.observe(9, &v(&p[2].ty, 32)).is_err());
        assert!(r.observe(9, &v(&p[2].ty, 68)).is_ok());
        assert!(r.complete());
    }
    #[test]
    fn independent_transfer_checker_wide_total_and_credit_overflow() {
        let a = app();
        let spec = a.input_transfer().unwrap();
        let p = a.steps()[5].parameters();
        for recipient in [u64::MAX - 1, u64::MAX] {
            let mut r = RuntimeTransfer::new(spec, [key(&a, 7), key(&a, 8)], 1).unwrap();
            for (step, n) in [(2, u64::MAX), (3, 5), (4, recipient), (5, 6)] {
                assert!(r
                    .observe(
                        step,
                        &v(&p[if step == 3 || step == 5 { 1 } else { 2 }].ty, n)
                    )
                    .is_ok());
            }
            assert!(r.validate_cas(6, &args(&a, 7, 5, u64::MAX - 1)).is_ok());
            assert!(r.applied(6).is_ok());
            if recipient == u64::MAX {
                assert!(r.validate_cas(7, &args(&a, 8, 6, 0)).is_err());
                assert!(!r.complete());
            } else {
                assert!(r.validate_cas(7, &args(&a, 8, 6, u64::MAX)).is_ok());
                assert!(r.applied(7).is_ok());
                assert!(r.observe(8, &v(&p[2].ty, u64::MAX - 1)).is_ok());
                assert!(r.observe(9, &v(&p[2].ty, u64::MAX)).is_ok());
                assert!(r.complete());
            }
        }
    }
}
