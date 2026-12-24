//! Closed strict row provenance for verified versioned updates. This is
//! structural typed dataflow, not a proof of SQL execution or concurrency.
use super::*;
use crate::ir;
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    table: String,
    key_type: LogicalType,
    key: WriteValue,
}
#[derive(Clone)]
struct Lineage {
    row: Row,
    fields: BTreeSet<String>,
    direct: Option<(String, usize)>,
    calculations: BTreeSet<usize>,
}
#[derive(Debug)]
pub(super) struct Evidence {
    step: usize,
    table: String,
    key_field: String,
    key_type: String,
    version_field: String,
    version_lookup_step: usize,
    version_slot: usize,
    set_field: String,
    set_slot: usize,
    observed_fields: BTreeSet<String>,
}
impl Evidence {
    pub(super) fn canonical(&self) -> String {
        format!(
            "row-cas\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.step,
            self.table,
            self.key_field,
            self.key_type,
            self.version_field,
            self.version_lookup_step,
            self.version_slot,
            self.set_field,
            self.set_slot,
            self.observed_fields
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}
fn bad(message: &str) -> Diagnostic {
    err("DB-017", message, 0..0)
}
fn row_for(
    table: &str,
    parameters: &[QueryParameter],
    args: &[OrderedArgument],
    position: usize,
) -> Result<Row> {
    let i = position
        .checked_sub(1)
        .ok_or_else(|| bad("invalid strict row key position"))?;
    let p = parameters
        .get(i)
        .ok_or_else(|| bad("invalid strict row key parameter"))?;
    let Some(OrderedArgument::Literal(key)) = args.get(i) else {
        return Err(bad(
            "strict row provenance requires exact static typed primary-key literals",
        ));
    };
    // Restrict keys to equality-injective canonical integer/UUID values.
    // Text can compare equal under a database's nondeterministic collation.
    if !matches!(
        (&p.ty.scalar, key),
        (Scalar::Uuid, WriteValue::Uuid(_)) | (Scalar::Integer(_), WriteValue::Integer(_))
    ) {
        return Err(bad(
            "strict row primary-key literal must be UUID or integer",
        ));
    }
    Ok(Row {
        table: table.into(),
        key_type: p.ty.clone(),
        key: key.clone(),
    })
}
fn return_uses(e: &ir::Expr, used: &mut BTreeSet<usize>) -> Result<()> {
    use ir::ExprKind as E;
    match &e.kind {
        E::Local(i) => {
            used.insert(*i);
        }
        E::Int(_) | E::Bool(_) => {}
        E::Convert { value, .. } | E::Unary(_, value) => return_uses(value, used)?,
        E::Binary(_, a, b) => {
            return_uses(a, used)?;
            return_uses(b, used)?;
        }
        _ => return Err(bad("strict row proof contains unsupported return dataflow")),
    }
    Ok(())
}
pub(super) fn check(
    schema: &Schema,
    steps: &[OrderedStep],
    actions: &[OrderedAction],
    slots: &[LogicalType],
    handlers: &[(CheckedHandler, Vec<LogicalType>, LogicalType)],
) -> Result<Vec<Evidence>> {
    let mut lineage = vec![None::<Lineage>; slots.len()];
    let mut mutated = Vec::<Row>::new();
    let mut evidence = Vec::new();
    let mut calculated = BTreeSet::new();
    let mut consumed = BTreeSet::new();
    for action in actions {
        match *action {
            OrderedAction::Database(index) => {
                let s = steps
                    .get(index)
                    .ok_or_else(|| bad("invalid strict row action"))?;
                match s.kind {
                    OrderedKind::Lookup => {
                        let q = schema
                            .lookups
                            .iter()
                            .find(|q| q.name() == s.name)
                            .expect("sealed lookup");
                        let m = schema
                            .models
                            .iter()
                            .find(|m| m.table == q.table())
                            .expect("checked model");
                        let pk = m.fields.iter().find(|f| f.primary).expect("checked PK");
                        if m.version_key.is_none()
                            || q.predicates().len() != 1
                            || q.predicates()[0].0 != pk.name
                        {
                            return Err(bad("strict row lookup must use the version-marked model's exact primary key"));
                        }
                        let row = row_for(
                            q.table(),
                            q.parameters(),
                            s.arguments(),
                            q.predicates()[0].1,
                        )?;
                        let slot = s.result_slot.expect("checked lookup slot");
                        let field = q.projection()[0].name.clone();
                        lineage[slot] = Some(Lineage {
                            row,
                            fields: [field.clone()].into_iter().collect(),
                            direct: Some((field, index + 1)),
                            calculations: BTreeSet::new(),
                        });
                    }
                    OrderedKind::Update => {
                        let p = schema
                            .updates
                            .iter()
                            .find(|p| p.name() == s.name)
                            .expect("sealed update");
                        let row =
                            row_for(p.table(), p.parameters(), s.arguments(), p.predicate().1)?;
                        if mutated.contains(&row) {
                            return Err(bad(
                                "strict row plan permits at most one CAS per canonical primary key",
                            ));
                        }
                        let (version, vpos) = p
                            .version_predicate()
                            .ok_or_else(|| bad("strict row update requires version predicate"))?;
                        let Some(OrderedArgument::Slot(vslot)) = s.arguments().get(vpos - 1) else {
                            return Err(bad("strict row CAS expected version must be a direct prior version lookup slot"));
                        };
                        let v = lineage[*vslot]
                            .as_ref()
                            .ok_or_else(|| bad("missing strict version lineage"))?;
                        let Some((observed, lookup_step)) = &v.direct else {
                            return Err(bad("strict row CAS expected version must be direct prior version lookup"));
                        };
                        if v.row != row || observed != version {
                            return Err(bad("strict row CAS expected version must come from same table and exact canonical primary key"));
                        }
                        let [(field, pos)] = p.assignments() else {
                            return Err(bad(
                                "strict row CAS requires exactly one nonversion SET assignment",
                            ));
                        };
                        let Some(OrderedArgument::Slot(set_slot)) = s.arguments().get(pos - 1)
                        else {
                            return Err(bad("strict row CAS SET must consume a verified calculation output slot"));
                        };
                        let l = lineage[*set_slot]
                            .as_ref()
                            .ok_or_else(|| bad("missing strict SET lineage"))?;
                        if l.direct.is_some()
                            || l.row != row
                            || !l.fields.contains(field)
                            || l.calculations.is_empty()
                        {
                            return Err(bad("strict row CAS SET must derive from a verified calculation reading the same row and assigned field"));
                        }
                        consumed.extend(l.calculations.iter().copied());
                        evidence.push(Evidence {
                            step: index + 1,
                            table: p.table().into(),
                            key_field: p.predicate().0.clone(),
                            key_type: row.key_type.name(),
                            version_field: version.clone(),
                            version_lookup_step: *lookup_step,
                            version_slot: *vslot,
                            set_field: field.clone(),
                            set_slot: *set_slot,
                            observed_fields: l.fields.clone(),
                        });
                        mutated.push(row);
                    }
                    OrderedKind::Insert => {
                        let p = schema
                            .inserts
                            .iter()
                            .find(|p| p.name() == s.name)
                            .expect("sealed insert");
                        if schema
                            .models
                            .iter()
                            .any(|m| m.table == p.table() && m.version_key.is_some())
                        {
                            return Err(bad(
                                "strict row plan cannot insert into a version-marked model",
                            ));
                        }
                    }
                    _ => return Err(bad("unsupported strict row operation")),
                }
            }
            OrderedAction::Calculate {
                function,
                input,
                second,
                output,
            } => {
                let handler = &handlers[function].0;
                let first = lineage[input]
                    .as_ref()
                    .ok_or_else(|| bad("strict calculation requires a prior row-origin value"))?;
                let row = first.row.clone();
                let mut inputs = vec![first];
                if let Some(i) = second {
                    inputs.push(
                        lineage[i]
                            .as_ref()
                            .ok_or_else(|| bad("missing second strict row lineage"))?,
                    );
                }
                if inputs.iter().any(|l| l.row != row) {
                    return Err(bad(
                        "all strict calculation inputs must originate on the same canonical row",
                    ));
                }
                let [ir::Stmt::Return(Some(body))] = handler.function().body.as_slice() else {
                    return Err(bad("strict calculation lacks a checked direct return"));
                };
                if handler.proof().is_none() {
                    return Err(bad("strict row calculation lacks checked proof"));
                }
                let mut used = BTreeSet::new();
                return_uses(body, &mut used)?;
                if used.is_empty() {
                    return Err(bad(
                        "strict row calculation return must reference a row-origin parameter",
                    ));
                }
                let mut fields = BTreeSet::new();
                let mut calculations = BTreeSet::new();
                for i in used {
                    let l = inputs
                        .get(i)
                        .ok_or_else(|| bad("strict row return references a non-parameter slot"))?;
                    fields.extend(l.fields.iter().cloned());
                    calculations.extend(l.calculations.iter().copied());
                }
                calculations.insert(output);
                calculated.insert(output);
                lineage[output] = Some(Lineage {
                    row,
                    fields,
                    direct: None,
                    calculations,
                });
            }
        }
    }
    if evidence.is_empty() || calculated != consumed {
        return Err(bad("strict row plan requires every verified calculation output to feed an actual CAS SET through checked return dataflow"));
    }
    Ok(evidence)
}

/// Checked composition of two sealed single-input affine return expressions.
/// The modeled quantity is the mathematical (unbounded-width) difference
/// between new and old sums; no claim about external writes or DB execution.
/// Immutable positions and exact mathematical constants from the sealed
/// compiler composition, used by the checked profile's independent broker.
#[derive(Debug, Clone, Copy)]
pub struct CheckedConservationLeg {
    old_balance_step: usize,
    old_version_step: usize,
    cas_step: usize,
    set_parameter: usize,
    version_parameter: usize,
    readback_step: usize,
    delta: i128,
    admitted: (i128, i128),
}
impl CheckedConservationLeg {
    pub fn old_balance_step(&self) -> usize {
        self.old_balance_step
    }
    pub fn old_version_step(&self) -> usize {
        self.old_version_step
    }
    pub fn cas_step(&self) -> usize {
        self.cas_step
    }
    /// Zero-based parameter index in exact typed broker binding order.
    pub fn set_parameter(&self) -> usize {
        self.set_parameter
    }
    pub fn version_parameter(&self) -> usize {
        self.version_parameter
    }
    pub fn readback_step(&self) -> usize {
        self.readback_step
    }
    pub fn delta(&self) -> i128 {
        self.delta
    }
    pub fn admitted(&self) -> (i128, i128) {
        self.admitted
    }
}
#[derive(Debug, Clone)]
pub struct CheckedConservationSpec {
    legs: [CheckedConservationLeg; 2],
}
impl CheckedConservationSpec {
    pub fn legs(&self) -> &[CheckedConservationLeg; 2] {
        &self.legs
    }
    fn canonical(&self) -> String {
        self.legs
            .iter()
            .map(|l| {
                format!(
                    "conservation-checked\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}:{}\n",
                    l.old_balance_step,
                    l.old_version_step,
                    l.cas_step,
                    l.set_parameter + 1,
                    l.version_parameter + 1,
                    l.readback_step,
                    l.delta,
                    l.admitted.0,
                    l.admitted.1
                )
            })
            .collect()
    }
}
pub(super) struct ConservationEvidence {
    table: String,
    field: String,
    debit_step: usize,
    credit_step: usize,
    debit_function: String,
    credit_function: String,
    debit_delta: i128,
    credit_delta: i128,
    debit_box: (i128, i128),
    credit_box: (i128, i128),
    difference: (i128, i128),
    checked: Option<CheckedConservationSpec>,
}
impl ConservationEvidence {
    pub(super) fn checked(&self) -> Option<&CheckedConservationSpec> {
        self.checked.as_ref()
    }
    pub(super) fn canonical(&self) -> String {
        let mut text = format!(
            "conservation\t{}\t{}\t{}\t{}\t{}\t{}\t1:{}\t1:{}\t{}:{}\t{}:{}\t{}:{}\n",
            self.table,
            self.field,
            self.debit_step,
            self.credit_step,
            self.debit_function,
            self.credit_function,
            self.debit_delta,
            self.credit_delta,
            self.debit_box.0,
            self.debit_box.1,
            self.credit_box.0,
            self.credit_box.1,
            self.difference.0,
            self.difference.1
        );
        if let Some(checked) = &self.checked {
            text.push_str(&checked.canonical());
        }
        text
    }
}
pub(super) fn conservation(
    schema: &Schema,
    steps: &[OrderedStep],
    actions: &[OrderedAction],
    handlers: &[(CheckedHandler, Vec<LogicalType>, LogicalType)],
    rows: &[Evidence],
    checked: bool,
) -> Result<ConservationEvidence> {
    let [debit, credit] = rows else {
        return Err(bad(
            "conservation plan requires exactly two distinct row CAS operations",
        ));
    };
    if debit.table != credit.table || debit.set_field != credit.set_field {
        return Err(bad(
            "conservation CAS must target the same table and exact balance field",
        ));
    }
    let m = schema
        .models
        .iter()
        .find(|m| m.table == debit.table)
        .expect("sealed balance model");
    let balance = m
        .fields
        .iter()
        .find(|f| f.name == debit.set_field)
        .expect("sealed assignment");
    let u64_ty = LogicalType {
        nominal: None,
        scalar: Scalar::from_name("UInt64").unwrap(),
    };
    if balance.ty != u64_ty || balance.nullable {
        return Err(bad(
            "conservation balance field must be primitive nonnullable UInt64",
        ));
    }
    if handlers.len() != 2 {
        return Err(bad(
            "conservation requires exactly two proved one-input calculation declarations",
        ));
    }
    let offset = usize::from(steps.first().is_some_and(|s| s.kind == OrderedKind::Insert));
    if offset == 1 {
        let audit = schema
            .inserts
            .iter()
            .find(|p| p.name() == steps[0].name)
            .expect("sealed insert");
        if audit.table() != "audit" || audit.table() == debit.table {
            return Err(bad(
                "conservation permits only one optional first INSERT into separate audit table",
            ));
        }
    }
    let readbacks = if checked { 2 } else { 0 };
    if steps.len() != offset + 6 + readbacks || actions.len() != offset + 8 + readbacks {
        return Err(bad(if checked {
            "checked conservation requires four old observations, two calculations and two CAS, then exactly two direct final balance readbacks"
        } else {
            "conservation requires four old observations, then two calculations and two CAS operations, with optional first audit INSERT only"
        }));
    }
    if offset == 1 && actions[0] != OrderedAction::Database(0) {
        return Err(bad("conservation audit must be the first action"));
    }
    for i in offset..offset + 4 {
        if steps[i].kind != OrderedKind::Lookup || actions[i] != OrderedAction::Database(i) {
            return Err(bad(
                "all four old balance/version observations must precede both CAS operations",
            ));
        }
    }
    let expected_debit = offset + 4;
    let expected_credit = offset + 5;
    if debit.step != expected_debit + 1
        || credit.step != expected_credit + 1
        || steps[expected_debit].kind != OrderedKind::Update
        || steps[expected_credit].kind != OrderedKind::Update
    {
        return Err(bad(
            "conservation requires exactly debit CAS then credit CAS",
        ));
    }
    let mut functions = Vec::new();
    let mut deltas = Vec::new();
    let mut coefficients = Vec::new();
    let mut boxes = Vec::new();
    let mut observed = BTreeSet::new();
    let mut checked_legs = Vec::new();
    for (i, e) in [debit, credit].into_iter().enumerate() {
        let action_index = offset + 4 + i * 2;
        let OrderedAction::Calculate {
            function,
            input,
            second: None,
            output,
        } = actions[action_index]
        else {
            return Err(bad("conservation requires one direct one-input calculation immediately before each CAS"));
        };
        if actions[action_index + 1] != OrderedAction::Database(e.step - 1) || output != e.set_slot
        {
            return Err(bad(
                "conservation CAS SET must bind its exact immediately preceding calculation output",
            ));
        }
        let handler = &handlers[function];
        if handler.1.as_slice() != [u64_ty.clone()] || handler.2 != u64_ty {
            return Err(bad(
                "conservation calculations must be primitive UInt64 -> UInt64",
            ));
        }
        // Both input slots are direct old observations. Strict row checking
        // already binds their canonical keys and field identities to each CAS.
        let old_step=(offset..offset+4).find(|&j|steps[j].result_slot==Some(input)).ok_or_else(||bad("conservation calculation must consume a direct prior old balance lookup, not a chain"))?;
        let lookup = schema
            .lookups
            .iter()
            .find(|q| q.name() == steps[old_step].name)
            .expect("sealed lookup");
        if lookup.table() != e.table || lookup.projection()[0].name != e.set_field {
            return Err(bad(
                "conservation old balance lookup must project the exact CAS SET field",
            ));
        }
        if e.version_lookup_step <= offset || e.version_lookup_step > offset + 4 {
            return Err(bad(
                "conservation old versions must be observed before either CAS",
            ));
        }
        observed.insert(old_step);
        observed.insert(e.version_lookup_step - 1);
        let p = handler
            .0
            .proof()
            .and_then(|p| p.affine.as_ref())
            .ok_or_else(|| bad("conservation requires checked affine return evidence"))?;
        if p.intervals.len() != 1 || p.return_coefficients[1] != 0 {
            return Err(bad(
                "conservation requires exact one-variable affine return",
            ));
        }
        functions.push(handler.0.name().to_owned());
        deltas.push(p.return_constant);
        coefficients.push(p.return_coefficients[0]);
        boxes.push(p.intervals[0]);
        if checked {
            let readback_index = offset + 6 + i;
            if steps[readback_index].kind != OrderedKind::Lookup
                || actions[offset + 8 + i] != OrderedAction::Database(readback_index)
            {
                return Err(bad("checked conservation requires both final direct balance readbacks after both CAS operations"));
            }
            let cas = &steps[e.step - 1];
            let update = schema
                .updates
                .iter()
                .find(|p| p.name() == cas.name)
                .expect("sealed CAS");
            let target = row_for(
                update.table(),
                update.parameters(),
                cas.arguments(),
                update.predicate().1,
            )?;
            let readback = &steps[readback_index];
            let q = schema
                .lookups
                .iter()
                .find(|p| p.name() == readback.name)
                .expect("sealed lookup");
            // The preceding strict row checker validated PK-only lookups.
            let actual = row_for(
                q.table(),
                q.parameters(),
                readback.arguments(),
                q.predicates()[0].1,
            )?;
            if target != actual
                || q.projection()[0].name != e.set_field
                || q.projection()[0].ty != u64_ty
            {
                return Err(bad("checked conservation final readback must project the exact balance field on the same canonical CAS row, debit then credit"));
            }
            let [(_, set_pos)] = update.assignments() else {
                return Err(bad("invalid checked conservation SET"));
            };
            let (_, version_pos) = update
                .version_predicate()
                .ok_or_else(|| bad("invalid checked conservation expected version"))?;
            checked_legs.push(CheckedConservationLeg {
                old_balance_step: old_step + 1,
                old_version_step: e.version_lookup_step,
                cas_step: e.step,
                set_parameter: set_pos - 1,
                version_parameter: version_pos - 1,
                readback_step: readback_index + 1,
                delta: p.return_constant,
                admitted: p.intervals[0],
            });
        }
    }
    if observed.len() != 4 {
        return Err(bad("conservation requires exactly two distinct direct balance and two distinct direct version observations"));
    }
    if deltas[0] >= 0 || deltas[1] <= 0 {
        return Err(bad(
            "conservation requires a nonzero fixed debit first and credit second",
        ));
    }
    // Mathematical newA + newB - oldA - oldB =
    // (cA-1)*oldA + (cB-1)*oldB + dA + dB. Checked i128 at every
    // operation, independent admitted boxes, no UInt64 summation.
    let overflow = || bad("conservation mathematical coefficient or range overflow; proof refused");
    let constant = deltas[0].checked_add(deltas[1]).ok_or_else(overflow)?;
    let mut lo = constant;
    let mut hi = constant;
    for (&coef, &(a, b)) in coefficients.iter().zip(&boxes) {
        let c = coef.checked_sub(1).ok_or_else(overflow)?;
        let (l, h) = if c >= 0 { (a, b) } else { (b, a) };
        lo = lo
            .checked_add(c.checked_mul(l).ok_or_else(overflow)?)
            .ok_or_else(overflow)?;
        hi = hi
            .checked_add(c.checked_mul(h).ok_or_else(overflow)?)
            .ok_or_else(overflow)?;
    }
    // Opposite fixed deltas, not merely equality over singleton domains.
    if coefficients != [1, 1] || constant != 0 || (lo, hi) != (0, 0) {
        return Err(bad("conservation proof failed: both affine coefficients must equal one and opposite debit/credit deltas must sum exactly to zero"));
    }
    Ok(ConservationEvidence {
        table: debit.table.clone(),
        field: debit.set_field.clone(),
        debit_step: debit.step,
        credit_step: credit.step,
        debit_function: functions[0].clone(),
        credit_function: functions[1].clone(),
        debit_delta: deltas[0],
        credit_delta: deltas[1],
        debit_box: boxes[0],
        credit_box: boxes[1],
        difference: (lo, hi),
        checked: if checked {
            Some(CheckedConservationSpec {
                legs: checked_legs
                    .try_into()
                    .map_err(|_| bad("invalid checked conservation leg count"))?,
            })
        } else {
            None
        },
    })
}
