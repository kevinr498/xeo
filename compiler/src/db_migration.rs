//! Conservative offline schema evolution, never a database execution authority.
use super::{generated, qtable, quote, Schema};
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    Additive,
    LockAndScan,
    Destructive,
    Incompatible,
    PotentiallyDestructive,
    Ambiguous,
    Disruptive,
    HighRisk,
    Unsupported,
}
impl Risk {
    pub fn name(self) -> &'static str {
        match self {
            Self::Additive => "additive",
            Self::LockAndScan => "lock_and_scan",
            Self::Destructive => "destructive",
            Self::Incompatible => "incompatible",
            Self::PotentiallyDestructive => "potentially_destructive",
            Self::Ambiguous => "ambiguous",
            Self::Disruptive => "disruptive",
            Self::HighRisk => "high_risk",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub kind: &'static str,
    pub risk: Risk,
    pub table: Option<String>,
    pub field: Option<String>,
    pub supported: bool,
}

#[derive(Debug)]
pub struct Diff {
    changes: Vec<Change>,
    sql: Option<String>,
}
impl Diff {
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }
    pub fn sql(&self) -> Option<&str> {
        self.sql.as_deref()
    }
    pub fn status(&self) -> &'static str {
        if self.changes.is_empty() {
            "unchanged"
        } else if self.sql.is_some() {
            "planned"
        } else {
            "blocked"
        }
    }
}

pub fn compare(old: &Schema, new: &Schema) -> Diff {
    if old == new {
        return Diff {
            changes: vec![],
            sql: None,
        };
    }
    if old.has_updates() || new.has_updates() {
        return Diff {
            changes: vec![Change {
                kind: "update_migration_unsupported",
                risk: Risk::Unsupported,
                table: None,
                field: None,
                supported: false,
            }],
            sql: None,
        };
    }
    if old.has_outbox() || new.has_outbox() {
        return Diff {
            changes: vec![Change {
                kind: "outbox_migration_unsupported",
                risk: Risk::Unsupported,
                table: None,
                field: None,
                supported: false,
            }],
            sql: None,
        };
    }
    let mut changes = Vec::new();
    let mut sql = String::from("-- Xeo generated PostgreSQL additive migration v1; review before applying.\nBEGIN;\nSET LOCAL search_path = pg_catalog, pg_temp;\n");
    let mut add = |kind, risk, table: Option<&str>, field: Option<&str>, supported| {
        changes.push(Change {
            kind,
            risk,
            table: table.map(str::to_owned),
            field: field.map(str::to_owned),
            supported,
        });
    };
    if old.nominals != new.nominals {
        add(
            "nominal_declarations_changed",
            Risk::Incompatible,
            None,
            None,
            false,
        );
    }
    if old.tenant_nominal != new.tenant_nominal {
        add("tenant_scope_changed", Risk::HighRisk, None, None, false);
    }
    if old.queries != new.queries || old.lookups != new.lookups || old.inserts != new.inserts {
        add(
            "query_or_mutation_plans_changed",
            Risk::Incompatible,
            None,
            None,
            false,
        );
    }
    for om in &old.models {
        if !new.models.iter().any(|m| m.table == om.table) {
            add(
                "table_removed_or_renamed",
                Risk::Destructive,
                Some(&om.table),
                None,
                false,
            );
        }
    }
    for (t, nm) in new.models.iter().enumerate() {
        let Some(ot) = old.models.iter().position(|m| m.table == nm.table) else {
            add(
                "table_added_or_renamed",
                Risk::Unsupported,
                Some(&nm.table),
                None,
                false,
            );
            continue;
        };
        let om = &old.models[ot];
        let table = Some(nm.table.as_str());
        if ot != t || om.name != nm.name {
            add(
                "table_identity_or_ordinal_changed",
                Risk::Ambiguous,
                table,
                None,
                false,
            );
        }
        if om.tenant_key != nm.tenant_key {
            add("tenant_key_changed", Risk::HighRisk, table, None, false);
        }
        for of in &om.fields {
            if !nm.fields.iter().any(|f| f.name == of.name) {
                add(
                    "field_removed_or_renamed",
                    Risk::Destructive,
                    table,
                    Some(&of.name),
                    false,
                );
            }
        }
        for (f, nf) in nm.fields.iter().enumerate() {
            let field = Some(nf.name.as_str());
            if let Some(of_index) = om.fields.iter().position(|of| of.name == nf.name) {
                let of = &om.fields[of_index];
                if of_index != f {
                    add(
                        "field_ordinal_changed",
                        Risk::Ambiguous,
                        table,
                        field,
                        false,
                    );
                }
                if of.ty != nf.ty {
                    add(
                        "field_type_changed",
                        Risk::PotentiallyDestructive,
                        table,
                        field,
                        false,
                    );
                }
                if of.nullable != nf.nullable {
                    add(
                        "nullability_changed",
                        Risk::PotentiallyDestructive,
                        table,
                        field,
                        false,
                    );
                }
                if of.primary != nf.primary
                    || of.unique != nf.unique
                    || of.reference != nf.reference
                {
                    add("constraint_changed", Risk::Disruptive, table, field, false);
                }
                if of.index != nf.index {
                    add("index_changed", Risk::Disruptive, table, field, false);
                }
            } else {
                let annotated = nf.primary
                    || nf.unique
                    || nf.index
                    || nf.reference.is_some()
                    || nm.tenant_key.as_deref() == field;
                if !nf.nullable {
                    add(
                        "required_field_added",
                        Risk::Incompatible,
                        table,
                        field,
                        false,
                    );
                }
                if annotated {
                    add(
                        "annotated_field_added",
                        Risk::Disruptive,
                        table,
                        field,
                        false,
                    );
                }
                if f < om.fields.len() {
                    add(
                        "field_inserted_or_renamed",
                        Risk::Ambiguous,
                        table,
                        field,
                        false,
                    );
                }
                if nf.nullable && !annotated && f >= om.fields.len() {
                    let name = quote(&nf.name);
                    let check = nf.ty.scalar.constraint(&name);
                    add(
                        "nullable_field_appended",
                        if check.is_some() {
                            Risk::LockAndScan
                        } else {
                            Risk::Additive
                        },
                        table,
                        field,
                        true,
                    );
                    writeln!(
                        sql,
                        "ALTER TABLE {} ADD COLUMN {name} {};",
                        qtable(&nm.table),
                        nf.ty.scalar.postgres_type()
                    )
                    .unwrap();
                    if let Some(check) = check {
                        writeln!(
                            sql,
                            "ALTER TABLE {} ADD CONSTRAINT {} CHECK ({check});",
                            qtable(&nm.table),
                            generated("ck", t, f)
                        )
                        .unwrap();
                    }
                }
            }
        }
    }
    // Defense in depth: unknown structural evolution cannot produce SQL.
    if changes.is_empty() {
        changes.push(Change {
            kind: "unclassified_schema_change",
            risk: Risk::Unsupported,
            table: None,
            field: None,
            supported: false,
        });
    }
    sql.push_str("COMMIT;\n");
    let sql = changes.iter().all(|c| c.supported).then_some(sql);
    Diff { changes, sql }
}
