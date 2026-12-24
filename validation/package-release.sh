#!/usr/bin/env bash
# Create a private source + executable + git history development snapshot.
# No network publication. Run from a clean, committed working tree on Linux x86-64.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
[[ -z "$(git status --porcelain)" ]] || { echo "Commit all intended source before packaging" >&2; exit 1; }
version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
name="Xeo-$version"
archive="${1:-$root/../$name-bootstrap.tar.gz}"
mkdir -p validation/results
cargo test --offline --locked > validation/results/package-cargo.txt 2>&1
cargo build --release --offline --locked >> validation/results/package-cargo.txt 2>&1
staging="$(mktemp -d)"
verification="$(mktemp -d)"
trap 'rm -rf "$staging" "$verification"' EXIT
mkdir "$staging/$name"
git archive HEAD | tar -xf - -C "$staging/$name"
prebuilt="$staging/$name/prebuilt-linux-x86_64"
evidence="$staging/$name/validation/evidence"
mkdir -p "$prebuilt/examples" "$evidence"
cp target/release/xeo target/release/xeoc "$prebuilt/"
mapfile -t sources < <(git ls-files "examples/*.xeo" | LC_ALL=C sort)
for source in "${sources[@]}"; do
  # This example has no standalone executable or schema-only artifact. The
  # mandatory postgresql_native_acceptance.py harness executes the exact source
  # through the optional broker, in both original and pristine rebuild.
  if [[ "$source" == examples/postgresql_native/* || "$source" == examples/postgresql_native_handler/* || "$source" == examples/postgresql_native_transaction/* || "$source" == examples/postgresql_native_rollback/* || "$source" == examples/postgresql_native_staged/* || "$source" == examples/postgresql_native_mixed/* || "$source" == examples/postgresql_native_plan/* || "$source" == examples/postgresql_native_tenant/* || "$source" == examples/postgresql_native_outbox/* || "$source" == examples/postgresql_native_update/* || "$source" == examples/postgresql_native_version/* || "$source" == examples/postgresql_native_verified/* || "$source" == examples/postgresql_native_verified_pair/* || "$source" == examples/postgresql_native_verified_version/* || "$source" == examples/postgresql_native_verified_row/* || "$source" == examples/postgresql_native_verified_conservation/* || "$source" == examples/postgresql_native_verified_conservation_checked/* || "$source" == examples/postgresql_native_input/* || "$source" == examples/postgresql_native_input_computed/* || "$source" == examples/postgresql_native_input_verified/* || "$source" == examples/postgresql_native_input_verified_pair/* || "$source" == examples/postgresql_native_input_relational/* || "$source" == examples/postgresql_native_input_relational_row/* || "$source" == examples/postgresql_native_input_relational_transfer/* || "$source" == examples/postgresql_native_input_read/* || "$source" == examples/postgresql_native_input_optional_read/* || "$source" == examples/postgresql_native_input_record_read/* || "$source" == examples/postgresql_native_input_nullable_record_read/* ]]; then continue; fi
  stem="$(basename "$source" .xeo)"
  source_dir="$(dirname "$source")"
  rel_dir="${source_dir#examples}"
  mkdir -p "$prebuilt/examples$rel_dir"
  if [[ "$source" == examples/postgresql_schema/* || "$source" == examples/postgresql_queries/* || "$source" == examples/postgresql_atomic_writes/* || "$source" == examples/postgresql_mixed_transaction/* || "$source" == examples/postgresql_transaction_plan/* || "$source" == examples/postgresql_tenant_schema/* || "$source" == examples/postgresql_tenant_runtime/* || "$source" == examples/postgresql_migration/* || "$source" == examples/postgresql_tenant_migration/* || "$source" == examples/postgresql_outbox/* || "$source" == examples/postgresql_outbox_delivery/* || "$source" == examples/postgresql_update/* || "$source" == examples/postgresql_version/* ]]; then
    target/release/xeo db generate "$source"
    cp "$source_dir/build/$stem"{.schema.sql,.schema.json,.database.json} "$prebuilt/examples$rel_dir/"
    continue
  fi
  target/release/xeo build "$source"
  cp "$source_dir/build/$stem"{,.security.json,.verification.json,.sbom.json,.provenance.json} "$prebuilt/examples$rel_dir/"
  if [[ "$source" == examples/static_site/* ]]; then cp "$source_dir/build/$stem.assets.json" "$prebuilt/examples$rel_dir/"; fi
done
for test in validation/*acceptance.py; do
  stem="$(basename "$test" .py)"
  python3 "$test" --compiler target/release/xeo --report "$evidence/$stem.json" | tail -1
done
git bundle create "$staging/$name/xeo-history.bundle" --all
(cd "$prebuilt" && { sha256sum xeo xeoc; find examples -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; } > SHA256SUMS)
tar -czf "$archive" -C "$staging" "$name"
sha256sum "$archive"
tar -xzf "$archive" -C "$verification"
cd "$verification/$name"
cargo test --offline --locked > "$root/validation/results/rebuilt-cargo.txt" 2>&1
cargo build --release --offline --locked >> "$root/validation/results/rebuilt-cargo.txt" 2>&1
for source in "${sources[@]}"; do
  # This example has no standalone executable or schema-only artifact. The
  # mandatory postgresql_native_acceptance.py harness executes the exact source
  # through the optional broker, in both original and pristine rebuild.
  if [[ "$source" == examples/postgresql_native/* || "$source" == examples/postgresql_native_handler/* || "$source" == examples/postgresql_native_transaction/* || "$source" == examples/postgresql_native_rollback/* || "$source" == examples/postgresql_native_staged/* || "$source" == examples/postgresql_native_mixed/* || "$source" == examples/postgresql_native_plan/* || "$source" == examples/postgresql_native_tenant/* || "$source" == examples/postgresql_native_outbox/* || "$source" == examples/postgresql_native_update/* || "$source" == examples/postgresql_native_version/* || "$source" == examples/postgresql_native_verified/* || "$source" == examples/postgresql_native_verified_pair/* || "$source" == examples/postgresql_native_verified_version/* || "$source" == examples/postgresql_native_verified_row/* || "$source" == examples/postgresql_native_verified_conservation/* || "$source" == examples/postgresql_native_verified_conservation_checked/* || "$source" == examples/postgresql_native_input/* || "$source" == examples/postgresql_native_input_computed/* || "$source" == examples/postgresql_native_input_verified/* || "$source" == examples/postgresql_native_input_verified_pair/* || "$source" == examples/postgresql_native_input_relational/* || "$source" == examples/postgresql_native_input_relational_row/* || "$source" == examples/postgresql_native_input_relational_transfer/* || "$source" == examples/postgresql_native_input_read/* || "$source" == examples/postgresql_native_input_optional_read/* || "$source" == examples/postgresql_native_input_record_read/* || "$source" == examples/postgresql_native_input_nullable_record_read/* ]]; then continue; fi
  stem="$(basename "$source" .xeo)"
  source_dir="$(dirname "$source")"
  rel_dir="${source_dir#examples}"
  if [[ "$source" == examples/postgresql_schema/* || "$source" == examples/postgresql_queries/* || "$source" == examples/postgresql_atomic_writes/* || "$source" == examples/postgresql_mixed_transaction/* || "$source" == examples/postgresql_transaction_plan/* || "$source" == examples/postgresql_tenant_schema/* || "$source" == examples/postgresql_tenant_runtime/* || "$source" == examples/postgresql_migration/* || "$source" == examples/postgresql_tenant_migration/* || "$source" == examples/postgresql_outbox/* || "$source" == examples/postgresql_outbox_delivery/* || "$source" == examples/postgresql_update/* || "$source" == examples/postgresql_version/* ]]; then
    target/release/xeo db generate "$source"
    for suffix in .schema.sql .schema.json .database.json; do
      cmp "$source_dir/build/$stem$suffix" "prebuilt-linux-x86_64/examples$rel_dir/$stem$suffix"
    done
    continue
  fi
  target/release/xeo build "$source"
  cmp "$source_dir/build/$stem" "prebuilt-linux-x86_64/examples$rel_dir/$stem"
  if [[ "$source" == examples/static_site/* ]]; then cmp "$source_dir/build/$stem.assets.json" "prebuilt-linux-x86_64/examples$rel_dir/$stem.assets.json"; fi
  # Network examples are exercised by listener_acceptance.py, http_acceptance.py, embedded_html_acceptance.py, sequential_html_acceptance.py, static_site_acceptance.py.
  if [[ "$source" != examples/loopback/* && "$source" != examples/http_loopback/* && "$source" != examples/embedded_html/* && "$source" != examples/sequential_html/* && "$source" != examples/static_site/* ]]; then "$source_dir/build/$stem"; fi
done
for test in validation/*acceptance.py; do
  stem="$(basename "$test" .py)"
  python3 "$test" --compiler target/release/xeo --report "$root/validation/results/rebuilt-$stem.json" | tail -1
done
(cd prebuilt-linux-x86_64 && sha256sum --check SHA256SUMS)
git -C "$root" bundle verify "$verification/$name/xeo-history.bundle"
echo "Exact package rebuilt and validated: $version"
