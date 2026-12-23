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
for source in examples/*.xeo; do
  stem="$(basename "$source" .xeo)"
  target/release/xeo build "$source"
  cp "examples/build/$stem"{,.security.json,.verification.json,.sbom.json,.provenance.json} "$prebuilt/examples/"
done
for test in validation/*acceptance.py; do
  stem="$(basename "$test" .py)"
  python3 "$test" --compiler target/release/xeo --report "$evidence/$stem.json" | tail -1
done
git bundle create "$staging/$name/xeo-history.bundle" --all
(cd "$prebuilt" && sha256sum xeo xeoc examples/* > SHA256SUMS)
tar -czf "$archive" -C "$staging" "$name"
sha256sum "$archive"
tar -xzf "$archive" -C "$verification"
cd "$verification/$name"
cargo test --offline --locked > "$root/validation/results/rebuilt-cargo.txt" 2>&1
cargo build --release --offline --locked >> "$root/validation/results/rebuilt-cargo.txt" 2>&1
for source in examples/*.xeo; do
  stem="$(basename "$source" .xeo)"
  target/release/xeo build "$source"
  cmp "examples/build/$stem" "prebuilt-linux-x86_64/examples/$stem"
  "examples/build/$stem"
done
for test in validation/*acceptance.py; do
  stem="$(basename "$test" .py)"
  python3 "$test" --compiler target/release/xeo --report "$root/validation/results/rebuilt-$stem.json" | tail -1
done
(cd prebuilt-linux-x86_64 && sha256sum --check SHA256SUMS)
git -C "$root" bundle verify "$verification/$name/xeo-history.bundle"
echo "Exact package rebuilt and validated: $version"
