#!/usr/bin/env bash
set -Eeuo pipefail
phase="${1:?red or green required}"
TOOLS=/mnt/d/demo2/bk-remote-toolchains
REPO=/mnt/d/demo2/rustdesk-server
[[ "$phase" == red || "$phase" == green ]]
run_tag="${2:-$(date +%Y%m%d-%H%M%S)}"
[[ "$run_tag" =~ ^[A-Za-z0-9_-]+$ ]]
EVIDENCE="$TOOLS/logs/registration-consistency-20261129-$phase-$run_tag"
# Never overwrite a previous red/green result while making a new run.
mkdir "$EVIDENCE"
exec > "$EVIDENCE/driver.log" 2>&1
trap 'code=$?; printf "%s\n" "$code" > "$EVIDENCE/exit-code.txt"; date --iso-8601=seconds > "$EVIDENCE/finished-at.txt"' EXIT
export RUSTUP_HOME="$TOOLS/rustup-home"
export CARGO_HOME="$TOOLS/cargo-home"
export RUSTUP_TOOLCHAIN=1.98.1
export PATH="$TOOLS/wsl-build-env/bin:$CARGO_HOME/bin:$PATH"
export CARGO_TARGET_DIR=/home/ai/bk-remote-build/server-g4-target
export CARGO_BUILD_JOBS=2
export CC=x86_64-conda-linux-gnu-cc
export CXX=x86_64-conda-linux-gnu-c++
export AR=x86_64-conda-linux-gnu-ar
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-conda-linux-gnu-cc
export PKG_CONFIG_PATH="$TOOLS/wsl-build-env/lib/pkgconfig"
export LD_LIBRARY_PATH="$TOOLS/wsl-build-env/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PYTHONDONTWRITEBYTECODE=1
export XDG_CONFIG_HOME=/home/ai/bk-remote-build/registration-consistency-config
export RUST_TEST_THREADS=2
cd "$REPO"
date --iso-8601=seconds > "$EVIDENCE/started-at.txt"
git rev-parse HEAD > "$EVIDENCE/source-head.txt"
git diff --binary -- src/peer.rs src/rendezvous_server.rs scripts/bk-remote/test-native-presence-linux.py > "$EVIDENCE/source.patch"
sha256sum Cargo.lock db_v2.sqlite3 > "$EVIDENCE/preserved-inputs.sha256"
if [[ "$phase" == red ]]; then
  set +e
  cargo test --locked --offline --lib peer::tests -- --nocapture > "$EVIDENCE/test.log" 2>&1
  code=$?
  set -e
  printf "%s\n" "$code" > "$EVIDENCE/test-exit-code.txt"
  tail -45 "$EVIDENCE/test.log"
  exit "$code"
fi
[[ "$phase" == green ]]
cargo test --locked --offline --workspace > "$EVIDENCE/test.log" 2>&1
cargo build --locked --offline --bins > "$EVIDENCE/build.log" 2>&1
sha256sum -c "$EVIDENCE/preserved-inputs.sha256" > "$EVIDENCE/preserved-after-build.log"
presence="/home/ai/bk-remote-build/registration-consistency-presence-$(date +%Y%m%d-%H%M%S)"
python3 scripts/bk-remote/test-native-presence-linux.py --hbbs "$CARGO_TARGET_DIR/debug/hbbs" --old-hbbs "$TOOLS/logs/relay-g4-release-20261127-205254/bin-linux-x86_64/hbbs" --evidence-root "$presence" --repo-root "$REPO" > "$EVIDENCE/presence.log" 2>&1
cp "$presence/result.json" "$EVIDENCE/presence-result.json"
printf "%s\n" "$presence" > "$EVIDENCE/presence-path.txt"
relay="/home/ai/bk-remote-build/registration-consistency-relay-$(date +%Y%m%d-%H%M%S)"
python3 scripts/bk-remote/test-managed-relay-linux.py --bin-root "$CARGO_TARGET_DIR/debug" --evidence-root "$relay" --repo-root "$REPO" > "$EVIDENCE/relay.log" 2>&1
cp "$relay/result.json" "$EVIDENCE/relay-result.json"
printf "%s\n" "$relay" > "$EVIDENCE/relay-path.txt"
sha256sum -c "$EVIDENCE/preserved-inputs.sha256" > "$EVIDENCE/final-preserved-inputs.log"
git diff --check > "$EVIDENCE/diff-check.log"
tail -30 "$EVIDENCE/test.log"
cat "$EVIDENCE/presence-result.json" "$EVIDENCE/relay-result.json"
