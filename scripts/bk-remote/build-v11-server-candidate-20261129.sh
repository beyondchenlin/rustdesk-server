#!/usr/bin/env bash
set -Eeuo pipefail
TOOLS=/mnt/d/demo2/bk-remote-toolchains
REPO=/mnt/d/demo2/rustdesk-server
REVIEW=/mnt/d/demo2/rustdesk/.local/implementation-20261129/server-review2-20261129-200550
GREEN="$TOOLS/logs/registration-consistency-20261129-green-review2-concurrency"
RUN="$TOOLS/logs/server-v11-candidate-$(date +%Y%m%d-%H%M%S)"
mkdir "$RUN"
printf '%s\n' "$RUN" > "$TOOLS/current-server-v11-candidate-20261129.txt"
exec > >(tee "$RUN/driver.log") 2>&1
trap 'rc=$?; printf "%s\n" "$rc" > "$RUN/exit-code.txt"; date --iso-8601=seconds > "$RUN/finished-at.txt"; echo "SERVER_CANDIDATE_EXIT=$rc"' EXIT
date --iso-8601=seconds > "$RUN/started-at.txt"
export RUSTUP_HOME="$TOOLS/rustup-home" CARGO_HOME="$TOOLS/cargo-home" RUSTUP_TOOLCHAIN=1.98.1
export PATH="$TOOLS/wsl-build-env/bin:$CARGO_HOME/bin:$PATH"
export CARGO_TARGET_DIR=/home/ai/bk-remote-build/server-g4-target CARGO_BUILD_JOBS=1
export CC=x86_64-conda-linux-gnu-cc CXX=x86_64-conda-linux-gnu-c++ AR=x86_64-conda-linux-gnu-ar
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-conda-linux-gnu-cc
export PKG_CONFIG_PATH="$TOOLS/wsl-build-env/lib/pkgconfig" LD_LIBRARY_PATH="$TOOLS/wsl-build-env/lib"
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
export XDG_CONFIG_HOME="$RUN/isolated-config"
exec 9>"$TOOLS/server-v11-build.lock"
flock -n 9 || { echo 'Another server candidate build is running'; exit 1; }
python3 - "$REPO" "$REVIEW" "$GREEN" "$RUN" "$CARGO_TARGET_DIR" <<'PY'
import hashlib,json,pathlib,subprocess,sys,sqlite3,re
repo,review,green,run,target=map(pathlib.Path,sys.argv[1:])
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
m=json.loads((review/'source-manifest.json').read_text())
assert subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()==m['head']
for item in m['files']: assert sha(repo/item['path'])==item['sha256'],item['path']
assert (green/'exit-code.txt').read_text().strip()=='0'
assert sha(target/'debug/hbbs')==json.loads((green/'presence-result.json').read_text())['hbbs_sha256']
(run/'debug-tested').mkdir()
records=[]
for name in ['hbbs','hbbr']:
    p=target/'debug'/name
    out=run/'debug-tested'/name
    out.write_bytes(p.read_bytes());out.chmod(0o755)
    records.append({'name':name,'path':str(out),'sha256':sha(out),'bytes':out.stat().st_size,'original_mtime_ns':p.stat().st_mtime_ns,'mode':'ordinary debug binary; used by final 18/15 protocol run'})
(run/'debug-tested.json').write_text(json.dumps({'green_evidence':str(green),'artifacts':records},indent=2))
raw=subprocess.check_output(['git','-C',str(repo),'ls-files','--recurse-submodules','-z']).decode().split('\0')
allowed=lambda n:n in {'Cargo.toml','Cargo.lock','build.rs','.cargo/config.toml'} or n.startswith(('src/','tests/','libs/hbb_common/','scripts/bk-remote/'))
names={n for n in raw if n and allowed(n)}
names.update(['scripts/bk-remote/run-registration-consistency-20261129.sh','scripts/bk-remote/build-v11-server-candidate-20261129.sh'])
source=run/'source';source.mkdir()
files=[]
for name in sorted(names):
    p=repo/name
    if p.name in {'.env','key.properties','local.properties'} or p.suffix.lower() in {'.db','.sqlite3','.pem','.p12','.pfx','.jks','.keystore'}: raise RuntimeError('Unexpected private input in source scope')
    assert p.is_file() and not p.is_symlink(),name
    data=p.read_bytes();frozen=data.replace(b'\r\n',b'\n') if p.suffix=='.sh' else data
    out=source/name;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(frozen)
    files.append({'path':name,'source_sha256':hashlib.sha256(data).hexdigest(),'snapshot_sha256':hashlib.sha256(frozen).hexdigest()})
for item in files: assert sha(repo/item['path'])==item['source_sha256'],item['path']
manifest={'repository_head':m['head'],'review_tree_sha256':m['tree_sha256'],'submodule_head':subprocess.check_output(['git','-C',str(repo/'libs/hbb_common'),'rev-parse','HEAD'],text=True).strip(),'source_root':str(source),'files':files,'excluded':'runtime .env/database, UI packaging, private credentials, signing material; no runtime private file was read or copied'}
manifest['source_tree_sha256']=hashlib.sha256(json.dumps([(f['path'],f['snapshot_sha256']) for f in files],separators=(',',':')).encode()).hexdigest()
(run/'source-manifest.json').write_text(json.dumps(manifest,indent=2))
# SQL query macros need only the public schema, never an existing runtime database.
schema=re.search(r'sqlx::query!\(\s*"(.*?)"\s*\)',(source/'src/database.rs').read_text(),re.S).group(1)
assert schema.strip().startswith('create table if not exists peer')
with sqlite3.connect(run/'compile-schema.sqlite3') as db:
    db.executescript(schema)
    assert db.execute('select count(*) from peer').fetchone()[0]==0
(run/'compile-schema.sql').write_text(schema)
print('SERVER_REVIEW_AND_DEBUG_ARTIFACTS_VERIFIED')
PY
cd "$RUN/source"
rustc --version --verbose > "$RUN/rustc-version.txt"
cargo --version > "$RUN/cargo-version.txt"
export DATABASE_URL="sqlite://$RUN/compile-schema.sqlite3"
cargo build --locked --offline --release --bins > "$RUN/build.log" 2>&1
mkdir "$RUN/bin-linux-x86_64"
for name in hbbs hbbr rustdesk-utils bk-remote-relayctl; do
    install -m755 "$CARGO_TARGET_DIR/release/$name" "$RUN/bin-linux-x86_64/$name"
    file "$RUN/bin-linux-x86_64/$name"
    env -u LD_LIBRARY_PATH ldd "$RUN/bin-linux-x86_64/$name"
done > "$RUN/binaries-runtime.txt"
if grep -q 'not found' "$RUN/binaries-runtime.txt"; then echo 'Missing runtime dependency'; exit 1; fi
python3 - "$REPO" "$RUN" <<'PY'
import hashlib,json,pathlib,sys
repo,run=map(pathlib.Path,sys.argv[1:]);m=json.loads((run/'source-manifest.json').read_text())
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
for item in m['files']:
    assert sha(repo/item['path'])==item['source_sha256'],item['path']
    assert sha(run/'source'/item['path'])==item['snapshot_sha256'],item['path']
artifacts=[{'name':p.name,'path':str(p),'sha256':sha(p),'bytes':p.stat().st_size} for p in sorted((run/'bin-linux-x86_64').iterdir())]
(run/'candidate.json').write_text(json.dumps({'version':'1.1.17','mode':'release optimized Linux x86_64','source_tree_sha256':m['source_tree_sha256'],'review_tree_sha256':m['review_tree_sha256'],'deployed':False,'verified_production_configuration':False,'protocol_tests':'final debug candidate has 18/15; release protocol result recorded separately','artifacts':artifacts},indent=2))
PY
presence="/home/ai/bk-remote-build/v11-release-presence-$(date +%Y%m%d-%H%M%S)"
python3 scripts/bk-remote/test-native-presence-linux.py --hbbs "$RUN/bin-linux-x86_64/hbbs" --old-hbbs "$TOOLS/logs/relay-g4-release-20261127-205254/bin-linux-x86_64/hbbs" --evidence-root "$presence" --repo-root "$REPO" > "$RUN/presence.log" 2>&1
cp "$presence/result.json" "$RUN/presence-result.json"
relay="/home/ai/bk-remote-build/v11-release-relay-$(date +%Y%m%d-%H%M%S)"
python3 scripts/bk-remote/test-managed-relay-linux.py --bin-root "$RUN/bin-linux-x86_64" --evidence-root "$relay" --repo-root "$REPO" > "$RUN/relay.log" 2>&1
cp "$relay/result.json" "$RUN/relay-result.json"
echo 'SERVER_RELEASE_CANDIDATE_AND_PROTOCOLS_PASS'
