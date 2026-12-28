# Upgrade the GNAP libraries

Start with the [changelog](../CHANGELOG.md) for your version. Before you update a running application, compare its public API calls, saved messages and command-line reports with the new release.

Before upgrading from 0.24.0, [check live and stored replies](token-management.md#upgrade-from-0240) from each authorization server. Include changes to a grant and rotations of a token or key. The server may have acted even if your client cannot read its reply.

Use [the published examples](#rehearse-the-upgrade) to check direct and facade imports. Then [upgrade one application in place](#keep-the-lockfile-and-previous-data) to check whether the new version can read your saved records.

## Upgrade from 0.3.0 or later

Update the facade and every direct SDK requirement together. Check `cargo tree -d` for duplicate SDK crates. A 0.3.0 `gnap-types` value can't pass as the matching type from the 0.8.0 facade.

Keep the old lockfile for comparison. Resolve the new requirements, review the lockfile changes and run your tests with `--locked`.

Repeat these steps at each minor release. The seven role features and `full` remain available. The [API comparison](releasing.md#changes-since-030) covers the additions.

If you parse CLI reports, check the command and finding IDs. The C.2 command first appeared in 0.4.0.

### Migrate a detailed start at 0.7.0

If you use 0.3.0 through 0.6.0, make both changes below when you upgrade to 0.7.0 or later. Earlier versions lack `NameField` and reject the new detailed start.

Change a detailed `interact.start` entry from `{"method":"custom"}` to `{"mode":"custom"}`. Keep string entries, proofs and finish methods as they are. In Rust, the field of `StartMode::Detailed` is still called `method`.

To serialize or deserialize a custom name in `MethodOrObject<T>`, implement `gnap_types::polymorphic::NameField` on your type. Set `const FIELD: &'static str = "method";` to keep the old encoding. For a foreign type, use a local wrapper as in the [example](../compatibility/upgrade.rs).

Coordinate the switch with peers. A peer still on 0.6.0 or earlier can't read the new objects. If an extension already uses `mode`, agree on a new parameter name with its owner first.

Drain pending work and stop the old version. Back up stored requests, migrate only known start objects and then start the new version.

The old binary cannot read the new objects. Preserve revocations and other decisions made since the backup.

## Rehearse the upgrade

Run these commands from the checkout with Rust 1.95.0 installed through rustup.

```bash
python3 -B tools/check_upgrade.py
cargo +1.95.0 run --locked -p gnap-conformance -- c1 --json
```

The [runner](../tools/check_upgrade.py) checks 24 consumers across 0.3.0 through 0.25.0 and the workspace. Each consumer resolves third-party dependencies afresh. Its own lockfile pins the direct and transitive SDK packages.

In newer versions both Serde calls must fail without the trait. A separate project combines the 0.8.0 facade with `gnap-types` 0.3.0. That build must fail at the assignment.

Check that `c1-deny-as-decision` and `c1-deny-client-decision` pass in the local CLI report. The server returns `user_denied`. The client keeps neither access nor a continuation.

This exercise uses synthetic data in memory. Test your own storage and recovery procedures separately.

## Keep the lockfile and previous data

The [example consumer](../compatibility/migration.rs) implements `Policy` and passes a direct `GrantRequest` to the facade. Both the detailed start and the extension survive the JSON round trip.

Start with `gnap` and `gnap-types` pinned to 0.9.0. Enable the facade's `server` and `conformance` features. Save your manifest and lockfile, a representative request and both local CLI reports before each step.

Edit both exact requirements to 0.10.0 in the same manifest. Keep the existing lockfile. Resolve with `cargo metadata --format-version 1 --all-features`, review the diff and run `cargo build --locked`. The request needs no conversion.

Check the producer version in each saved `gnap-conformance/1` report against the version that wrote the file. Compare commands, finding IDs and outcomes across versions. The runner compares each new capture with the [reviewed observations](../tools/normative_profiles.py).

Enable `checkpoint` from 0.10.0 onward. The example stores a pending grant, restores it and checks the five-second wait. A checkpoint omits the surrounding storage records. See [store recovery](architecture.md#store-recovery) for the application responsibilities. There is no 0.9.0 checkpoint reader. Keep backups and plan how to preserve newer decisions before any downgrade.

Repeat both edits for each release from 0.11.0 through 0.25.0. The command below checks all seventeen versions with Rust 1.95.0. Save its results outside the checkout.

```bash
logs=$(mktemp -d)
python3 -B tools/check_migration.py --output "$logs/published"
```

The [runner](../tools/check_migration.py) first tries a copy with only the facade upgraded. The assignment must fail with Rust error E0308. Each successful step reads every earlier generation and retains the manifests, lockfiles, JSON and available checkpoints.

A failed run can leave partial evidence. Check the exit status and save the log with the output.

### Check the restored grant

From 0.18, each writer saves an application record in `export.json`. Its `export/1` envelope holds the writer version, a request with an extension, the refusal code and a terminal grant checkpoint. Each reader evaluates the typed decision again and checks that the restored grant refuses a start that succeeds on a fresh grant.

Every later reader tries ten changes to private copies of each earlier export. For example, it must report a missing file, a changed destination, a malformed checkpoint or a checkpoint that restores a pending grant. The original must still pass.

The reader checks the restored grant's state and behavior. Different valid checkpoints can give the same result. The runner compares file digests separately to confirm that earlier records stay unchanged.

The [CLI checks](cli-compatibility.md#rehearse-the-transition) separately exercise both reports. They check that the reader accepts compatible additions and rejects incompatible changes to the report format.

The envelope belongs to this application. It excludes live keys, token storage, database indexes, concurrent writes and recovery across a process interruption. Test those paths with your own storage. The [separate SQLite exercises](durable-consumers.md) show how to compare committed results.

## Rehearse a private candidate

The [migration runner](../tools/check_migration.py) checks published versions through 0.25.0. No later candidate is configured. The runner rejects `--stage` until you select a candidate in `CANDIDATE`. The [inventory tests](../tools/tests/test_migration_lock.py) keep any future candidate separate from the published sequence.

Once you select a candidate, repeat both edits against the [prepared directory source](releasing.md#test-the-unpacked-crates). Use a stage outside the checkout with `build/package/*.crate`, `vendor/` and `inventory.json`.

In the inventory array, list each of the twelve SDK archives by package `name` and hexadecimal `sha256`. Set `revision` to the full commit embedded in the archives.

These SDK steps require no third-party dependency changes. Cargo can silently select older patches when the staged workspace lacks the consumer’s locked versions. The runner reports every added or removed package version, source and checksum outside the SDK and stops on any difference. Keep the failed log and review the differences.

In another copy, the runner adds the verified `gnap-types` and `gnap-registry` packages from the last published step. It advances only the facade. Expect a single E0308 at the `GrantRequest` assignment.

The runner then aligns the direct dependency and checks the same program in the same offline Cargo environment. This diagnostic leaves your original stage and the application history untouched.

Keep all seventeen lockfiles from the same published run. The candidate run starts from its 0.9.0 lockfile with `--locked` and verifies that the file stays byte-identical through that first step. Use the same seed with both toolchains.

Prepare a private copy of the stage for the migration. Set `stage` to that copy. Add any missing third-party packages from the published consumer’s lockfile without replacing existing files. Run these commands from the repository root after the published run above.

```bash
consumer=$(mktemp -d)
mkdir "$consumer/src"
cp "$logs/published/0.25.0/Cargo.toml" "$logs/published/0.25.0/Cargo.lock" "$consumer/"
cp compatibility/migration.rs "$consumer/src/main.rs"
cargo +1.95.0 vendor --offline --locked --versioned-dirs \
  --manifest-path "$consumer/Cargo.toml" "$consumer/vendor"
for package in "$consumer"/vendor/*; do
  name=$(basename "$package")
  case "$name" in gnap-*) continue ;; esac
  if [ ! -e "$stage/vendor/$name" ]; then
    cp -R "$package" "$stage/vendor/"
  fi
done
python3 -B tools/check_migration.py --stage "$stage" --revision "$revision" \
  --seed-lock "$logs/published/0.9.0/Cargo.lock" --output "$logs/candidate"
```

Repeat with `--toolchain 1.98.0` and a new output directory. Both runs replay the seventeen published steps and build the candidate offline with a fresh Cargo home and target directory. The consumer must resolve all ten SDK dependencies from the prepared source.

These observations cover the synthetic application and its saved forms. Test your own adapters and data before switching.
