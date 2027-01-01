"""Release checks invoked by check_consumer.py --migration. Only uses disposable projects."""
import hashlib
import json
import re
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from pathlib import Path


# Every frozen host must run unchanged. None denotes the per-module
# maintenance versions recorded in the release report.
SOURCE_COMPATIBLE = ("v1.0.0-rc.2", "v1.0.0-rc.1", "v0.10.2", "v0.10.1", "v0.10.0")
BASELINES = (*SOURCE_COMPATIBLE, "v0.9.0", "v0.8.0", "v0.7.0", "v0.6.1", "v0.6.0",
             "v0.5.0", "v0.4.0", "v0.3.0", "v0.2.0", None)


def run(go, env, core, stable, current):
    source_compatible = stable[core] in SOURCE_COMPATIBLE
    previous_release = source_compatible or stable[core] == "v0.9.0"
    in_place = previous_release or stable[core] == "v0.8.0"
    domain_api = in_place or stable[core] in ("v0.6.0", "v0.6.1", "v0.7.0")
    grouped = domain_api or stable[core] in ("v0.4.0", "v0.5.0")
    shared_ui = grouped or stable[core] == "v0.3.0"
    maintenance = stable[core].startswith("v0.1.")
    fixtures = Path(__file__).parent / "testdata/migration"
    with tempfile.TemporaryDirectory(prefix="authxly-migration-") as tmp:
        root = Path(tmp).resolve()

        def project(name, versions):
            work = root / name
            work.mkdir()
            subprocess.run([go, "mod", "init", "example.org/host"], cwd=work, env=env,
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            subprocess.run([go, "mod", "edit", *(f"-require={k}@{v}" for k, v in versions.items())],
                           cwd=work, env=env, check=True)
            return work

        def selected(work, expected):
            for module, version in expected.items():
                actual = json.loads(subprocess.check_output([go, "list", "-mod=readonly", "-m", "-json", module],
                                                            cwd=work, env=env))
                if actual.get("Replace") or actual["Version"] != version:
                    raise SystemExit(f"{module}: expected {version}, got {actual.get('Version')}")

        def build(work, args, reject=None):
            result = subprocess.run([go, *args], cwd=work, env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if reject and result.returncode and (match := re.search(reject, result.stdout)):
                print("  expected build rejection:", match[0], flush=True)
                return
            if result.returncode or reject:
                raise SystemExit(f"{work.name}: unexpected build result\n{result.stdout}")

        # Check the actual Go selection in both directions. Never force a downgrade via replace.
        errors = {
            "contrib/authzly": r"missing method Decide",
            "contrib/fosite": r"undefined: ax\.(LookupClient|ClientAuthenticator)|h\.(LookupClient|AuthenticateClient) undefined",
            "contrib/oidcclient": r"undefined: ax\.Update|has no field or method (Get|Set|Delete)",
            "contrib/zitadel": r"undefined: ax\.Update|has no field or method (Get|Delete|AuthenticateClient)",
            "storage/db": r"undefined: ax\.Update|does not implement (authxly|ax)\.(Store|Tx)",
            "storage/rdb": r"undefined: ax\.Update|does not implement (authxly|ax)\.(Store|Tx)",
        }
        # Policy.Decide and the shared interaction API changed in v0.3.
        if not maintenance:
            errors = {
                "contrib/authzly": errors["contrib/authzly"],
                "contrib/fosite": r"undefined: ax\.(Consent|LoginRequest)\b|h\.(BeginLogin|Consent) undefined",
                "contrib/oidcclient": r"undefined: ax\.LoginRequest",
                "contrib/zitadel": r"undefined: ax\.(Consent|LoginRequest)\b",
            }
        if shared_ui:
            errors = {}
        for adapter in (() if grouped else ("contrib/fosite", "contrib/zitadel")):
            removed = (r"undefined: ax\.(Provider|Routes|Decorator)|"
                       r"has no field or method (UI|Login|Policy|Status|EndSession|Refresh|Device|PAR)\b")
            errors[adapter] = f"{errors[adapter]}|{removed}" if adapter in errors else removed
        if grouped and stable[core] != "v0.7.0":
            # PublishExchange returns ExchangeResult instead of bool in v0.7.
            errors["contrib/fosite"] = r"operator ! not defined on issued|invalid operation: !issued"
        # The domain port replaced raw Reader/Tx operations in v0.6.
        for adapter in (() if domain_api else ("storage/db", "storage/rdb", "contrib/oidcclient", "contrib/zitadel")):
            changes = (r"has no field or method (Get|Set|Delete)\b|"
                       r"does not implement (authxly|ax)\.(Reader|Tx|Store)\b|"
                       r"missing method (Grant|ActivateGrant|DeleteExpired)\b")
            errors[adapter] = f"{errors[adapter]}|{changes}" if adapter in errors else changes
        if domain_api and not in_place:
            # Native queues and expiry changed the low-level backend interface.
            for adapter in ("storage/db", "storage/rdb"):
                errors[adapter] = r"does not implement kv\.(Backend|Reader|Tx)|wrong type for method (Update|View)|missing method (Select|Count|Expire)"
        for adapter in ("contrib/fosite", "contrib/zitadel"):
            # The root package no longer exports protocol issuance primitives.
            changed = (r"undefined: (?:ax|authxly)\.(?:Ledger|ClientView|AccessToken|RefreshIssue|Rotation|Dependencies|Extensions)|"
                       r"cannot use .*Prompt|.*Prompt has no field or method (?:Action|CSRF)|"
                       r"too many arguments in call to .*\.(?:Get|Approve|Deny)")
            errors[adapter] = f"{errors[adapter]}|{changed}" if adapter in errors else changed
        # Go validates the actual selected versions. Only errors from a changed
        # ID, constructor or a retired dependency contract qualify as a mismatch.
        changed_id = (r"mismatched types .*?(?:ClientID|SubjectID|SessionRef|InteractionID)|"
                      r"cannot use .*?(?:ClientID|SubjectID|SessionRef|InteractionID).*? as |"
                      r"as .*?(?:ClientID|SubjectID|SessionRef|InteractionID) value|"
                      r"undefined: ax\.(?:Job|Claim|QueueReader|QueueTx|QueueQuery|StateReader|StateTx|Digest|Token|Activation|GrantRevocation|ConsentState|Confirmation|KindCode)\b|"
                      r"assignment mismatch: 1 variable but kv.New returns 2 values")
        for adapter in ("contrib/authnly", "contrib/authzly", "contrib/oidcclient",
                        "contrib/fosite", "contrib/zitadel", "storage/db", "storage/rdb"):
            errors[adapter] = f"{errors[adapter]}|{changed_id}" if adapter in errors else changed_id
        if source_compatible:
            # Every v0.10.x and RC pairing must build. Never classify a failed
            # build as expected merely because an older baseline rejects it.
            errors.clear()
        for module, old in stable.items():
            if module == core:
                continue
            path = module.removeprefix(core + "/")
            for legacy in (True, False):
                requested = {core: current if legacy else stable[core], module: old if legacy else current}
                work = project(path.replace("/", "-") + ("-old" if legacy else "-new"), requested)
                (work / "probe.go").write_text(f'package host\nimport _ "{module}"\n')
                incompatible = errors.get(path) if legacy else None
                build(work, ["build", "-race", "-mod=mod", "."], incompatible)
                selected(work, {core: current, module: requested[module]})
                print(path, requested[module], "requested core", requested[core], "selected", current,
                      "expected incompatibility" if incompatible else "build OK", flush=True)

        # An upgraded storage module can also pull the new core under an old provider.
        fosite, db = core + "/contrib/fosite", core + "/storage/db"
        for legacy in (True, False):
            versions = {fosite: stable[fosite] if legacy else current, db: current if legacy else stable[db]}
            work = project(f"fosite-db-{legacy}", versions)
            (work / "probe.go").write_text(f'package host\nimport (_ "{fosite}"; _ "{db}")\n')
            build(work, ["build", "-race", "-mod=mod", "."], errors.get("contrib/fosite") if legacy else None)
            selected(work, {core: current, db: current, fosite: versions[fosite]})
            print("fosite", versions[fosite], "requested db", versions[db], "selected db and core", current)

        # Only hosts older than v0.4 need source edits for grouped dependencies.
        host = project("host", stable)
        previous = "current.go" if shared_ui else ("legacy.go" if maintenance else "v020.go")
        baseline = stable[core] if grouped else "v0.3.0"

        def fixture(name, old):
            if old:
                return subprocess.check_output(["git", "show", f"refs/tags/{baseline}:scripts/testdata/migration/{name}"], cwd=fixtures)
            return (fixtures / name).read_bytes()

        def previous_host(phase, binary="old", work=root):
            result = subprocess.run([root / binary, "-test.run=^(TestPreviousHost|TestLogoutFailure|Example_service)$",
                                     "-test.v", "-test.timeout=45s"], cwd=work, env=dict(env, AX_PHASE=phase),
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode or any(f"--- PASS: {case} " not in result.stdout
                                        for case in ("TestPreviousHost","TestLogoutFailure","Example_service")):
                raise SystemExit(f"{stable[core]} {phase} failed\n{result.stdout}")
            if phase == "recover":
                print(next(line.strip() for line in result.stdout.splitlines() if "administrative logout:" in line))
            print("PASS", binary, phase, flush=True)

        for legacy in (True, False):
            tag = stable[core] if legacy else current
            versions = stable if legacy else dict.fromkeys(stable, current)
            if not legacy:
                subprocess.run([go, "mod", "edit", *(f"-require={k}@{v}" for k, v in versions.items())],
                               cwd=host, env=env, check=True)
                if source_compatible:
                    # Run the unchanged host with only its dependencies upgraded.
                    # Keep its database and handoff file apart from the real cutover.
                    build(host, ["test", "-race", "-mod=mod", "-c", "-o", str(root / "unchanged"), "."])
                    selected(host, versions)
                    previous_host("seed", "unchanged", host)
                    previous_host("before", "unchanged", host)
                    print("PASS", stable[core], "host source unchanged", flush=True)
                else:
                    build(host, ["test", "-race", "-mod=mod", "-run", "^$", "."],
                          r"undefined: (?:ax|authxly)\.(?:Ledger|ClientView|Consent|Update|Namespace|ProtectStore|Dependencies|Extensions)|"
                          r"undefined: (?:f|fosite)\.Client|assignment mismatch: 1 variable but db.New returns 2 values|cannot use .*Prompt|unknown field (?:Login|Status|Refresh|EndSession|AllowService|GrantIssued|UI|Consent|Device|Policy)\b|"
                          r"has no field or method (?:Set|Get|Delete|UI|LookupClient|Consent)\b|too many arguments in call to fosite.NewService")
            name = "old" if legacy else "new"
            (host / "host_test.go").write_bytes(fixture("host_test.go", legacy))
            (host / "directory.go").write_bytes(fixture(previous if legacy else "current.go", legacy))
            if not legacy or not maintenance:
                (host / "registration.go").write_bytes(fixture("registration.go", legacy))
            if in_place:
                files = ["rollback08_test.go"]
                if previous_release:
                    files = ["previous_test.go", "rollback10_test.go" if source_compatible else "rollback09_test.go"]
                for file in files:
                    if legacy:
                        # The v0.10.1+ tags include their own handoff probes.
                        has_probe = source_compatible and stable[core] != "v0.10.0"
                        (host / file).write_bytes(fixture(file, has_probe))
                    else:
                        (host / file).unlink()
            for path in ("examples/service_test.go", "scripts/testdata/logout_test.go",
                         "scripts/testdata/zitadel/provider_test.go"):
                # Only the legacy examples need the old API. The current
                # host uses this checkout's tests, never its library source.
                data = (subprocess.check_output(["git", "show", f"refs/tags/{tag}:{path}"], cwd=fixtures)
                        if legacy else (fixtures.parents[2] / path).read_bytes())
                (host / Path(path).name).write_bytes(data)
            build(host, ["list", "-mod=mod", "-test", "-deps", "."])
            selected(host, versions)
            build(host, ["test", "-mod=readonly", "-race", "-c", "-o", str(root / name), "."])
            subprocess.run([go, "mod", "verify"], cwd=host, env=env, check=True)
            print("built", name, tag, "without replacements", flush=True)

        def exercise(binary, partition, phase):
            result = subprocess.run([root / binary, "-test.skip=^TestRollback08$", "-test.v", "-test.timeout=45s"], cwd=root,
                                    env=dict(env, AX_PHASE=phase, AX_PARTITION=partition),
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode or any(f"--- PASS: {name} " not in result.stdout
                                        for name in ("TestCutover", "TestLogoutFailure", "Example_service")):
                raise SystemExit(f"{binary} {phase} failed\n{result.stdout}")
            if phase == "recover":
                summary = next(line.strip() for line in result.stdout.splitlines() if "administrative logout:" in line)
                print(summary, flush=True)
            print("PASS", binary, phase, flush=True)

        if previous_release:
            previous_host("seed")
            frozen = (root / "old.db").read_bytes()
            exercise("new", "old", "trial09")
            if frozen != (root / "old.db").read_bytes():
                raise RuntimeError("read-only in-place trial changed data")
            previous_host("before")
            exercise("new", "old", "live09")
            previous_host("recover")
            return

        exercise("old", "old", "seed")
        if in_place:
            # Only one process uses the database at any time. No copies or schema rewrite.
            exercise("new", "old", "trial08")
            exercise("old", "old", "rollback")
            exercise("new", "old", "live08")
            result = subprocess.run([root / "old", "-test.run=^TestRollback08$", "-test.v"], cwd=root,
                                    env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            print(result.stdout, end="", flush=True)
            if result.returncode or "--- PASS: TestRollback08 " not in result.stdout:
                raise SystemExit("v0.8.0 rollback verification failed")
            return

        # Stop each binary before handing off. The trial partition never goes live.
        exercise("new", "trial", "init")
        transfer(root, "old", "trial", "frozen", maintenance)
        trial = (root / "trial.db").read_bytes()
        exercise("new", "trial", "trial")
        if trial != (root / "trial.db").read_bytes():
            raise RuntimeError("trial partition changed before rollback")
        exercise("old", "old", "rollback")
        exercise("new", "new", "init")
        transfer(root, "old", "new", "retired", maintenance)
        exercise("new", "new", "live")
        exercise("old", "old", "reject-stale")
        # Older workers would ignore RetryAt or overlook the dead-letter queue.
        # Leave the known-good recovery source untouched during refusal tests.
        for state in ("deferred", "dead"):
            with closing(sqlite3.connect((root / "new.db").as_uri() + "?mode=ro", uri=True)) as src:
                with closing(sqlite3.connect(root / f"{state}.db")) as dst:
                    src.backup(dst)
            exercise("new", state, state)
            try:
                transfer(root, state, "recovered", "new-frozen", maintenance)
            except PendingDelivery as err:
                if str(err) != state or (root / "recovered.db").exists():
                    raise
                print("BLOCKED downgrade before import:", state, flush=True)
            else:
                raise RuntimeError(f"downgrade accepted {state} event")
        transfer(root, "new", "recovered", "new-frozen", maintenance)
        exercise("old", "recovered", "recover")


class PendingDelivery(RuntimeError):
    """The previous worker cannot preserve this delivery state."""


QUEUES = {"work/event/": "events", "work/end/": "sessions",
          "bcl/": "notifications", "work/dead/": "dead"}
UNSET = -(1 << 63)


def read_legacy(rows):
    """The fixture freezes old workers and drains outstanding retries first."""
    jobs = []
    for prefix, queue in QUEUES.items():
        head = int(rows.get(prefix + "head", b"0"))
        tail = int(rows.get(prefix + "tail", b"0"))
        if not 0 <= head <= tail:
            raise RuntimeError("invalid queue bounds")
        for index in range(head, tail):
            key = prefix + str(index)
            item = json.loads(rows[key])
            if item.get("Owner") or item.get("RetryAt"):
                raise PendingDelivery("leased or deferred source job")
            payload = json.dumps(item, separators=(",", ":")).encode()
            job_id = hashlib.sha256(key.encode()).hexdigest()
            jobs.append((queue, index - head + 1, job_id, payload))
    return jobs


def read_native(src, data):
    for prefix, queue in QUEUES.items():
        jobs = src.execute("select v,ready,owner from authxly_kv_jobs where ns='' and q=? order by seq", (queue,))
        for n, (payload, ready, owner) in enumerate(jobs):
            if queue == "dead":
                raise PendingDelivery("dead")
            if ready != UNSET or owner:
                raise PendingDelivery("deferred")
            data[prefix + str(n)] = payload
            data[prefix + "tail"] = str(n + 1).encode()


def transfer(root, source, target, checkpoint, maintenance):
    """Offline, single-namespace, unencrypted SQLite fixture only."""
    downgrade = target == "recovered"
    with closing(sqlite3.connect((root / f"{source}.db").as_uri() + "?mode=ro", uri=True)) as src:
        if src.execute("pragma integrity_check").fetchone() != ("ok",):
            raise RuntimeError("source integrity check failed")
        if downgrade and (src.execute("select 1 from authxly_kv where ns!=''").fetchone()
                          or src.execute("select 1 from authxly_kv_jobs where ns!='' or q not in ('events','sessions','notifications','dead')").fetchone()):
            raise RuntimeError("unexpected partition or queue")
        rows = dict(src.execute("select k, v from authxly_kv"))
        if rows.get("checkpoint") != checkpoint.encode():
            raise RuntimeError("unexpected checkpoint")
        if any(key.startswith("dpop/") for key in rows):
            raise RuntimeError("drain the proof replay window before transfer")
        keep = ("client/", "csec/", "link/", "subject/", "f/", "archive/", "receipt/", "effect/",
                "logout/", "logout_pending/", "sp/", "settings/")
        data = {k: v for k, v in rows.items() if k.startswith(keep)}
        if downgrade:
            read_native(src, data)
        else:
            jobs = read_legacy(rows)
    if {k for k in data if k.startswith("client/")} != {"client/web", "client/disabled"}:
        raise RuntimeError("unreviewed client inventory")
    grants = ["authorization_code", "refresh_token", "client_credentials",
              "urn:ietf:params:oauth:grant-type:device_code"]
    for key in ("client/web", "client/disabled"):
        client = json.loads(data[key])
        if not maintenance:
            if client["GrantTypes"] != grants:
                raise RuntimeError("unexpected registered grant types")
            continue  # Preserve the exact registration bytes in both directions.
        if target == "recovered":
            if client.pop("GrantTypes") != grants:
                raise RuntimeError("rollback requires review of changed grant types")
        else:
            client["GrantTypes"] = grants
        data[key] = json.dumps(client).encode()
    with closing(sqlite3.connect(root / f"{target}.db")) as dst:
        if downgrade:
            dst.execute("create table authxly_kv (k text primary key, v blob not null)")
        for _ in range(2):
            with dst:
                if downgrade:
                    dst.executemany("insert or ignore into authxly_kv values (?,?)", data.items())
                else:
                    dst.executemany("insert or ignore into authxly_kv(ns,k,v) values ('',?,?)", data.items())
                    dst.executemany("insert or ignore into authxly_kv_jobs(ns,q,seq,id,v,ready,owner,lease_until) values ('',?,?,?,?,?,'',?)",
                                    [(*row, UNSET, UNSET) for row in jobs])
                    dst.execute("insert or ignore into authxly_kv_order(ns,q,tail) select ns,q,max(seq) from authxly_kv_jobs group by ns,q")
                    copied = list(dst.execute("select q,seq,id,v from authxly_kv_jobs order by q,seq"))
                    if sorted(jobs) != copied:
                        raise RuntimeError("queue handoff mismatch")
                if dict(dst.execute("select k,v from authxly_kv")) != data:
                    raise RuntimeError("handoff mismatch")
    print("verified", source, "->", target, len(data), "durable rows, two imports", flush=True)


def previous_consumer(go, env, core, target):
    """Compile and run an unchanged release host against the new modules."""
    repo = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="authxly-oldhost-") as work:
        host = Path(work)
        fixtures = ["scripts/testdata/migration/" + name for name in
                    ("host_test.go", "current.go", "registration.go", "previous_test.go", "rollback10_test.go")]
        fixtures.extend(["scripts/testdata/logout_test.go", "scripts/testdata/zitadel/provider_test.go",
                         "examples/service_test.go"])
        for filename in fixtures:
            (host / Path(filename).name).write_bytes(subprocess.check_output(
                ["git", "show", "v1.0.0:" + filename], cwd=repo))
        modules = [core, core + "/storage/db", core + "/contrib/fosite", core + "/contrib/oidcclient",
                   core + "/contrib/zitadel"]
        (host / "go.mod").write_text("module example.org/host\n\ngo 1.27\n" +
                                    "".join(f"require {name} {target}\n" for name in modules))
        subprocess.run([go, "test", "-mod=mod", "-race", "-c", "-o", "previous", "."],
                       cwd=host, env=env, check=True)
        for name in modules:
            dep = json.loads(subprocess.check_output([go, "list", "-m", "-json", name], cwd=host, env=env))
            if dep.get("Replace") or dep["Version"] != target:
                raise RuntimeError(f"{name} did not resolve to {target}")
        for phase in ("seed", "before"):
            subprocess.run([host / "previous", "-test.run=^(TestPreviousHost|TestLogoutFailure|Example_service)$"], cwd=host,
                           env=dict(env, AX_PHASE=phase), check=True)
        print("PASS v1.0.0 host source unchanged on", target, flush=True)


def cutover_sources(cache, core, previous, bridge, index, patch=None):
    """Require every historical host before preparing a local candidate."""
    sources = []
    history = [("v1.0.1", previous, "--previous-source"),
               ("v1.0.2", bridge, "--bridge-source"),
               ("v1.1.0", index, "--index-source")]
    if patch:
        history.append(("v1.2.0", patch, "--patch-source"))
    for version, tree, option in history:
        if tree:
            tree = tree.resolve()
            changelog = tree / "CHANGELOG.md"
            raw = changelog.read_text() if changelog.is_file() else ""
            release = re.search(r"^## \[(\d+\.\d+\.\d+)\]", raw, re.M)
            if not release or "v" + release[1] != version:
                raise ValueError(f"{option} must point to the {version} checkout: {tree}")
            sources.append((tree, version))
            continue
        names = [core, core + "/storage/db"]
        if version == "v1.1.0":
            names.append(core + "/contrib/fosite")
        if not all((cache / name / "@v" / (version + ".zip")).is_file() for name in names):
            raise ValueError(f"{version} is required. Supply {option} or cache the published modules")
    return sources


def index_cutover(go, env, core, target, resources=False, patch=False):
    """Use the same database for upgrade, rollback and the final restart."""
    from check_index_queues import check_sqlite

    fixture = Path(__file__).parent / "testdata/migration/index_test.go"
    with tempfile.TemporaryDirectory(prefix="authxly-index-") as tmp:
        root = Path(tmp)
        previous = "v1.0.1"
        bridge = "v1.0.2"
        index = "v1.1.0" if resources else target
        resource = "v1.2.0" if patch else target
        for version in dict.fromkeys(("v1.0.0", previous, bridge, index, resource, target)):
            host = root / ("host-" + version)
            host.mkdir()
            (host / "index_test.go").write_bytes(fixture.read_bytes())
            modules = [core, core + "/storage/db"]
            if resources and version in (index, resource, target):
                modules.append(core + "/contrib/fosite")
                shared = fixture.parents[3] / "internal/providercheck/resource_host_test.go"
                (host / shared.name).write_bytes(shared.read_bytes().replace(
                    b"package providercheck_test", b"package consumer", 1))
                probe = fixture.with_name("resource_test.go").read_text()
                # Compile the old host without a reference to the new field.
                enable = "c.Resources = []string{secondAPI}" if version != index else ""
                (host / "resource_test.go").write_text(
                    probe.replace("package providercheck_test", "package consumer", 1) +
                    "\nfunc enableResources(c *ax.Config) { " + enable + " }\n")
            requirements = "".join(f"require {name} {version}\n" for name in modules)
            (host / "go.mod").write_text("module example.org/index\n\ngo 1.27\n" + requirements)
            subprocess.run([go, "test", "-mod=mod", "-race", "-c", "-o", root / version, "."],
                           cwd=host, env=env, check=True)
            for name in modules:
                dep = json.loads(subprocess.check_output([go, "list", "-m", "-json", name], cwd=host, env=env))
                if dep.get("Replace") or dep["Version"] != version:
                    raise RuntimeError(f"{name} did not resolve to {version}")
            subprocess.run([go, "mod", "verify"], cwd=host, env=env, check=True)

        def run_host(version, phase):
            subprocess.run([root / version, "-test.run=^TestIndexCutover$"], cwd=root,
                           env=dict(env, AX_INDEX_PHASE=phase), check=True)
            print("PASS", version, phase, flush=True)

        run_host("v1.0.0", "seed")
        run_host(previous, "before")
        run_host("v1.0.0", "patch-rollback")
        run_host(previous, "patch-resume")
        db = root / "handoff.db"
        frozen = db.read_bytes()
        check_sqlite(db)
        run_host(bridge, "trial")
        if frozen != db.read_bytes():
            raise RuntimeError("read-only trial modified the database")
        run_host(bridge, "live")
        run_host(previous, "rollback")
        check_sqlite(db)
        run_host(bridge, "resume")
        frozen = db.read_bytes()
        run_host(index, "resume")
        if frozen != db.read_bytes():
            raise RuntimeError("candidate trial modified the database")
        run_host(index, "append")
        # Never hand the live data to a pre-bridge process after this point.
        run_host(bridge, "mixed")
        if resources:
            run_host(index, "reopen")
        for version in ([resource, target, resource, target] if patch else [target]):
            run_host(version, "reopen")
        run_host(bridge, "cleanup")
        run_host(target, "empty")
        try:
            check_sqlite(db)
        except ValueError as err:
            if not str(err).startswith("order:"):
                raise
            print("BLOCKED pre-v1.0.2 downgrade after index cleanup", flush=True)
        else:
            raise RuntimeError("missing queue history after cleanup")

        if resources:
            phases = [(index, "baseline"), (resource, "enabled"), (index, "rollback")]
            if patch:
                phases.extend(((resource, "patch"), (target, "patch"), (resource, "patch")))
            for version, phase in [*phases, (target, "restored")]:
                subprocess.run([root / version, "-test.run=^TestResourceCutover$"], cwd=root,
                               env=dict(env, AX_RESOURCE_PHASE=phase), check=True)
                print("PASS", version, "resources", phase, flush=True)
