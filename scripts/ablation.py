#!/usr/bin/env python3
"""Security defense ablation verifier for github.com/apus-run/authxly.

Copies the root module into an isolated temporary workspace (never mutates the
working tree), disables one security invariant at a time, and asserts that the
targeted regression test FAILS (mutant KILLED). Exits 0 iff every mutant is
killed; exits 1 if any mutant survives or if a patch fails to apply.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AblationCase:
    name: str
    description: str
    rel_file: str
    old: str
    new: str
    pkg: str
    test_pattern: str


CASES: list[AblationCase] = [
    AblationCase(
        name="a26_secret_expiry_boundary",
        description="A26 exact expiry boundary on ClientSecret overlap rotation (now == ExpiresAt must expire)",
        rel_file="internal/ledger/client.go",
        old="if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {",
        new="if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {",
        pkg=".",
        test_pattern="TestClientSecretHashAndOverlapRotation",
    ),
    AblationCase(
        name="client_secret_hmac_verify",
        description="Constant-time HMAC-SHA256 verification of confidential client secrets",
        rel_file="internal/ledger/client.go",
        old="return subtle.ConstantTimeCompare(mac.Sum(nil), expected) == 1",
        new="return true // ablated",
        pkg=".",
        test_pattern="TestClientSecretHashAndOverlapRotation",
    ),
    AblationCase(
        name="client_disabled_blocks_secret_auth",
        description="Disabled or public ClientView must block confidential secret authentication",
        rel_file="internal/ledger/client.go",
        old="if foundView && (!v.Enabled || v.Public) {",
        new="if false && foundView && (!v.Enabled || v.Public) {",
        pkg=".",
        test_pattern="TestDecoupledClientCredentialsAndDependencies",
    ),
    AblationCase(
        name="reserved_claims_guard",
        description="19-claim OIDC/OAuth2 reserved claim guard in ClaimsSource.SanitizeClaims",
        rel_file="claims.go",
        old='if k == "" || IsReservedClaim(k) {',
        new='if k == "" {',
        pkg=".",
        test_pattern="TestReservedClaims19FieldGuard",
    ),
    AblationCase(
        name="keyset_active_in_jwks_guard",
        description="SPEC §7 invariant: active signing key must match published JWKS",
        rel_file="keys.go",
        old="if p.Algorithm != sk.Algorithm || !equalPublicKey(activePub, p.Public) {",
        new="if false && (p.Algorithm != sk.Algorithm || !equalPublicKey(activePub, p.Public)) {",
        pkg=".",
        test_pattern="TestResolveKeySetSpec7Invariants",
    ),
    AblationCase(
        name="public_client_non_loopback_http",
        description="RFC 8252: non-loopback http:// redirect URIs must be rejected",
        rel_file="model/client.go",
        old="return isLoopbackLiteral(u)",
        new='return u.Host != "" // ablated',
        pkg=".",
        test_pattern="TestPublicRedirectURIValidationAndMatching",
    ),
    AblationCase(
        name="refresh_reuse_family_revocation",
        description="OAuth 2.1 refresh token reuse must atomically revoke entire token family",
        rel_file="internal/ledger/refresh.go",
        old="if rt.Used || rf.Current != oldRefreshHash {",
        new="if false && (rt.Used || rf.Current != oldRefreshHash) {",
        pkg=".",
        test_pattern="TestRefreshRotationAndReuseRevokesFamily",
    ),
    AblationCase(
        name="rs_reject_non_bearer_token_type",
        description="RFC 7662 Resource Server must reject non-Bearer token_type (e.g. refresh_token)",
        rel_file="resource/introspect.go",
        old='if parsed.TokenType != "" && !strings.EqualFold(parsed.TokenType, "Bearer") {',
        new='if false && parsed.TokenType != "" && !strings.EqualFold(parsed.TokenType, "Bearer") {',
        pkg="./resource",
        test_pattern="TestIntrospector",
    ),
    AblationCase(
        name="device_slow_down_rate_limit",
        description="RFC 8628 §3.5: rapid device polling must trigger slow_down and increase interval",
        rel_file="internal/ledger/device.go",
        old="if !rec.LastPoll.IsZero() && now.Before(rec.LastPoll.Add(rec.Interval)) {",
        new="if false && !rec.LastPoll.IsZero() && now.Before(rec.LastPoll.Add(rec.Interval)) {",
        pkg=".",
        test_pattern="TestDeviceAuthorizationLifecycleSlowDownAndRevocation",
    ),
    AblationCase(
        name="exchange_scope_escalation_guard",
        description="RFC 8693: AuthorizeExchange must block policy scope escalation beyond RequestedScopes",
        rel_file="internal/protocol/host.go",
        old="if len(req.RequestedScopes) > 0 && !slices.Contains(req.RequestedScopes, sc) {",
        new="if false && len(req.RequestedScopes) > 0 && !slices.Contains(req.RequestedScopes, sc) {",
        pkg=".",
        test_pattern="TestTokenExchangePolicyAndScopeGuard",
    ),
    AblationCase(
        name="par_client_binding_guard",
        description="RFC 9126 §4: ConsumeAuthRequest must bind request_uri strictly to its pushing client_id",
        rel_file="internal/ledger/par.go",
        old="if rec.ClientID != clientID {",
        new="if false && rec.ClientID != clientID {",
        pkg=".",
        test_pattern="TestPARLifecycleClientBindingAndSingleUse",
    ),
    AblationCase(
        name="dpop_reject_private_jwk",
        description="RFC 9449 §4.2: DPoP proof header JWK must reject embedded private key parameters",
        rel_file="internal/ledger/dpop.go",
        old='for _, privKey := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {',
        new="for _, privKey := range []string{} {",
        pkg=".",
        test_pattern="TestDPoPProofVerificationAndReplayProtection",
    ),
    AblationCase(
        name="jar_nested_request_guard",
        description="RFC 9101 §4: JAR request object must reject nested request claims inside JWT payload",
        rel_file="jar.go",
        old='if _, hasReq := raw["request"]; hasReq {',
        new='if _, hasReq := raw["request"]; false && hasReq {',
        pkg=".",
        test_pattern="TestVerifyRequestObjectJAR",
    ),
]


def copy_root_module(src_root: Path, dst_root: Path) -> None:
    """Copy only root module files (excluding nested sub-modules and .git)."""
    skip_dirs = {".git", "contrib", "examples", "internal/providercheck", "storage/db", "storage/rdb"}
    for root, dirs, files in os.walk(src_root):
        rel_dir = Path(root).relative_to(src_root)
        rel_posix = rel_dir.as_posix()
        if rel_posix in skip_dirs:
            dirs[:] = []
            continue
        dirs[:] = [
            d
            for d in dirs
            if (rel_dir / d).as_posix() not in skip_dirs and d != ".git"
        ]
        target_dir = dst_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in files:
            shutil.copy2(Path(root) / fname, target_dir / fname)


def run_go_test(workdir: Path, pkg: str, pattern: str, go_bin: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GOWORK"] = "off"
    return subprocess.run(
        [go_bin, "test", "-count=1", "-run", pattern, pkg],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run security defense ablation tests on authxly.")
    parser.add_argument("--list", action="store_true", help="List available ablation cases and exit.")
    parser.add_argument("--case", action="append", help="Run only specific ablation case(s) by name.")
    parser.add_argument("--go", dest="go_bin", default=os.environ.get("GO_BIN", "go"), help="Go binary path.")
    args = parser.parse_args()

    if args.list:
        for c in CASES:
            print(f"{c.name:36s} {c.rel_file:24s} {c.description}")
        return 0

    selected = CASES
    if args.case:
        wanted = set(args.case)
        selected = [c for c in CASES if c.name in wanted]
        missing = wanted - {c.name for c in selected}
        if missing:
            print(f"ERROR: unknown ablation case(s): {', '.join(sorted(missing))}", file=sys.stderr)
            return 2

    repo_root = Path(__file__).resolve().parent.parent
    killed = 0
    survived = 0
    errors = 0

    with tempfile.TemporaryDirectory(prefix="authxly-ablation-") as tmp:
        workdir = Path(tmp) / "repo"
        copy_root_module(repo_root, workdir)

        for c in selected:
            target = workdir / c.rel_file
            if not target.exists():
                print(f"[ERROR]    {c.name}: file not found: {c.rel_file}", file=sys.stderr)
                errors += 1
                continue
            original = target.read_text(encoding="utf-8")
            if c.old not in original:
                print(f"[ERROR]    {c.name}: target snippet not found in {c.rel_file}", file=sys.stderr)
                errors += 1
                continue

            # Baseline must actually execute and pass before ablation.
            base = run_go_test(workdir, c.pkg, c.test_pattern, args.go_bin)
            if base.returncode != 0 or "[no tests to run]" in (base.stdout + base.stderr):
                print(f"[ERROR]    {c.name}: baseline test failed or matched no tests:\n{base.stdout}{base.stderr}", file=sys.stderr)
                errors += 1
                continue

            # Apply mutation only to the first occurrence and assert test fails.
            mutated = original.replace(c.old, c.new, 1)
            target.write_text(mutated, encoding="utf-8")
            try:
                res = run_go_test(workdir, c.pkg, c.test_pattern, args.go_bin)
            finally:
                target.write_text(original, encoding="utf-8")

            if res.returncode != 0:
                print(f"[KILLED]   {c.name:36s} ({c.rel_file})")
                killed += 1
            else:
                print(f"[SURVIVED] {c.name:36s} ({c.rel_file}) — defense lacked failing assertion!", file=sys.stderr)
                survived += 1

    print(f"\nAblation summary: {killed} killed, {survived} survived, {errors} errors (total {len(selected)}).")
    return 0 if (survived == 0 and errors == 0 and killed == len(selected)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
