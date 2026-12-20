"""Capture npm SLSA attestations; replay TUF and Sigstore verification offline.

Package bytes never enter the Node verifier. Its trusted code and bootstrap root
come from the locally installed npm distribution, never from the target package.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener

from .npm import _NoRedirect

TUF = "https://tuf-repo-cdn.sigstore.dev"
SLSA = "https://slsa.dev/provenance/v1"
LIMIT = 4 << 20

# This helper only consumes files shipped with the locally selected npm. TUF's
# trusted metadata store validates signatures, sequential rotation, version
# bindings and expiry. The Sigstore verifier checks Fulcio, SCT and Rekor.
_HELPER = r"""
const fs = require('node:fs');
const crypto = require('node:crypto');
const resolve = require('node:module').createRequire(process.argv[1]);
const input = JSON.parse(fs.readFileSync(0));
function output(value) { console.log(JSON.stringify(value)); }
let seeds, Store, bundle, verifier, protobuf;
try {
  seeds = resolve('@sigstore/tuf/seeds.json')['https://tuf-repo-cdn.sigstore.dev'];
  Store = resolve('tuf-js/dist/store').TrustedMetadataStore;
  bundle = resolve('@sigstore/bundle'); verifier = resolve('@sigstore/verify');
  protobuf = resolve('@sigstore/protobuf-specs');
} catch { output({status:'unavailable',reason:'incompatible_verifier'}); process.exit(0); }
const seed = Buffer.from(seeds['root.json'],'base64');
const seedVersion = JSON.parse(seed).signed.version;
if (input.mode === 'seed') {
  output({version:seedVersion}); process.exit(0);
}
let trust;
try {
  const store = new Store(seed);
  const tuf = input.tuf;
  const decode = b => Buffer.from(b,'base64');
  for (const root of tuf.roots) {
    const b = decode(root);
    if (JSON.parse(b).signed.version > seedVersion) store.updateRoot(b);
  }
  store.updateTimestamp(decode(tuf.timestamp));
  store.updateSnapshot(decode(tuf.snapshot));
  store.updateDelegatedTargets(decode(tuf.targets),'targets','root');
  const target = store.targets.signed.targets['trusted_root.json'];
  const bytes = decode(tuf.trustedRoot);
  if (!target || target.length !== bytes.length ||
      target.hashes.sha256 !== crypto.createHash('sha256').update(bytes).digest('hex')) throw Error();
  trust = verifier.toTrustMaterial(protobuf.TrustedRoot.fromJSON(JSON.parse(bytes)));
} catch { output({status:'unavailable',reason:'untrusted_or_expired_tuf_material'}); process.exit(0); }
try {
  const engine = new verifier.Verifier(trust,{ctlogThreshold:1,tlogThreshold:1});
  const entity = verifier.toSignedEntity(bundle.bundleFromJSON(input.bundle));
  const signer = engine.verify(entity);
  if (!signer.identity || !signer.identity.subjectAlternativeName) throw Error();
  output({status:'verified',signer:signer.identity.subjectAlternativeName,
          issuer:signer.identity.extensions?.issuer});
} catch { output({status:'invalid',reason:'signature_certificate_or_log_verification_failed'}); }
"""


def _node(message):
    npm, node = shutil.which("npm"), shutil.which("node")
    if not npm or not node:
        return {"status": "unavailable", "reason": "npm_sigstore_tooling_missing"}
    # CLI wrappers on Windows may not resolve to a Node module; fail closed.
    with tempfile.TemporaryDirectory() as tmp:
        try:
            result = subprocess.run(
                [node, "-e", _HELPER, str(Path(npm).resolve())],
                check=False,
                input=json.dumps(message),
                text=True,
                capture_output=True,
                cwd=tmp,
                env={"PATH": os.defpath},
                timeout=12,
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    return {"status": "unavailable", "reason": "sigstore_verifier_unavailable"}


def _fetch(url, host):
    p = urlsplit(url)
    if p.scheme != "https" or p.netloc != host or p.fragment or p.query:
        raise ValueError("Untrusted material location")
    with build_opener(_NoRedirect()).open(
        Request(url, headers={"User-Agent": "mcp-radar"}), timeout=8
    ) as r:
        content = r.read(LIMIT + 1)
    if len(content) > LIMIT:
        raise ValueError("Oversized material")
    return content


def _capture_tuf():
    seed = _node({"mode": "seed"}).get("version")
    if type(seed) is not int or seed < 1:
        raise ValueError("Missing trusted bootstrap")

    def fetch(part):
        return _fetch(f"{TUF}/{part}", "tuf-repo-cdn.sigstore.dev")

    def b64(data):
        return base64.b64encode(data).decode()

    def next_version(raw, name):
        v = json.loads(raw)["signed"]["meta"][name]["version"]
        if type(v) is not int or v < 1:
            raise ValueError("Invalid repository version")
        return str(v)

    roots = []
    for version in range(seed + 1, seed + 33):
        try:
            roots.append(b64(fetch(f"{version}.root.json")))
        except HTTPError as exc:
            if exc.code != 404:
                raise
            break
    else:
        raise ValueError("Root rotation limit exceeded")
    ts = fetch("timestamp.json")
    snapshot = fetch(next_version(ts, "snapshot.json") + ".snapshot.json")
    targets = fetch(next_version(snapshot, "targets.json") + ".targets.json")
    digest = json.loads(targets)["signed"]["targets"]["trusted_root.json"]["hashes"][
        "sha256"
    ]
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("Invalid TUF target hash")
    root = fetch(f"targets/{digest}.trusted_root.json")
    return {
        "roots": roots,
        "timestamp": b64(ts),
        "snapshot": b64(snapshot),
        "targets": b64(targets),
        "trustedRoot": b64(root),
        "bootstrapVersion": seed,
        "trustedRootSha256": hashlib.sha256(root).hexdigest(),
    }


def _repository(repo):
    if isinstance(repo, dict):
        repo = repo.get("url")
    if not isinstance(repo, str):
        return None
    repo = repo.removeprefix("git+").removesuffix(".git").rstrip("/")
    p = urlsplit(repo)
    if (
        p.scheme != "https"
        or p.netloc not in {"github.com", "gitlab.com"}
        or p.query
        or p.fragment
    ):
        return None
    if not re.fullmatch(r"/[\w.-]+(?:/[\w.-]+)+", p.path):
        return None
    return repo


def capture(metadata: dict) -> dict:
    """Fetch registry-declared attestations and a public-root chain for replay."""
    now = datetime.now(UTC).isoformat()
    result = {
        "capturedAt": now,
        "declaredRepository": _repository(metadata.get("repository")),
    }
    try:
        ref = metadata["dist"].get("attestations")
        if ref is None:
            return {
                **result,
                "status": "absent",
                "reason": "no_registry_attestation_reference",
            }
        payload = json.loads(_fetch(ref["url"], "registry.npmjs.org"))
        bundles = [
            a["bundle"]
            for a in payload["attestations"]
            if a.get("predicateType") == SLSA
        ]
        if not bundles:
            return {
                **result,
                "status": "unavailable",
                "reason": "no_supported_slsa_v1_bundle",
            }
        if len(bundles) != 1:
            return {
                **result,
                "status": "unavailable",
                "reason": "ambiguous_slsa_attestations",
            }
        result["bundle"] = bundles[0]
        result["tuf"] = _capture_tuf()
        return {**result, "status": "collected"}
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError):
        return {
            **result,
            "status": "unavailable",
            "reason": "attestations_or_trust_metadata_unavailable",
        }


def verify(material: dict, archive: bytes | Path, name: str, version: str) -> dict:
    """Bind signed SLSA subject to actual release and report repository consistency."""
    if material.get("status") == "absent":
        return {"status": "absent", "reason": "no_registry_attestation_reference"}
    if not material.get("bundle") or not material.get("tuf"):
        return {"status": "unavailable", "reason": "incomplete_verification_material"}
    try:
        bundle = material["bundle"]
        envelope = bundle["dsseEnvelope"]
        if envelope["payloadType"] != "application/vnd.in-toto+json":
            raise ValueError
        doc = json.loads(base64.b64decode(envelope["payload"], validate=True))
        if (
            doc["predicateType"] != SLSA
            or doc["_type"] != "https://in-toto.io/Statement/v1"
        ):
            raise ValueError
        if isinstance(archive, (str, Path)):
            with Path(archive).open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha512").hexdigest()
        else:
            digest = hashlib.sha512(archive).hexdigest()
        purl = f"pkg:npm/{quote(name, safe='/')}@{version}"
        if not any(
            x["name"] == purl and x["digest"].get("sha512") == digest
            for x in doc["subject"]
        ):
            return {
                "status": "invalid",
                "reason": "package_identity_or_digest_mismatch",
            }
        entries = bundle.get("verificationMaterial", {}).get("tlogEntries", [])
        if not any(
            isinstance(entry, dict)
            and entry.get("inclusionProof", {}).get("checkpoint")
            for entry in entries
        ):
            return {
                "status": "unavailable",
                "reason": "missing_transparency_inclusion_proof",
            }
        checked = _node({"mode": "verify", "bundle": bundle, "tuf": material["tuf"]})
        if checked.get("status") != "verified":
            return checked
        predicate = doc["predicate"]["buildDefinition"]
        repo = _repository(
            predicate.get("externalParameters", {})
            .get("workflow", {})
            .get("repository")
        )
        signer = checked.get("signer", "")
        if not (
            repo
            and repo.startswith("https://github.com/")
            and isinstance(signer, str)
            and signer.startswith(repo + "/.github/workflows/")
            and checked.get("issuer") == "https://token.actions.githubusercontent.com"
        ):
            return {
                "status": "unavailable",
                "reason": "unsupported_builder_identity_policy",
            }
        declared = material.get("declaredRepository")
        return {
            "status": "verified",
            "predicateType": SLSA,
            "repository": repo,
            "signer": signer,
            "issuer": checked["issuer"],
            "repositoryMatch": "unknown"
            if not declared
            else ("match" if repo == declared else "mismatch"),
            "subject": purl,
            "sha512": digest,
            "trustedRootSha256": hashlib.sha256(
                base64.b64decode(material["tuf"]["trustedRoot"])
            ).hexdigest(),
        }
    except (KeyError, TypeError, ValueError, OSError, AttributeError, RecursionError):
        return {"status": "invalid", "reason": "invalid_statement_or_bundle"}
