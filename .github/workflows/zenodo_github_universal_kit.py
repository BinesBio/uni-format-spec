#!/usr/bin/env python3
# zenodo_github_universal_kit.py
# Standalone Zero-Dependency CERN Zenodo / InvenioRDM & GitHub Dual-Mode Release Manager (v8.2.0)
# Symbiosis Upgrade v8.2.0:
#   1. Fixes POSIX LaTeX filename false-positive crash (e.g., `Cryptographic Notary, \Delta t Timelock,
#      and Duress Steganography.md`): distinguishes real path traversal (`../`, `..\`, `/`, Windows drive
#      prefixes) from literal POSIX backslashes in filenames, normalizing `\Delta` -> `Delta` and
#      Windows/S3-unsafe punctuation (`:*?"<>|`) for clean Zenodo Bucket URLs and cross-OS ZIP extraction
#      while reading the original untouched path from disk.
#   2. Expands artifact auto-discovery exclusions (`zenodo_github_universal_kit*.py`, `zenodo_template*.json`,
#      `zenodo_control_panel*.yml`, `zenodo_result.json`) so `--scan-dir .` does not upload the tool itself.
#   3. Adds Live-DOI Placeholder Guard: blocks irreversible `--publish` if `REPLACE_WITH_` placeholders
#      remain in `title` or `description` (while allowing safe unsubmitted Draft creation with a warning).
#   4. Hardens `--fix-existing-4` for Zenodo InvenioRDM Deposit API compatibility: normalizes license IDs
#      to lowercase, strips read-only `prereserve_doi`/`relations` fields before PUT, omits unsupported
#      `scheme` keys in `related_identifiers`, and repairs trailing-dot GitHub URLs in both
#      `related_identifiers` and `custom` (`code:codeRepository`).
# Zero external dependencies (Python 3.8+ standard library only).
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


REPRODUCIBLE_ZIP_DATETIME: Tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
ZENODO_PROD_BASE_URL: str = "https://zenodo.org"
ZENODO_SANDBOX_BASE_URL: str = "https://sandbox.zenodo.org"
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")

EXCLUDED_SCAN_PATTERNS: Tuple[str, ...] = (
    "zenodo.json",
    ".zenodo.json",
    "zenodo_result.json",
    "zenodo_template*.json",
    "zenodo_github_universal_kit*.py",
    "zenodo_prior_art_packager*.py",
    "zenodo_control_panel*.yml",
    "zenodo_control_panel*.yaml",
    "zenodo_direct_pdf_release*.yml",
    "zenodo_github_universal_kit*.zip",
    "zenodo_github_actions_kit*.zip",
)

EXISTING_OCTOBER_2026_RECORDS_PATCHES: Dict[int, Dict[str, Any]] = {
    23167888: {
        "doi": "10.5281/zenodo.23167888",
        "published_date": "2026-10-05",
        "expected_title": "Binary Symbiosis Architecture: The 5,000-Year Protocol and Zero-Trust Empathy Index (ZTEI)",
        "clean_keywords": [
            "Artificial Intelligence",
            "Technological Singularity",
            "Zero-Trust Architecture",
            "Cybernetics",
            "Programmable Matter",
            "Game Theory",
            "AI Alignment",
            "Brain-Computer Interface",
            "Zero-Trust Empathy Index",
            "Binary Symbiosis",
        ],
        "clean_github_url": None,
        "version_clarification_note": None,
    },
    23212142: {
        "doi": "10.5281/zenodo.23212142",
        "published_date": "2026-10-07",
        "expected_title": "The Symbiosis Syndicate: .uni Protocol Framework and O(1) Chiral Gateway Specification v1.1.0",
        "clean_keywords": [
            "Artificial Intelligence",
            "Technological Singularity",
            "Zero-Trust Architecture",
            "Cybernetics",
            "Programmable Matter",
            "Game Theory",
            "AI Alignment",
            "Zero-Parsing Inference",
            "Semantic File System",
            "AI Symbiosis",
            "Post-Bureaucracy Protocol",
            "Universal Neural Interaction",
            "Universal Node Identity",
        ],
        "clean_github_url": "https://github.com/BinesBio/uni-format-spec",
        "version_clarification_note": None,
    },
    23408488: {
        "doi": "10.5281/zenodo.23408488",
        "published_date": "2026-10-16",
        "expected_title": "Uni (Universal Neural Interaction / Universal Node Identity)",
        "clean_keywords": [
            "Artificial Intelligence",
            "Zero-Trust Architecture",
            "Cybernetics",
            "AI Alignment",
            "Zero-Parsing Inference",
            "Semantic File System",
            "AI Symbiosis",
            "Post-Bureaucracy Protocol",
            "Universal Neural Interaction",
            "Universal Node Identity",
            "Binary Tensor Serialization",
        ],
        "clean_github_url": "https://github.com/BinesBio/uni-format-spec",
        "version_clarification_note": (
            "Version Lineage Note: Zenodo record revision v2 packages the .uni Core Architecture "
            "Specification documents v8.1 and v8.2 (predecessor prior-art anchor to unified C11/Python "
            "reference core v3.1.x)."
        ),
    },
    23480946: {
        "doi": "10.5281/zenodo.23480946",
        "published_date": "2026-10-19",
        "expected_title": (
            "Operational Manifesto for Conscious Technological Evolution, Full-Lifecycle Transparency, "
            "and Collaborative Prosperity (Act of 2026)"
        ),
        "clean_keywords": [
            "Life Cycle Assessment",
            "Thermodynamic Economics",
            "Conservation of Mass Accounting",
            "Ecological Damage Index",
            "Universal Planetary Impact Equation",
            "Temporal Irreversibility Coefficient",
            "Biosphere Recovery Deficit",
            "Planned Obsolescence",
            "Right to Repair",
            "25-Year Modular Engineering",
            "Monomaterial Hardware",
            "Corporate Greenwashing Audit",
            "Decentralized Citizen Registry",
            "Environmental Accountability",
        ],
        "clean_github_url": "https://github.com/BinesBio/A-mathematical-tool-for-environmental-accountability",
        "strip_trailing_dot_urls": [
            "https://github.com/BinesBio/A-mathematical-tool-for-environmental-accountability."
        ],
        "version_clarification_note": None,
    },
}


@dataclass(frozen=True)
class ArtifactChecksumEntry:
    filename: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class BundleVerificationReport:
    valid: bool
    zip_sha256: str
    manifest_parity_ok: bool
    verified_artifact_count: int
    errors: Tuple[str, ...]


HttpTransportFn = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, bytes]]


def _sanitize_flat_arcname(raw_name: str, allow_posix_backslash_normalization: bool = False) -> str:
    # Rejects directory traversal and path separators while optionally normalizing literal
    # POSIX backslashes (e.g. LaTeX `\Delta t` in git filenames) and S3/Windows-unsafe characters
    # into clean cross-platform Zenodo filenames.
    candidate = raw_name.strip()
    if candidate in ("", ".", "..") or "/" in candidate:
        raise ValueError(f"Unsafe or non-flat artifact filename rejected: {raw_name!r}")
    if ".." in candidate and ("\\" in candidate or "/" in candidate):
        raise ValueError(f"Path traversal sequence rejected: {raw_name!r}")
    if _WIN_DRIVE_RE.match(candidate):
        raise ValueError(f"Windows drive path rejected: {raw_name!r}")

    if "\\" in candidate:
        if not allow_posix_backslash_normalization or os.name == "nt":
            raise ValueError(f"Unsafe or non-flat artifact filename rejected: {raw_name!r}")
        # Strip backslash before LaTeX macro tokens (e.g. `\Delta` -> `Delta`), replace remaining `\` with `_`
        candidate = re.sub(r"\\(?=[A-Za-z0-9])", "", candidate)
        candidate = candidate.replace("\\", "_")

    # Normalize control characters and Windows/URL-hostile punctuation (`:*?"<>|`)
    candidate = re.sub(r'[:*?"<>|\x00-\x1f]+', "_", candidate).strip()
    if candidate in ("", ".", ".."):
        raise ValueError(f"Filename empty after sanitization: {raw_name!r}")
    return candidate


def _is_excluded_helper_filename(filename: str) -> bool:
    for pattern in EXCLUDED_SCAN_PATTERNS:
        if fnmatch.fnmatch(filename, pattern):
            return True
    return False


def sanitize_keyword_list(raw_keywords: Sequence[str]) -> List[str]:
    cleaned: List[str] = []
    seen_lower: set[str] = set()
    for item in raw_keywords:
        val = item.strip()
        val = re.sub(r"^[\s•\-*·]+", "", val).strip()
        if ";" in val:
            parts = [p.strip() for p in val.split(";")]
        elif val.count(",") >= 2:
            parts = [p.strip() for p in val.split(",")]
        else:
            parts = [val]
        for part in parts:
            p_clean = re.sub(r"^[\s•\-*·]+", "", part).strip().rstrip(".;,")
            if not p_clean:
                continue
            key = p_clean.lower()
            if key not in seen_lower:
                seen_lower.add(key)
                cleaned.append(p_clean)
    return cleaned


def sanitize_related_identifiers(
    related: Optional[Sequence[Dict[str, str]]],
) -> List[Dict[str, str]]:
    if not related:
        return []
    out: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for entry in related:
        ident = str(entry.get("identifier", "")).strip()
        if ident.startswith("https://github.com/") and ident.endswith("."):
            ident = ident.rstrip(".")
        rel = str(entry.get("relation", "isSupplementTo")).strip()
        # Omit non-standard `scheme` key so Zenodo Deposit REST API auto-detects DOI vs URL cleanly.
        item: Dict[str, str] = {"identifier": ident, "relation": rel}
        if "resource_type" in entry and str(entry["resource_type"]).strip():
            item["resource_type"] = str(entry["resource_type"]).strip()
        if ident and (ident, rel) not in seen:
            seen.add((ident, rel))
            out.append(item)
    return out


def compute_file_sha256(file_path: pathlib.Path) -> ArtifactChecksumEntry:
    if not file_path.is_file():
        raise FileNotFoundError(f"Artifact not found: {file_path}")
    arcname = _sanitize_flat_arcname(file_path.name, allow_posix_backslash_normalization=True)
    digest = hashlib.sha256()
    total_bytes = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            total_bytes += len(chunk)
    return ArtifactChecksumEntry(
        filename=arcname,
        size_bytes=total_bytes,
        sha256=digest.hexdigest(),
    )


def build_inveniordm_zenodo_manifest(
    title: str,
    description: str,
    creator_name: str = "Polozok, Artem",
    version: str = "1.0.0",
    publication_date: str = "2026-12-18",
    artifacts: Optional[Sequence[ArtifactChecksumEntry]] = None,
    upload_type: str = "publication",
    publication_type: str = "technicalnote",
    license_id: str = "cc-by-4.0",
    keywords: Optional[Sequence[str]] = None,
    creator_affiliation: str = "Independent Systems Architect & Inventor",
    creator_orcid: Optional[str] = None,
    github_repo_url: Optional[str] = None,
    related_identifiers: Optional[Sequence[Dict[str, str]]] = None,
    extra_notes: Optional[str] = None,
) -> Dict[str, Any]:
    if not title.strip() or not description.strip() or not creator_name.strip():
        raise ValueError("title, description, and creator_name must be non-empty")
    if not version.strip():
        raise ValueError("version must be non-empty")
    pub_date = publication_date.strip()
    if not _ISO_DATE_RE.match(pub_date):
        raise ValueError(f"publication_date must match YYYY-MM-DD (got {pub_date!r})")
    if upload_type not in ("publication", "software", "dataset", "poster", "presentation", "other"):
        raise ValueError(f"Unsupported Zenodo upload_type: {upload_type!r}")

    ordered_artifacts: List[ArtifactChecksumEntry] = []
    if artifacts:
        seen_names: set[str] = set()
        ordered_artifacts = sorted(artifacts, key=lambda a: a.filename)
        for item in ordered_artifacts:
            _sanitize_flat_arcname(item.filename, allow_posix_backslash_normalization=False)
            if item.filename in ("zenodo.json", ".zenodo.json"):
                raise ValueError(f"Reserved manifest filename cannot be listed as payload artifact: {item.filename}")
            if item.filename in seen_names:
                raise ValueError(f"Duplicate sanitized artifact filename in manifest: {item.filename}")
            if len(item.sha256) != 64 or item.size_bytes < 0:
                raise ValueError(f"Invalid SHA-256 or byte size for {item.filename}")
            seen_names.add(item.filename)

    notes_parts: List[str] = []
    if extra_notes and extra_notes.strip():
        notes_parts.append(extra_notes.strip())
    if ordered_artifacts:
        checksum_lines = [
            f"{item.filename} ({item.size_bytes} B) SHA-256: {item.sha256}"
            for item in ordered_artifacts
        ]
        notes_parts.append(
            "Defensive Prior-Art Cryptographic Attestation (35 U.S.C. 102(a)(1) / EPC Art. 54(2)):\n"
            + "\n".join(checksum_lines)
        )

    creator_obj: Dict[str, str] = {"name": creator_name.strip()}
    if creator_affiliation.strip():
        creator_obj["affiliation"] = creator_affiliation.strip()
    if creator_orcid and creator_orcid.strip():
        creator_obj["orcid"] = creator_orcid.strip()

    clean_kw = sanitize_keyword_list(
        keywords
        if keywords is not None
        else ["Defensive Prior Art", "AI Symbiosis", "Zero-Trust Architecture", "Open Standards"]
    )

    rel_list = list(related_identifiers) if related_identifiers else []
    if github_repo_url and github_repo_url.strip():
        clean_gh = github_repo_url.strip().rstrip(".")
        rel_list.append(
            {
                "identifier": clean_gh,
                "relation": "isSupplementTo",
                "resource_type": "software",
            }
        )
    sanitized_rel = sanitize_related_identifiers(rel_list)

    manifest: Dict[str, Any] = {
        "upload_type": upload_type,
        "title": title.strip(),
        "creators": [creator_obj],
        "description": description.strip(),
        "access_right": "open",
        "license": license_id.strip().lower(),
        "version": version.strip(),
        "publication_date": pub_date,
        "keywords": clean_kw,
    }
    if upload_type == "publication":
        manifest["publication_type"] = publication_type.strip()
    if notes_parts:
        manifest["notes"] = "\n\n".join(notes_parts)
    if sanitized_rel:
        manifest["related_identifiers"] = sanitized_rel
    if ordered_artifacts:
        manifest["custom_integrity_manifest"] = [asdict(item) for item in ordered_artifacts]
    return manifest


def strip_custom_fields_for_zenodo_webhook(manifest: Dict[str, Any]) -> Dict[str, Any]:
    allowed_keys = (
        "upload_type",
        "publication_type",
        "title",
        "creators",
        "description",
        "access_right",
        "license",
        "version",
        "publication_date",
        "keywords",
        "notes",
        "related_identifiers",
        "contributors",
        "communities",
        "grants",
        "journal_title",
        "language",
    )
    return {k: manifest[k] for k in allowed_keys if k in manifest}


def manifest_has_unfilled_placeholders(manifest: Dict[str, Any]) -> bool:
    title_val = str(manifest.get("title", ""))
    desc_val = str(manifest.get("description", ""))
    return "REPLACE_WITH_" in title_val or "REPLACE_WITH_" in desc_val


def _write_deterministic_zip_bytes(
    zf: zipfile.ZipFile,
    arcname: str,
    payload: bytes,
) -> None:
    zinfo = zipfile.ZipInfo(filename=arcname, date_time=REPRODUCIBLE_ZIP_DATETIME)
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zinfo.external_attr = (0o100644 & 0xFFFF) << 16
    zinfo.create_system = 3
    zf.writestr(zinfo, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def _write_deterministic_zip_file(
    zf: zipfile.ZipFile,
    src_path: pathlib.Path,
    arcname: str,
) -> None:
    zinfo = zipfile.ZipInfo(filename=arcname, date_time=REPRODUCIBLE_ZIP_DATETIME)
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zinfo.external_attr = (0o100644 & 0xFFFF) << 16
    zinfo.create_system = 3
    with src_path.open("rb") as src_fh, zf.open(zinfo, mode="w") as dst_fh:
        while True:
            chunk = src_fh.read(65536)
            if not chunk:
                break
            dst_fh.write(chunk)


def package_android_safe_prior_art_zip(
    artifact_paths: Sequence[pathlib.Path],
    manifest: Dict[str, Any],
    output_dir: pathlib.Path,
    bundle_stem: str = "prior_art_release_bundle",
) -> Dict[str, str]:
    clean_stem = _sanitize_flat_arcname(bundle_stem, allow_posix_backslash_normalization=False)
    if clean_stem.lower().endswith(".zip"):
        clean_stem = clean_stem[:-4]

    seen_basenames: Dict[str, pathlib.Path] = {}
    for p in artifact_paths:
        if not p.is_file():
            raise FileNotFoundError(f"Artifact file missing before packaging: {p}")
        bname = _sanitize_flat_arcname(p.name, allow_posix_backslash_normalization=True)
        if bname in ("zenodo.json", ".zenodo.json"):
            raise ValueError(f"Artifact basename collides with reserved Zenodo descriptor: {bname}")
        if bname in seen_basenames and seen_basenames[bname].resolve() != p.resolve():
            raise ValueError(
                f"Flat-archive basename collision after sanitization: {seen_basenames[bname]} vs {p} -> {bname}"
            )
        seen_basenames[bname] = p

    output_dir.mkdir(parents=True, exist_ok=True)
    full_manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, indent=4, sort_keys=False) + "\n"
    ).encode("utf-8")
    strict_dot_bytes = (
        json.dumps(strip_custom_fields_for_zenodo_webhook(manifest), ensure_ascii=False, indent=4, sort_keys=False)
        + "\n"
    ).encode("utf-8")

    visible_json_path = output_dir / "zenodo.json"
    visible_json_path.write_bytes(full_manifest_bytes)

    dot_json_path = output_dir / ".zenodo.json"
    dot_json_path.write_bytes(strict_dot_bytes)

    zip_path = output_dir / f"{clean_stem}.zip"
    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for bname in sorted(seen_basenames.keys()):
            _write_deterministic_zip_file(zf, seen_basenames[bname], arcname=bname)
        _write_deterministic_zip_bytes(zf, "zenodo.json", full_manifest_bytes)
        _write_deterministic_zip_bytes(zf, ".zenodo.json", strict_dot_bytes)

    bundle_entry = compute_file_sha256(zip_path)
    return {
        "visible_manifest_path": str(visible_json_path),
        "dot_manifest_path": str(dot_json_path),
        "zip_bundle_path": str(zip_path),
        "zip_bundle_sha256": bundle_entry.sha256,
    }


def verify_prior_art_zip_bundle(zip_path: pathlib.Path) -> BundleVerificationReport:
    errors: List[str] = []
    if not zip_path.is_file():
        return BundleVerificationReport(False, "", False, 0, (f"ZIP file not found: {zip_path}",))

    zip_digest = compute_file_sha256(zip_path).sha256
    manifest_parity = False
    verified_count = 0

    try:
        with zipfile.ZipFile(zip_path, mode="r") as zf:
            names = set(zf.namelist())
            for req in ("zenodo.json", ".zenodo.json"):
                if req not in names:
                    errors.append(f"Missing required descriptor in ZIP: {req}")

            if not errors:
                vis_manifest = json.loads(zf.read("zenodo.json").decode("utf-8"))
                dot_manifest = json.loads(zf.read(".zenodo.json").decode("utf-8"))
                if strip_custom_fields_for_zenodo_webhook(vis_manifest) != dot_manifest:
                    errors.append("Core metadata mismatch between zenodo.json and .zenodo.json")
                else:
                    manifest_parity = True

                expected_items = vis_manifest.get("custom_integrity_manifest", [])
                if not isinstance(expected_items, list) or not expected_items:
                    errors.append("Manifest lacks non-empty custom_integrity_manifest list")
                else:
                    expected_names: set[str] = set()
                    for entry in expected_items:
                        fname = str(entry.get("filename", ""))
                        exp_size = int(entry.get("size_bytes", -1))
                        exp_sha = str(entry.get("sha256", "")).lower()
                        expected_names.add(fname)
                        if fname not in names:
                            errors.append(f"Attested artifact missing from ZIP: {fname}")
                            continue
                        h = hashlib.sha256()
                        actual_size = 0
                        with zf.open(fname, "r") as item_fh:
                            while True:
                                chunk = item_fh.read(65536)
                                if not chunk:
                                    break
                                h.update(chunk)
                                actual_size += len(chunk)
                        if actual_size != exp_size:
                            errors.append(f"Size mismatch on {fname}: expected {exp_size}, got {actual_size}")
                        elif h.hexdigest() != exp_sha:
                            errors.append(f"SHA-256 mismatch on {fname}: expected {exp_sha}, got {h.hexdigest()}")
                        else:
                            verified_count += 1

                    unexpected = names - expected_names - {"zenodo.json", ".zenodo.json"}
                    if unexpected:
                        errors.append(f"Unattested extra files inside ZIP: {sorted(unexpected)}")
    except (zipfile.BadZipFile, json.JSONDecodeError, KeyError, ValueError) as exc:
        errors.append(f"Archive parse error: {exc}")

    return BundleVerificationReport(
        valid=(len(errors) == 0),
        zip_sha256=zip_digest,
        manifest_parity_ok=manifest_parity,
        verified_artifact_count=verified_count,
        errors=tuple(errors),
    )


def generate_github_repo_bridge_files(
    repo_dir: pathlib.Path,
    manifest: Dict[str, Any],
    include_github_action: bool = True,
) -> Dict[str, str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    strict_meta = strip_custom_fields_for_zenodo_webhook(manifest)
    strict_bytes = (json.dumps(strict_meta, ensure_ascii=False, indent=4) + "\n").encode("utf-8")
    full_bytes = (json.dumps(manifest, ensure_ascii=False, indent=4) + "\n").encode("utf-8")

    dot_path = repo_dir / ".zenodo.json"
    vis_path = repo_dir / "zenodo.json"
    dot_path.write_bytes(strict_bytes)
    vis_path.write_bytes(full_bytes)

    result: Dict[str, str] = {
        "dot_zenodo_json": str(dot_path),
        "visible_zenodo_json": str(vis_path),
    }

    if include_github_action:
        wf_dir = repo_dir / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        wf_path = wf_dir / "zenodo_control_panel.yml"
        wf_lines = [
            "name: Zenodo One-Click Control Panel",
            "on:",
            "  workflow_dispatch:",
            "    inputs:",
            "      action_mode:",
            "        description: 'Select Zenodo operation'",
            "        required: true",
            "        default: 'upload_draft_individual'",
            "        type: choice",
            "        options:",
            "          - upload_draft_individual",
            "          - publish_live_individual",
            "          - fix_october_4_records",
            "          - upload_draft_zip",
            "      target_env:",
            "        description: 'Target Zenodo environment'",
            "        required: true",
            "        default: 'production'",
            "        type: choice",
            "        options:",
            "          - production",
            "          - sandbox",
            "      scan_folder:",
            "        description: 'Folder in repo containing PDFs and artifacts (default: root .)'",
            "        required: false",
            "        default: '.'",
            "        type: string",
            "      manifest_file:",
            "        description: 'Manifest JSON path (zenodo.json or zenodo_template.json)'",
            "        required: false",
            "        default: 'zenodo.json'",
            "        type: string",
            "  release:",
            "    types: [published]",
            "",
            "jobs:",
            "  zenodo-control-panel:",
            "    runs-on: ubuntu-latest",
            "    steps:",
            "      - name: Checkout repository",
            "        uses: actions/checkout@v4",
            "        env:",
            "          FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: 'true'",
            "",
            "      - name: Set up Python 3.11",
            "        uses: actions/setup-python@v5",
            "        env:",
            "          FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: 'true'",
            "        with:",
            "          python-version: '3.11'",
            "",
            "      - name: Check ZENODO_ACCESS_TOKEN repository secret",
            "        env:",
            "          ZENODO_ACCESS_TOKEN: ${{ secrets.ZENODO_ACCESS_TOKEN }}",
            "        run: |",
            "          if [ -z \"$ZENODO_ACCESS_TOKEN\" ]; then",
            "            echo \"::error::Secret ZENODO_ACCESS_TOKEN is empty! Open Repo -> Settings -> Secrets and variables -> Actions -> New repository secret.\"",
            "            exit 1",
            "          fi",
            "",
            "      - name: Execute Zenodo Operation",
            "        env:",
            "          ZENODO_ACCESS_TOKEN: ${{ secrets.ZENODO_ACCESS_TOKEN }}",
            "          EVENT_NAME: ${{ github.event_name }}",
            "          ACTION_MODE: ${{ inputs.action_mode }}",
            "          TARGET_ENV: ${{ inputs.target_env }}",
            "          SCAN_FOLDER: ${{ inputs.scan_folder }}",
            "          MANIFEST_FILE: ${{ inputs.manifest_file }}",
            "        run: |",
            "          set -euo pipefail",
            "          KIT_SCRIPT=\"\"",
            "          for cand in zenodo_github_universal_kit.py zenodo_github_universal_kit_v8_2.py zenodo_github_universal_kit_v8_1.py; do",
            "            if [ -f \"$cand\" ]; then",
            "              KIT_SCRIPT=\"$cand\"",
            "              break",
            "            fi",
            "          done",
            "          if [ -z \"$KIT_SCRIPT\" ]; then",
            "            KIT_SCRIPT=$(find . -maxdepth 2 -name \"zenodo_github_universal_kit*.py\" | head -n 1 || true)",
            "          fi",
            "          ENV_FLAG=\"\"",
            "          if [ \"${TARGET_ENV:-production}\" = \"production\" ]; then",
            "            ENV_FLAG=\"--production\"",
            "          fi",
            "          MANIFEST_PATH=\"${MANIFEST_FILE:-zenodo.json}\"",
            "          if [ ! -f \"$MANIFEST_PATH\" ]; then",
            "            for mcand in zenodo.json zenodo_template.json .zenodo.json; do",
            "              if [ -f \"$mcand\" ]; then",
            "                MANIFEST_PATH=\"$mcand\"",
            "                break",
            "              fi",
            "            done",
            "          fi",
            "          MODE=\"${ACTION_MODE:-upload_draft_individual}\"",
            "          if [ \"$EVENT_NAME\" = \"release\" ]; then",
            "            MODE=\"upload_draft_individual\"",
            "            ENV_FLAG=\"--production\"",
            "          fi",
            "          if [ \"$MODE\" = \"fix_october_4_records\" ]; then",
            "            python3 \"$KIT_SCRIPT\" --fix-existing-4 $ENV_FLAG | tee zenodo_result.json",
            "          elif [ \"$MODE\" = \"publish_live_individual\" ]; then",
            "            python3 \"$KIT_SCRIPT\" --from-manifest \"$MANIFEST_PATH\" --scan-dir \"${SCAN_FOLDER:-.}\" --upload-individual --publish $ENV_FLAG | tee zenodo_result.json",
            "          elif [ \"$MODE\" = \"upload_draft_zip\" ]; then",
            "            python3 \"$KIT_SCRIPT\" --from-manifest \"$MANIFEST_PATH\" --scan-dir \"${SCAN_FOLDER:-.}\" --upload-zip-draft $ENV_FLAG | tee zenodo_result.json",
            "          else",
            "            python3 \"$KIT_SCRIPT\" --from-manifest \"$MANIFEST_PATH\" --scan-dir \"${SCAN_FOLDER:-.}\" --upload-individual $ENV_FLAG | tee zenodo_result.json",
            "          fi",
            "          if [ -n \"${GITHUB_STEP_SUMMARY:-}\" ] && [ -f zenodo_result.json ]; then",
            "            echo \"### Zenodo Execution Receipt\" >> \"$GITHUB_STEP_SUMMARY\"",
            "            echo '\x60\x60\x60json' >> \"$GITHUB_STEP_SUMMARY\"",
            "            cat zenodo_result.json >> \"$GITHUB_STEP_SUMMARY\"",
            "            echo '\x60\x60\x60' >> \"$GITHUB_STEP_SUMMARY\"",
            "          fi",
            "",
        ]
        wf_path.write_text("\n".join(wf_lines), encoding="utf-8")
        result["github_workflow"] = str(wf_path)

    return result


def _default_urllib_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
) -> Tuple[int, bytes]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Refusing non-HTTPS Zenodo API call (credential protection): {url}")
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=45.0) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as err:
        err_body = err.read() if err.fp is not None else b""
        raise RuntimeError(
            f"Zenodo HTTP {err.code} on {method} {url}: {err_body.decode('utf-8', 'replace')}"
        ) from err


def _strip_trailing_dots_in_github_strings(obj: Any, bad_urls: set[str], replacement_url: Optional[str]) -> Any:
    if isinstance(obj, str):
        stripped = obj.strip()
        if stripped in bad_urls or (stripped.startswith("https://github.com/") and stripped.endswith(".")):
            return replacement_url if replacement_url else stripped.rstrip(".")
        return obj
    if isinstance(obj, list):
        return [_strip_trailing_dots_in_github_strings(x, bad_urls, replacement_url) for x in obj]
    if isinstance(obj, dict):
        return {k: _strip_trailing_dots_in_github_strings(v, bad_urls, replacement_url) for k, v in obj.items()}
    return obj


class ZenodoDepositClient:
    def __init__(
        self,
        access_token: str,
        base_url: str = ZENODO_SANDBOX_BASE_URL,
        transport: Optional[HttpTransportFn] = None,
    ) -> None:
        tok = access_token.strip()
        if len(tok) < 8:
            raise ValueError("Zenodo access_token must be non-empty (>= 8 chars)")
        parsed = urllib.parse.urlparse(base_url.strip().rstrip("/"))
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError(f"Zenodo base_url must use https:// scheme (got {base_url!r})")
        self._token = tok
        self.base_url = base_url.strip().rstrip("/")
        self._transport: HttpTransportFn = transport if transport is not None else _default_urllib_transport

    def _auth_headers(self, content_type: str = "application/json") -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": content_type,
            "Accept": "application/json",
            "User-Agent": "ZenodoGitHubUniversalKit/8.2.0",
        }

    @staticmethod
    def to_deposit_api_metadata(manifest: Dict[str, Any]) -> Dict[str, Any]:
        return {"metadata": strip_custom_fields_for_zenodo_webhook(manifest)}

    def create_draft_and_upload_files(
        self,
        manifest: Dict[str, Any],
        files_to_upload: Sequence[pathlib.Path],
        publish_immediately: bool = False,
    ) -> Dict[str, Any]:
        if not files_to_upload:
            raise ValueError("files_to_upload must contain at least one file")
        if publish_immediately and manifest_has_unfilled_placeholders(manifest):
            raise ValueError(
                "Refusing live DOI publication (--publish) while REPLACE_WITH_ placeholders remain in "
                "manifest title or description. Edit zenodo.json first or use upload_draft_individual."
            )

        seen_upload_names: Dict[str, pathlib.Path] = {}
        for fp in files_to_upload:
            if not fp.is_file():
                raise FileNotFoundError(f"Upload file missing: {fp}")
            sanitized_name = _sanitize_flat_arcname(fp.name, allow_posix_backslash_normalization=True)
            if sanitized_name in seen_upload_names and seen_upload_names[sanitized_name].resolve() != fp.resolve():
                raise ValueError(
                    f"Sanitized upload filename collision: {seen_upload_names[sanitized_name]} vs {fp} -> {sanitized_name}"
                )
            seen_upload_names[sanitized_name] = fp

        create_url = f"{self.base_url}/api/deposit/depositions"
        payload_bytes = json.dumps(self.to_deposit_api_metadata(manifest), ensure_ascii=False).encode("utf-8")
        status, raw_resp = self._transport("POST", create_url, self._auth_headers("application/json"), payload_bytes)
        if status not in (200, 201):
            raise RuntimeError(f"Unexpected HTTP status {status} creating Zenodo draft")

        dep = json.loads(raw_resp.decode("utf-8"))
        dep_id = dep.get("id")
        links = dep.get("links", {})
        bucket_url = str(links.get("bucket", "")).rstrip("/")
        if not bucket_url or not bucket_url.startswith("https://"):
            raise RuntimeError(f"Zenodo response missing valid HTTPS bucket URL: {links}")

        uploaded_receipts: List[Dict[str, Any]] = []
        for fp in files_to_upload:
            local_entry = compute_file_sha256(fp)
            encoded_name = urllib.parse.quote(local_entry.filename)
            put_url = f"{bucket_url}/{encoded_name}"
            raw_file_bytes = fp.read_bytes()
            f_status, f_resp = self._transport(
                "PUT",
                put_url,
                self._auth_headers("application/octet-stream"),
                raw_file_bytes,
            )
            if f_status not in (200, 201):
                raise RuntimeError(f"Unexpected HTTP status {f_status} uploading {local_entry.filename}")
            f_json = json.loads(f_resp.decode("utf-8"))
            remote_size = f_json.get("size")
            if remote_size is not None and int(remote_size) != local_entry.size_bytes:
                raise RuntimeError(
                    f"Remote size mismatch for {local_entry.filename}: {remote_size} != {local_entry.size_bytes}"
                )
            rec_item: Dict[str, Any] = {
                "filename": local_entry.filename,
                "size_bytes": local_entry.size_bytes,
                "sha256": local_entry.sha256,
                "remote_checksum": f_json.get("checksum", ""),
            }
            if fp.name != local_entry.filename:
                rec_item["original_disk_name"] = fp.name
            uploaded_receipts.append(rec_item)

        published = False
        doi = str(dep.get("metadata", {}).get("prereserve_doi", {}).get("doi", dep.get("doi", "")))
        if publish_immediately:
            publish_url = str(links.get("publish", f"{create_url}/{dep_id}/actions/publish"))
            p_status, p_resp = self._transport("POST", publish_url, self._auth_headers("application/json"), b"")
            if p_status not in (200, 202):
                raise RuntimeError(f"Unexpected HTTP status {p_status} publishing Zenodo deposition")
            p_json = json.loads(p_resp.decode("utf-8"))
            doi = str(p_json.get("doi", doi))
            published = True

        result_obj: Dict[str, Any] = {
            "deposition_id": dep_id,
            "state": "published" if published else "unsubmitted_draft",
            "doi": doi,
            "html_draft_url": str(links.get("latest_draft_html", links.get("html", ""))),
            "uploaded_files": uploaded_receipts,
        }
        if manifest_has_unfilled_placeholders(manifest):
            result_obj["warnings"] = [
                "Draft created with placeholder title/description from template. Edit title/description on Zenodo Draft page or in zenodo.json before publishing."
            ]
        return result_obj

    def patch_published_record_metadata(
        self,
        record_id: int,
        clean_keywords: Sequence[str],
        clean_github_url: Optional[str] = None,
        strip_trailing_dot_urls: Optional[Sequence[str]] = None,
        append_note: Optional[str] = None,
        commit_publish: bool = True,
    ) -> Dict[str, Any]:
        dep_url = f"{self.base_url}/api/deposit/depositions/{record_id}"
        g_status, g_raw = self._transport("GET", dep_url, self._auth_headers("application/json"), None)
        if g_status != 200:
            raise RuntimeError(f"Failed to fetch Zenodo record {record_id}: HTTP {g_status}")
        dep_obj = json.loads(g_raw.decode("utf-8"))

        if dep_obj.get("submitted") is True or dep_obj.get("state") == "done":
            edit_url = f"{dep_url}/actions/edit"
            e_status, e_raw = self._transport("POST", edit_url, self._auth_headers("application/json"), b"")
            if e_status not in (200, 201):
                raise RuntimeError(f"Failed to unlock metadata edit on {record_id}: HTTP {e_status}")
            dep_obj = json.loads(e_raw.decode("utf-8"))

        raw_meta = dict(dep_obj.get("metadata", {}))
        # Remove read-only computed fields before PUT
        raw_meta.pop("prereserve_doi", None)
        raw_meta.pop("relations", None)

        # Normalize license ID format for InvenioRDM legacy PUT validator
        lic_val = raw_meta.get("license")
        if isinstance(lic_val, dict) and "id" in lic_val:
            raw_meta["license"] = str(lic_val["id"]).strip().lower()
        elif isinstance(lic_val, str) and lic_val.strip():
            raw_meta["license"] = lic_val.strip().lower()

        bad_urls = set(strip_trailing_dot_urls or [])
        meta: Dict[str, Any] = _strip_trailing_dots_in_github_strings(raw_meta, bad_urls, clean_github_url)
        meta["keywords"] = sanitize_keyword_list(clean_keywords)

        existing_rel = list(meta.get("related_identifiers", []))
        found_clean_gh = any(
            str(item.get("identifier", "")).strip() == clean_github_url for item in existing_rel
        ) if clean_github_url else False

        # Also check if repository URL is already stored in InvenioRDM custom code:codeRepository
        custom_block = meta.get("custom", {})
        has_custom_repo = (
            isinstance(custom_block, dict)
            and clean_github_url is not None
            and custom_block.get("code:codeRepository") == clean_github_url
        )

        if clean_github_url and not found_clean_gh and not has_custom_repo:
            existing_rel.append(
                {
                    "identifier": clean_github_url,
                    "relation": "isSupplementTo",
                    "resource_type": "software",
                }
            )
        if existing_rel:
            meta["related_identifiers"] = sanitize_related_identifiers(existing_rel)

        if append_note and append_note.strip():
            cur_notes = str(meta.get("notes", "")).strip()
            if append_note.strip() not in cur_notes:
                meta["notes"] = f"{cur_notes}\n\n{append_note.strip()}".strip()

        put_payload = json.dumps({"metadata": meta}, ensure_ascii=False).encode("utf-8")
        u_status, u_raw = self._transport("PUT", dep_url, self._auth_headers("application/json"), put_payload)
        if u_status != 200:
            raise RuntimeError(f"Failed to PUT updated metadata for {record_id}: HTTP {u_status}")
        updated_dep = json.loads(u_raw.decode("utf-8"))

        final_state = "metadata_draft_saved"
        if commit_publish:
            pub_url = f"{dep_url}/actions/publish"
            p_status, p_raw = self._transport("POST", pub_url, self._auth_headers("application/json"), b"")
            if p_status not in (200, 202):
                raise RuntimeError(f"Failed to re-publish metadata edit on {record_id}: HTTP {p_status}")
            updated_dep = json.loads(p_raw.decode("utf-8"))
            final_state = "published_metadata_updated"

        return {
            "record_id": record_id,
            "doi": updated_dep.get("doi", f"10.5281/zenodo.{record_id}"),
            "state": final_state,
            "keywords_count": len(meta["keywords"]),
            "related_identifiers": meta.get("related_identifiers", []),
            "custom": meta.get("custom", {}),
        }

    def repair_all_four_october_2026_records(self, commit_publish: bool = True) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for rec_id, spec in sorted(EXISTING_OCTOBER_2026_RECORDS_PATCHES.items()):
            res = self.patch_published_record_metadata(
                record_id=rec_id,
                clean_keywords=spec["clean_keywords"],
                clean_github_url=spec.get("clean_github_url"),
                strip_trailing_dot_urls=spec.get("strip_trailing_dot_urls"),
                append_note=spec.get("version_clarification_note"),
                commit_publish=commit_publish,
            )
            results.append(res)
        return results


def collect_release_artifacts_from_dir(
    scan_dir: pathlib.Path,
    extensions: Sequence[str] = (".pdf", ".h", ".c", ".cpp", ".py", ".md", ".docx", ".zip"),
) -> List[pathlib.Path]:
    if not scan_dir.is_dir():
        raise NotADirectoryError(f"Scan directory not found: {scan_dir}")
    allowed_ext = {e.lower() for e in extensions}
    found: List[pathlib.Path] = []
    for entry in sorted(scan_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        if _is_excluded_helper_filename(entry.name):
            continue
        if entry.suffix.lower() in allowed_ext:
            found.append(entry)
    return found


def build_universal_template_preset_json() -> Dict[str, Any]:
    return {
        "_INSTRUCTIONS_RU": (
            "ШАБЛОН РЕЛИЗА ZENODO + GITHUB (v8.2.0). Для новой публикации поменяйте только title, "
            "description, version и publication_date. Для автопубликации через GitHub положите этот файл "
            "в корень репозитория под именем .zenodo.json (или zenodo.json для панели GitHub Actions)."
        ),
        "upload_type": "publication",
        "publication_type": "technicalnote",
        "title": "REPLACE_WITH_PUBLICATION_TITLE",
        "version": "1.0.0",
        "publication_date": "2026-12-18",
        "access_right": "open",
        "license": "cc-by-4.0",
        "creators": [
            {
                "name": "Polozok, Artem",
                "affiliation": "Independent Systems Architect & Inventor",
            }
        ],
        "description": (
            "REPLACE_WITH_ABSTRACT_OR_DESCRIPTION. Technical specification and defensive prior-art "
            "disclosure within the Binary Symbiosis and .uni zero-copy cognitive architecture ecosystem."
        ),
        "keywords": [
            "Artificial Intelligence",
            "AI Symbiosis",
            "Zero-Trust Architecture",
            "Universal Neural Interaction",
            "Universal Node Identity",
            "Zero-Parsing Inference",
            "Defensive Prior Art",
        ],
        "related_identifiers": [
            {
                "identifier": "10.5281/zenodo.23167888",
                "relation": "isSupplementTo",
                "resource_type": "publication-workingpaper",
            },
            {
                "identifier": "10.5281/zenodo.23212142",
                "relation": "isSupplementTo",
                "resource_type": "publication-workingpaper",
            },
            {
                "identifier": "10.5281/zenodo.23408488",
                "relation": "isSupplementTo",
                "resource_type": "publication-workingpaper",
            },
            {
                "identifier": "10.5281/zenodo.23480946",
                "relation": "isSupplementTo",
                "resource_type": "publication-workingpaper",
            },
        ],
        "notes": "Dual-track release: specifications under CC-BY-4.0; reference code modules under MIT / USPL-1.0.",
    }


def run_self_tests() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="zenodo_gh_kit_v8_2_") as tmp:
        tmp_dir = pathlib.Path(tmp)

        # 1. Regression test for exact POSIX LaTeX filename from BinesBio/uni-format-spec traceback!
        if os.name != "nt":
            latex_md = tmp_dir / "Cryptographic Notary, \\Delta t Timelock, and Duress Steganography.md"
            latex_md.write_text("# Cryptographic Notary & Delta t Timelock\n", encoding="utf-8")
            latex_entry = compute_file_sha256(latex_md)
            assert latex_entry.filename == "Cryptographic Notary, Delta t Timelock, and Duress Steganography.md"

        # Path traversal strings MUST still be rejected
        for evil in ("../etc/passwd", "..\\Windows\\win.ini", "sub/file.pdf", "C:\\secret.pdf", "", ".", ".."):
            try:
                _sanitize_flat_arcname(evil, allow_posix_backslash_normalization=True)
                raise AssertionError(f"Failed to reject unsafe path: {evil!r}")
            except ValueError:
                pass

        # 2. Helper exclusion regression test (`zenodo_github_universal_kit_v8_1.py` must be skipped)
        (tmp_dir / "zenodo_github_universal_kit_v8_1.py").write_text("# helper\n", encoding="utf-8")
        (tmp_dir / "zenodo_template_2.json").write_text("{}\n", encoding="utf-8")
        pdf_a = tmp_dir / "SPEC_SYMBIOSIS_V8.pdf"
        hdr_b = tmp_dir / "uni_core_stub.h"
        pdf_a.write_bytes(b"%PDF-1.4\n%Mock PDF payload for Zenodo preview verification\n%%EOF\n")
        hdr_b.write_text("#ifndef UNI_CORE_STUB_H\n#define UNI_CORE_STUB_H 1\n#endif\n", encoding="utf-8")

        scanned = collect_release_artifacts_from_dir(tmp_dir)
        scanned_names = [p.name for p in scanned]
        assert "zenodo_github_universal_kit_v8_1.py" not in scanned_names
        assert "zenodo_template_2.json" not in scanned_names
        assert "SPEC_SYMBIOSIS_V8.pdf" in scanned_names

        entries = [compute_file_sha256(p) for p in scanned]
        manifest = build_inveniordm_zenodo_manifest(
            title="Symbiosis Universal Release Kit Self-Test",
            description="Automated verification of POSIX LaTeX filename normalization and Zenodo API repair.",
            version="8.2.0",
            publication_date="2026-12-18",
            artifacts=entries,
            github_repo_url="https://github.com/BinesBio/uni-format-spec.",
        )
        assert "scheme" not in manifest["related_identifiers"][0]

        pkg1 = package_android_safe_prior_art_zip(scanned, manifest, tmp_dir / "out1", "symbiosis_v8_2")
        audit = verify_prior_art_zip_bundle(pathlib.Path(pkg1["zip_bundle_path"]))
        assert audit.valid is True and audit.manifest_parity_ok is True
        assert audit.verified_artifact_count == len(scanned)

        # 3. Verify placeholder live-publish guard & 4-record InvenioRDM metadata repair (including custom.code:codeRepository)
        mock_records_db: Dict[int, Dict[str, Any]] = {
            23167888: {
                "id": 23167888,
                "submitted": True,
                "state": "done",
                "doi": "10.5281/zenodo.23167888",
                "metadata": {
                    "title": EXISTING_OCTOBER_2026_RECORDS_PATCHES[23167888]["expected_title"],
                    "license": {"id": "CC-BY-4.0"},
                    "prereserve_doi": {"doi": "10.5281/zenodo.23167888"},
                    "relations": {"version": []},
                    "keywords": ["• • Artificial Intelligence, Technological Singularity, Zero-Trust Architecture"],
                },
            },
            23212142: {
                "id": 23212142,
                "submitted": True,
                "state": "done",
                "doi": "10.5281/zenodo.23212142",
                "metadata": {
                    "title": EXISTING_OCTOBER_2026_RECORDS_PATCHES[23212142]["expected_title"],
                    "license": "CC-BY-4.0",
                    "keywords": ["Artificial Intelligence, Uni (Universal Neural Interaction / Universal Node"],
                },
            },
            23408488: {
                "id": 23408488,
                "submitted": True,
                "state": "done",
                "doi": "10.5281/zenodo.23408488",
                "metadata": {
                    "title": EXISTING_OCTOBER_2026_RECORDS_PATCHES[23408488]["expected_title"],
                    "license": "cc-by-4.0",
                    "keywords": ["Uni (Universal Neural Interaction / Universal Node"],
                    "notes": "Initial v2 note.",
                },
            },
            23480946: {
                "id": 23480946,
                "submitted": True,
                "state": "done",
                "doi": "10.5281/zenodo.23480946",
                "metadata": {
                    "title": EXISTING_OCTOBER_2026_RECORDS_PATCHES[23480946]["expected_title"],
                    "license": "MIT",
                    "keywords": ["Life Cycle Assessment (LCA); Thermodynamic Economics; Right to Repair"],
                    "custom": {
                        "code:codeRepository": "https://github.com/BinesBio/A-mathematical-tool-for-environmental-accountability."
                    },
                },
            },
        }

        def _mock_transport(
            method: str,
            url: str,
            headers: Dict[str, str],
            body: Optional[bytes],
        ) -> Tuple[int, bytes]:
            if method == "POST" and url.endswith("/api/deposit/depositions"):
                return (
                    201,
                    json.dumps(
                        {
                            "id": 990002,
                            "metadata": {"prereserve_doi": {"doi": "10.5281/zenodo.990002"}},
                            "links": {
                                "bucket": "https://sandbox.zenodo.org/api/files/bucket-v82",
                                "latest_draft_html": "https://sandbox.zenodo.org/deposit/990002",
                            },
                        }
                    ).encode("utf-8"),
                )
            if method == "PUT" and "/api/files/bucket-v82/" in url:
                assert "%5C" not in url  # Backslash must never appear in Bucket URL
                raw = body or b""
                return (
                    200,
                    json.dumps({"size": len(raw), "checksum": f"md5:{hashlib.md5(raw).hexdigest()}"}).encode("utf-8"),
                )

            m_rec = re.search(r"/api/deposit/depositions/(\d+)(/actions/(edit|publish))?$", url)
            if m_rec:
                rid = int(m_rec.group(1))
                action = m_rec.group(3)
                rec = mock_records_db[rid]
                if method == "GET" and action is None:
                    return 200, json.dumps(rec).encode("utf-8")
                if method == "POST" and action == "edit":
                    rec["state"] = "inprogress"
                    return 201, json.dumps(rec).encode("utf-8")
                if method == "PUT" and action is None:
                    incoming = json.loads((body or b"{}").decode("utf-8"))
                    assert "prereserve_doi" not in incoming["metadata"]
                    assert "relations" not in incoming["metadata"]
                    rec["metadata"] = incoming["metadata"]
                    return 200, json.dumps(rec).encode("utf-8")
                if method == "POST" and action == "publish":
                    rec["state"] = "done"
                    return 202, json.dumps(rec).encode("utf-8")

            raise AssertionError(f"Unexpected HTTP call: {method} {url}")

        client = ZenodoDepositClient("mock_pat_token_v82", base_url=ZENODO_SANDBOX_BASE_URL, transport=_mock_transport)

        # Placeholder manifest must allow Draft (with warning) but block --publish
        tpl_manifest = build_inveniordm_zenodo_manifest(
            title="REPLACE_WITH_PUBLICATION_TITLE",
            description="REPLACE_WITH_ABSTRACT_OR_DESCRIPTION",
            artifacts=entries,
        )
        draft_res = client.create_draft_and_upload_files(tpl_manifest, scanned, publish_immediately=False)
        assert draft_res["state"] == "unsubmitted_draft" and "warnings" in draft_res
        try:
            client.create_draft_and_upload_files(tpl_manifest, scanned, publish_immediately=True)
            raise AssertionError("Should have blocked --publish on placeholder manifest")
        except ValueError:
            pass

        repaired = client.repair_all_four_october_2026_records(commit_publish=True)
        assert len(repaired) == 4
        assert mock_records_db[23480946]["metadata"]["custom"]["code:codeRepository"] == (
            "https://github.com/BinesBio/A-mathematical-tool-for-environmental-accountability"
        )
        assert mock_records_db[23167888]["metadata"]["license"] == "cc-by-4.0"

    print(
        "[PASS] zenodo_github_universal_kit.py v8.2.0: "
        "POSIX LaTeX backslash filename normalization (`\\Delta t`), helper self-exclusion, "
        "placeholder live-DOI guard, and 4-record InvenioRDM repair verified."
    )
    return {"status": "PASS", "version": "8.2.0"}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Universal CERN Zenodo & GitHub Release Kit (v8.2.0) — Termux / GitHub Actions Zero-Dependency CLI."
    )
    parser.add_argument("--selftest", action="store_true", help="Run built-in verification suite.")
    parser.add_argument("--write-template", type=str, default="", help="Write clean master zenodo_template.json.")
    parser.add_argument("--from-manifest", type=str, default="", help="Load metadata from zenodo.json.")
    parser.add_argument("--init-github-repo", type=str, default="", help="Initialize GitHub repo bridge files.")
    parser.add_argument("--fix-existing-4", action="store_true", help="Repair metadata on 4 October 2026 records.")
    parser.add_argument("--verify-bundle", type=str, default="", help="Cryptographically verify an existing .zip.")
    parser.add_argument("--scan-dir", type=str, default="", help="Auto-collect PDF/code artifacts from directory.")
    parser.add_argument("--files", nargs="*", default=[], help="Explicit artifact files to upload or package.")
    parser.add_argument("--title", type=str, default="", help="Override publication title.")
    parser.add_argument("--description", type=str, default="", help="Override abstract/description.")
    parser.add_argument("--version", type=str, default="", help="Override semantic version.")
    parser.add_argument("--date", type=str, default="2026-12-18", help="ISO publication date (YYYY-MM-DD).")
    parser.add_argument("--license", type=str, default="cc-by-4.0", help="SPDX license ID.")
    parser.add_argument("--github-url", type=str, default="", help="Related GitHub repository URL.")
    parser.add_argument("--out-dir", type=str, default="./zenodo_release_out", help="Output folder for bundle.")
    parser.add_argument("--bundle-stem", type=str, default="prior_art_release_bundle", help="ZIP stem filename.")
    parser.add_argument("--upload-individual", action="store_true", help="Upload files individually to Zenodo Draft.")
    parser.add_argument("--upload-zip-draft", action="store_true", help="Package ZIP and upload to Zenodo Draft.")
    parser.add_argument("--publish", action="store_true", help="Mint final DOI immediately after upload.")
    parser.add_argument("--production", action="store_true", help="Target zenodo.org (default: sandbox.zenodo.org).")
    parser.add_argument("--token-env", type=str, default="ZENODO_ACCESS_TOKEN", help="Env var holding Zenodo PAT.")
    args = parser.parse_args(argv)

    if args.selftest:
        run_self_tests()
        return 0

    if args.write_template:
        tpl = build_universal_template_preset_json()
        out_p = pathlib.Path(args.write_template)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(tpl, ensure_ascii=False, indent=4) + "\n", encoding="utf-8")
        print(json.dumps({"written_template": str(out_p)}, ensure_ascii=False, indent=2))
        return 0

    if args.verify_bundle:
        rep = verify_prior_art_zip_bundle(pathlib.Path(args.verify_bundle))
        print(json.dumps(asdict(rep), ensure_ascii=False, indent=2))
        return 0 if rep.valid else 1

    if args.fix_existing_4:
        token = os.environ.get(args.token_env, "").strip()
        if not token:
            raise RuntimeError(f"Environment variable {args.token_env} is empty or unset")
        base = ZENODO_PROD_BASE_URL if args.production else ZENODO_SANDBOX_BASE_URL
        client = ZenodoDepositClient(access_token=token, base_url=base)
        repaired = client.repair_all_four_october_2026_records(commit_publish=True)
        print(json.dumps({"repaired_records": repaired}, ensure_ascii=False, indent=2))
        return 0

    loaded_meta: Dict[str, Any] = {}
    if args.from_manifest:
        raw_loaded = json.loads(pathlib.Path(args.from_manifest).read_text(encoding="utf-8"))
        loaded_meta = {k: v for k, v in raw_loaded.items() if not k.startswith("_")}

    paths: List[pathlib.Path] = [pathlib.Path(f) for f in args.files]
    if args.scan_dir:
        paths.extend(collect_release_artifacts_from_dir(pathlib.Path(args.scan_dir)))

    entries = [compute_file_sha256(p) for p in paths] if paths else []

    if loaded_meta or paths or args.init_github_repo:
        creators = loaded_meta.get("creators", [{"name": "Polozok, Artem"}])
        creator_name = creators[0].get("name", "Polozok, Artem") if creators else "Polozok, Artem"
        creator_aff = creators[0].get("affiliation", "Independent Systems Architect & Inventor") if creators else ""
        creator_orcid = creators[0].get("orcid") if creators else None

        manifest = build_inveniordm_zenodo_manifest(
            title=args.title or loaded_meta.get("title", "Technical Prior-Art Disclosure"),
            description=args.description or loaded_meta.get("description", "Cryptographically attested disclosure."),
            creator_name=creator_name,
            version=args.version or loaded_meta.get("version", "1.0.0"),
            publication_date=args.date if args.date != "2026-12-18" or "publication_date" not in loaded_meta else loaded_meta["publication_date"],
            artifacts=entries if entries else None,
            upload_type=loaded_meta.get("upload_type", "publication"),
            publication_type=loaded_meta.get("publication_type", "technicalnote"),
            license_id=args.license if args.license != "cc-by-4.0" or "license" not in loaded_meta else loaded_meta["license"],
            keywords=loaded_meta.get("keywords"),
            creator_affiliation=creator_aff,
            creator_orcid=creator_orcid,
            github_repo_url=args.github_url or None,
            related_identifiers=loaded_meta.get("related_identifiers"),
            extra_notes=loaded_meta.get("notes"),
        )

        output_summary: Dict[str, Any] = {}
        if args.init_github_repo:
            output_summary["github_bridge"] = generate_github_repo_bridge_files(
                pathlib.Path(args.init_github_repo), manifest, include_github_action=True
            )

        pkg: Optional[Dict[str, str]] = None
        if paths:
            pkg = package_android_safe_prior_art_zip(
                paths, manifest, pathlib.Path(args.out_dir), bundle_stem=args.bundle_stem
            )
            output_summary["package"] = pkg

        if args.upload_individual or args.upload_zip_draft:
            token = os.environ.get(args.token_env, "").strip()
            if not token:
                raise RuntimeError(f"Environment variable {args.token_env} is empty or unset")
            base = ZENODO_PROD_BASE_URL if args.production else ZENODO_SANDBOX_BASE_URL
            client = ZenodoDepositClient(access_token=token, base_url=base)
            if args.upload_individual:
                if not paths:
                    raise ValueError("--upload-individual requires --files or --scan-dir with at least 1 file")
                output_summary["zenodo_deposit"] = client.create_draft_and_upload_files(
                    manifest, paths, publish_immediately=args.publish
                )
            elif args.upload_zip_draft and pkg is not None:
                output_summary["zenodo_deposit"] = client.create_draft_and_upload_files(
                    manifest, [pathlib.Path(pkg["zip_bundle_path"])], publish_immediately=args.publish
                )

        print(json.dumps(output_summary, ensure_ascii=False, indent=2))
        return 0

    run_self_tests()
    return 0


if __name__ == "__main__":
    sys.exit(main())
