"""Verify the audit log's hash chains (ADR 0006). Exits 1 if anything is wrong.

Reports modified rows (hash mismatch), deleted rows (sequence gaps), rows that do
not follow their predecessor (re-linked or reordered), duplicated sequence
numbers, retention checkpoints this application did not write, and chains that end
before what the SIEM already received.

What the SIEM received is read from a cursor in the same database, so someone who can
write to the whole database can rewind it. ``--siem-export`` compares every event with
the SIEM's own copy instead, which they cannot reach.
"""

from __future__ import annotations

import hmac
import json
import uuid
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser

from apps.auditlogs import chain
from apps.auditlogs.models import AuditChainCheckpoint, AuditExportCursor, AuditLog
from apps.common import rls
from apps.organizations.models import Organization


def read_siem_export(path: str) -> tuple[dict[str, dict[int, str]], list[chain.Finding]]:
    """Hashes by chain and sequence number, from the events ``stream_audit_log`` sent.

    shortcut: holds one hash per event in memory, fine for millions; stream both sides in
    order if an export ever outgrows that.
    """
    hashes: defaultdict[str, dict[int, str]] = defaultdict(dict)
    findings: list[chain.Finding] = []
    try:
        with open(path, encoding="utf-8") as lines:
            for number, line in enumerate(lines, start=1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    key, seq, digest = str(event["chain"]), int(event["seq"]), str(event["hash"])
                except (ValueError, KeyError, TypeError) as exc:
                    msg = f"The SIEM export is not usable: line {number} is not an audit event."
                    raise CommandError(msg) from exc
                # Delivery is at-least-once: the same event twice is fine, two versions are not.
                if hashes[key].setdefault(seq, digest) != digest:
                    findings.append(
                        chain.Finding(
                            key, "rewritten", f"the SIEM received two versions of row {seq}"
                        )
                    )
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"The SIEM export could not be read: {exc}"
        raise CommandError(msg) from exc
    if not hashes:
        msg = "The SIEM export holds no events, so it proves nothing."
        raise CommandError(msg)
    return dict(hashes), findings


class Command(BaseCommand):
    help = "Verify every audit hash chain (or one organization's) and report tampering."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--organization", help="Only this organization's chain (UUID).")
        parser.add_argument(
            "--platform", action="store_true", help="Only the platform-level chain."
        )
        parser.add_argument(
            "--siem-export",
            metavar="FILE",
            help="The SIEM's own copy of the events (newline-delimited JSON) to compare with.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        siem: dict[str, dict[int, str]] = {}
        siem_findings: list[chain.Finding] = []
        if options["siem_export"]:
            siem, siem_findings = read_siem_export(options["siem_export"])
        with rls.platform_scope():  # a system check over every tenant's chain
            names = dict(Organization.objects.values_list("pk", "name"))
            if options["organization"]:
                chains: list[str | None] = [options["organization"]]
            elif options["platform"]:
                chains = [None]
            else:
                ordered = sorted(names, key=lambda pk: names[pk])
                chains = [None, *(str(pk) for pk in ordered)]
            findings = 0
            checked = {chain.chain_key(organization_id) for organization_id in chains}
            if not options["organization"] and not options["platform"]:
                # Every chain is being checked, so one only the SIEM knows has been removed.
                for key in sorted(siem.keys() - checked):
                    siem_findings += chain.verify_chain(
                        key, iter(()), siem_hashes=siem[key]
                    ).findings
                checked |= siem.keys()
            for finding in siem_findings:
                if finding.chain in checked:
                    findings += 1
                    self.stdout.write(f"SIEM export: {finding}")
            for organization_id in chains:
                report = self._verify(
                    organization_id, siem.get(chain.chain_key(organization_id), {})
                )
                findings += len(report.findings)
                status = "OK" if not report.findings else f"{len(report.findings)} problem(s)"
                label = report.chain
                if organization_id is not None:
                    label = f"{names.get(uuid.UUID(organization_id), '?')} ({organization_id})"
                self.stdout.write(
                    f"{label}: {report.rows} event(s), head {report.head_seq}: {status}"
                )
                for finding in report.findings:
                    self.stdout.write(f"  {finding}")
        if findings:
            msg = f"The audit log failed verification: {findings} problem(s)."
            raise CommandError(msg)
        self.stdout.write(self.style.SUCCESS("Every audit chain verified."))

    def _verify(
        self, organization_id: str | None, siem_hashes: Mapping[int, str]
    ) -> chain.ChainReport:
        key = chain.chain_key(organization_id)
        tenant: dict[str, Any] = (
            {"organization_id": organization_id} if organization_id else {"organization": None}
        )
        checkpoint, forged = None, []
        for candidate in AuditChainCheckpoint.objects.filter(**tenant).order_by("-chain_seq"):
            expected = chain.sign_checkpoint(organization_id, candidate.chain_seq, candidate.hash)
            if hmac.compare_digest(expected.encode(), candidate.signature.encode()):
                checkpoint = candidate
                break
            forged.append(
                chain.Finding(
                    key,
                    "bad_checkpoint",
                    f"the checkpoint at sequence {candidate.chain_seq} was not written by this "
                    "application",
                )
            )
        cursor = AuditExportCursor.objects.filter(chain=key).first()
        rows = (
            AuditLog.objects.filter(**tenant)
            .order_by("chain_seq", "created_at")
            .values(*chain.HASHED_FIELDS, "hash")
            .iterator(chunk_size=2000)
        )
        report = chain.verify_chain(
            key,
            rows,
            start_seq=checkpoint.chain_seq if checkpoint else 0,
            start_hash=checkpoint.hash if checkpoint else chain.GENESIS,
            exported_seq=cursor.last_seq if cursor else 0,
            siem_hashes=siem_hashes,
        )
        report.findings[:0] = forged
        return report
