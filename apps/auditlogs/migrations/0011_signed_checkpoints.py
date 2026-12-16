"""Sign retention checkpoints (ADR 0006).

Checkpoints that exist when this runs are signed as they are: they are trusted once, here.
"""

from typing import Any

from django.db import migrations, models

from apps.auditlogs import chain
from apps.common import rls


def sign_existing(apps: Any, schema_editor: Any) -> None:
    model = apps.get_model("auditlogs", "AuditChainCheckpoint")
    with rls.platform_scope():  # FORCE RLS binds the owner too
        for row in model.objects.all():
            row.signature = chain.sign_checkpoint(row.organization_id, row.chain_seq, row.hash)
            row.save(update_fields=["signature"])


class Migration(migrations.Migration):
    dependencies = [("auditlogs", "0010_password_reset_and_sessions")]

    operations = [
        migrations.AddField(
            model_name="auditchaincheckpoint",
            name="signature",
            field=models.CharField(
                default="", editable=False, help_text="chain.sign_checkpoint()", max_length=64
            ),
        ),
        migrations.RunPython(sign_existing, migrations.RunPython.noop),
    ]
