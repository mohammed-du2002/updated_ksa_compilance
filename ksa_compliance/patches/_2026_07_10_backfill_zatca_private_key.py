import base64
import os
from typing import cast

import frappe
from frappe.utils.password import set_encrypted_password

from ksa_compliance.ksa_compliance.doctype.zatca_business_settings.zatca_business_settings import ZATCABusinessSettings


def execute():
    """Makes existing ZATCA onboarding resilient to site restores/migrations (e.g. on Frappe Cloud).

    ZATCA key/certificate files live under ``sites/<site>/zatca-files`` which is excluded from backups, so they are
    lost whenever a site is restored, cloned, or migrated. This patch:

    1. Backfills the newly added ``private_key`` field from the existing on-disk private key file (when present) so the
       key can be regenerated on demand in the future.
    2. Regenerates the compliance and production certificate files from the security tokens stored in the database if
       they are missing on disk.

    The patch is intentionally defensive: a failure for a single record must never abort ``bench migrate`` (which would
    block a Frappe Cloud deploy), so every record is processed in isolation and errors are logged and skipped.
    """
    for record in frappe.get_all('ZATCA Business Settings'):
        try:
            settings = cast(ZATCABusinessSettings, frappe.get_doc('ZATCA Business Settings', record.name))
            _backfill_private_key(settings)
            _regenerate_certificate_if_missing(settings.compliance_cert_path, settings.security_token, settings.name)
            _regenerate_certificate_if_missing(settings.cert_path, settings.production_security_token, settings.name)
        except Exception as e:
            # Never break the migration because of a single misconfigured record.
            frappe.log_error(title='ZATCA private key backfill failed', message=f'{record.name}: {e}')
            print(f'Skipping {record.name}: {e}')


def _backfill_private_key(settings: ZATCABusinessSettings) -> None:
    # A dummy placeholder ("*****") in the column means the key is already stored in __Auth. A truthy real value would
    # also mean it's set. Either way, nothing to backfill.
    if settings.private_key:
        return

    from ksa_compliance.zatca_files import get_private_key_path

    key_path = get_private_key_path(settings.file_prefix)
    if not os.path.isfile(key_path):
        return

    try:
        with open(key_path, 'rb') as key_file:
            raw = key_file.read()
    except OSError as e:
        print(f'Could not read private key for {settings.name}: {e}')
        return

    if not raw:
        return

    # Store the raw key bytes as base64 to be format- and encoding-agnostic (matches _generate_csr).
    content = base64.b64encode(raw).decode('ascii')

    print(f'Backfilling private key into database for {settings.name}')
    # Store the encrypted value directly in __Auth (avoids a full document save, which would re-run validation and
    # could abort the migration), then set the dummy placeholder in the column so a later document save does not wipe
    # the stored key via Frappe's _save_passwords cleanup.
    set_encrypted_password('ZATCA Business Settings', settings.name, content, 'private_key')
    frappe.db.set_value(
        'ZATCA Business Settings', settings.name, 'private_key', '*' * len(content), update_modified=False
    )


def _regenerate_certificate_if_missing(path: str, security_token, settings_name: str) -> None:
    if not security_token or os.path.isfile(path):
        return

    try:
        decoded = base64.b64decode(security_token)
    except Exception as e:
        print(f'Could not decode certificate token for {settings_name}: {e}')
        return

    print(f'Regenerating certificate {os.path.basename(path)} for {settings_name}')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as cert:
        cert.write(b'-----BEGIN CERTIFICATE-----\n')
        cert.write(decoded)
        cert.write(b'\n-----END CERTIFICATE-----')