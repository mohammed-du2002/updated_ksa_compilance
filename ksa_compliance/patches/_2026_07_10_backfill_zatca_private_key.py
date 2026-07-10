import base64
import os
from typing import cast

import frappe

from ksa_compliance.ksa_compliance.doctype.zatca_business_settings.zatca_business_settings import ZATCABusinessSettings


def execute():
    """Makes existing ZATCA onboarding resilient to site restores/migrations (e.g. on Frappe Cloud).

    ZATCA key/certificate files live under ``sites/<site>/zatca-files`` which is excluded from backups, so they are
    lost whenever a site is restored, cloned, or migrated. This patch:

    1. Backfills the newly added ``private_key`` field from the existing on-disk private key file (when present) so the
       key can be regenerated on demand in the future.
    2. Regenerates the compliance and production certificate files from the security tokens stored in the database if
       they are missing on disk.
    """
    for record in frappe.get_all('ZATCA Business Settings'):
        settings = cast(ZATCABusinessSettings, frappe.get_doc('ZATCA Business Settings', record.name))

        _backfill_private_key(settings)
        _regenerate_certificate_if_missing(settings.compliance_cert_path, settings.security_token, settings.name)
        _regenerate_certificate_if_missing(settings.cert_path, settings.production_security_token, settings.name)


def _backfill_private_key(settings: ZATCABusinessSettings) -> None:
    if settings.private_key:
        return

    from ksa_compliance.zatca_files import get_private_key_path

    key_path = get_private_key_path(settings.file_prefix)
    if not os.path.isfile(key_path):
        return

    try:
        with open(key_path, 'rt') as key_file:
            content = key_file.read()
    except OSError as e:
        print(f'Could not read private key for {settings.name}: {e}')
        return

    print(f'Backfilling private key into database for {settings.name}')
    settings.private_key = content
    settings.save(ignore_permissions=True)


def _regenerate_certificate_if_missing(path: str, security_token, settings_name: str) -> None:
    if not security_token or os.path.isfile(path):
        return

    print(f'Regenerating certificate {os.path.basename(path)} for {settings_name}')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as cert:
        cert.write(b'-----BEGIN CERTIFICATE-----\n')
        cert.write(base64.b64decode(security_token))
        cert.write(b'\n-----END CERTIFICATE-----')
