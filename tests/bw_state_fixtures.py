"""Real Bitwarden CLI state files, captured from ``bw 2026.1.0`` (``stateVersion`` 74).

``BW_BLANK_DEFAULT_JSON`` is the file the installed CLI writes for a brand-new
profile (``bw status --nointeraction`` in an empty ``BITWARDENCLI_APPDATA_DIR``):
about 8 KiB of feature flags under ``global_config_byServer``, an application id,
and ``stateVersion``.  It names no account, so it is the shape of both a fresh
install and the blank default the CLI reinitialises a corrupt profile to.  It was
captured on 2026-12-13 with ``bw`` 2026.1.0 (``stateVersion`` 74) from a throwaway
directory and contains no credential.  The builders below derive from it the
other states the CLI writes, with the same flat keys the CLI's state providers
use (``global_<state>_<key>`` and ``user_<userId>_<state>_<key>``).

Every ``stateVersion`` 60+ file keeps accounts and credentials under those keys
(migrations 12, 38, 45, and 60); nothing named ``authenticatedAccounts`` remains.
"""

from __future__ import annotations

import copy
import json
from typing import Any

BW_STATE_VERSION = 74
BW_BLANK_DEFAULT_JSON = (
    '{"global_applicationId_appId":"274daa3c-2739-4897-abb2-8800b9e5d030","global_config_byServer":{"'
    'https://api.bitwarden.com":{"environment":{"api":"https://api.bitwarden.com","cloudRegion":"US",'
    '"identity":"https://identity.bitwarden.com","notifications":"https://notifications.bitwarden.com'
    '","sso":"https://sso.bitwarden.com","vault":"https://vault.bitwarden.com"},"featureStates":{"and'
    'roid-chrome-autofill":true,"anon-addy-self-host-alias":true,"argon2-default":false,"biometrics-s'
    'dk-ipc":false,"cipher-key-encryption":false,"content-script-ipc-channel-framework":false,"cxp-ex'
    'port-mobile":false,"cxp-import-mobile":false,"debug-disable-self-host-premium-check":false,"desk'
    'top-ui-migration-milestone-1":true,"desktop-ui-migration-milestone-2":false,"desktop-ui-migratio'
    'n-milestone-3":false,"desktop-ui-migration-milestone-4":false,"desktop-ui-settings-dialog":false'
    ',"enable-account-encryption-v2-jit-password-registration":false,"enable-account-encryption-v2-ke'
    'y-connector-registration":false,"enable-autofill-triage":false,"enable-basic-auth-response":fals'
    'e,"enroll-aead-on-key-rotation":false,"event-management-for-blumira":true,"event-management-for-'
    'datadog-and-crowdstrike":false,"event-management-for-generic-hec":true,"event-management-for-hun'
    'tress":true,"event-management-for-slack":false,"event-management-for-splunk":true,"fedramp-gov-r'
    'egion":false,"fill-assist-rule-fallback":false,"fill-assist-targeting-rules":false,"force-upgrad'
    'e-v2-encryption":false,"import-logins-flow":true,"inno-passkey-directory-report":false,"innovati'
    'on-sprint-shared-unlock-part-2":false,"lit-inline-menu-components":false,"macos-native-credentia'
    'l-sync":false,"mobile-error-reporting":true,"mutual-tls":true,"notification-refresh":true,"p384-'
    'passkeys":false,"pam-121-browser-partial-ciphers":true,"phishing-detection":false,"pm-12241-priv'
    'ate-key-regeneration":false,"pm-16811-optimize-invite-user-flow-to-fail-fast":false,"pm-18021-fo'
    'rce-update-kdf-settings":false,"pm-18970-user-managed-privileged-apps":true,"pm-21741-mjml-welco'
    'me-email":true,"pm-22134-sdk-cipher-list-view":false,"pm-23713-premium-badge-opens-new-premium-u'
    'pgrade-dialog":true,"pm-23995-no-logout-on-kdf-change":true,"pm-27060-password-prelogin-from-sdk'
    '":false,"pm-27086-update-authentication-apis-for-input-password":false,"pm-27278-v2-password-reg'
    'istration":false,"pm-27279-v2-registration-tde-jit":false,"pm-27581-device-auth-key":false,"pm-2'
    '7632-cipher-crud-operations-to-sdk":false,"pm-27666-siem-event-log-debugging":false,"pm-27719-ma'
    'naged-device-framework":false,"pm-28091-add-copy-and-quick-launch-actions":true,"pm-28190-cipher'
    '-sharing-ops-to-sdk":true,"pm-28191-cipher-admin-ops-to-sdk":false,"pm-28192-cipher-attachment-o'
    'ps-to-sdk":false,"pm-29108-enable-personal-discounts":true,"pm-29438-dialog-with-extension-promp'
    't-account-age":5,"pm-29593-premium-to-organization-upgrade":true,"pm-29968-fill-after-save":fals'
    'e,"pm-30110-sdk-sends-api":true,"pm-30144-sdk-key-rotation":false,"pm-30538-dirt-milestone-11-ap'
    'p-page-improvements":false,"pm-30806-self-service-change-email-command":false,"pm-30811-change-e'
    'mail-new-authentication-apis":true,"pm-30935-flight-recorder-ts-logging":false,"pm-31039-item-ac'
    'tion-in-extension":false,"pm-31088-master-password-service-emit-salt":false,"pm-31697-premium-up'
    'grade-path":false,"pm-31885-send-controls":true,"pm-31885-send-controls-existing-sends":true,"pm'
    '-31936-access-intelligence-new-architecture":true,"pm-31948-org-user-notification-banner":true,"'
    'pm-32009-new-item-types":false,"pm-32016-remove-at-risk-callout":true,"pm-32180-premium-upsell-a'
    'ccount-age":5,"pm-32380-btn-text-add-create":false,"pm-32413-multi-client-password-management":t'
    'rue,"pm-32497-generate-invite-link":false,"pm-32581-use-update-organization-subscription-command'
    '":true,"pm-32783-electron-storage-cache":false,"pm-33527-organization-event-cleanup":false,"pm-3'
    '4145-policies-in-accepted-state":false,"pm-34171-card-scanner":false,"pm-34203-temporary-item-sh'
    'aring":false,"pm-34210-desktop-add-devices":true,"pm-34410-attachment-upload-progress":false,"pm'
    '-34429-invite-link-auto-confirm":false,"pm-34500-strict-cipher-decryption":false,"pm-34515-brows'
    'er-desktop-checkout":false,"pm-34723-access-intelligence-adoption-ux-improvements":false,"pm-350'
    '53-import-upgrade":false,"pm-35092-auth-sales-assisted-trials":false,"pm-35215-business-plan-pri'
    'ce-migration":true,"pm-35928-premium-user-health-reports":false,"pm-37044-pam-v-0":true,"pm-3716'
    '5-rotate-user-api-key-command":true,"pm-37463-members-table-v2":false,"pm-37785-desktop-vault-ba'
    'tch-bar":false,"pm-37785-vault-batch-bar":false,"pm-38333-annual-billing-savings":true,"pm-38728'
    '-send-invoice-price-migration":true,"pm-39071-default-password-manager-prompt":false,"pm-39196-h'
    'ealth-report-exclusions":false,"pm-39473-auto-reinvite-users":false,"pm-39883-pam-billing-suppor'
    't":false,"pm-40201-derive-ssh-keys":false,"pm-40435-quick-copy-icon-setting":false,"pm-41568-org'
    '-memberships-v2":false,"pm-42214-feature-based-upgrade-paths":false,"pm-42283-rsa-1-5-deprecatio'
    'n":false,"pm-42354-rotation-daemon":true,"pm-42480-disable-pam-sql-audit-logging":false,"pm-4298'
    '2-want-assertions-signed":true,"pm-43231-access-intelligence-performance-at-scale":true,"pm-4337'
    '5-collections-decrypt-list-failures":false,"pm-43419-groups-table-v2":false,"pm-44303-emergency-'
    'access-sdk-api":false,"pm-4516-devices-add-last-activity-date":false,"pm-45335-extension-welcome'
    '-page":false,"pm-46755-auto-confirm-delay-accepted-email":true,"pm-47148-account-recovery-multi-'
    'org-check":true,"pm-47525-desktop-json-file-storage":false,"pm-5594-safari-account-switching":fa'
    'lse,"simple-login-self-host-alias":true,"single-tap-passkey-authentication":true,"single-tap-pas'
    'skey-creation":true,"sm-1587-secrets-versioning":false,"sm-2107-cli":false,"ssh-agent-v2":false,'
    '"ssh-ecdsa":false,"ssh-version-check-qa-override":false,"undetermined-cipher-scenario-logic":fal'
    'se,"unlock-via-sdk":true,"use-sdk-for-key-connector-migration":false,"use-unlock-service-for-key'
    '-connector-login":false,"use-unlock-service-for-password-login":true,"vfo1-foundation":false,"we'
    'b-push":false,"windows-desktop-autotype":false,"windows-desktop-autotype-ga":false,"windows-nati'
    've-credential-sync":false},"gitHash":"5dfd854b377bbea5c2b9faa892ccd6c4140ab56d","push":{"pushTec'
    'hnology":0,"vapidPublicKey":null},"server":null,"settings":{"disableUserRegistration":false},"ut'
    'cDate":"2026-12-13T08:07:25.579Z","version":"2026.11.3"}},"stateVersion":74}'
)

#: The CLI's self-hosted environment record: every URL is stored, the unused ones null.
BW_URL_KEYS = ("base", "api", "identity", "webVault", "icons", "notifications", "events", "keyConnector")


def bw_blank_default() -> dict[str, Any]:
    """A fresh copy of the blank default ``bw`` 2026.1.0 writes."""
    return json.loads(BW_BLANK_DEFAULT_JSON)


def bw_config_server(document: dict[str, Any], base: str) -> dict[str, Any]:
    """Apply what ``bw config server <base>`` writes: a self-hosted global environment."""
    document.setdefault("stateVersion", BW_STATE_VERSION)
    document["global_environment_environment"] = {
        "region": "Self-hosted",
        "urls": {**{key: None for key in BW_URL_KEYS}, "base": base},
    }
    return document


def bw_cloud_environment(region: str) -> dict[str, Any]:
    """The environment record of a cloud account: the region decides, ``urls`` is null."""
    return {"region": region, "urls": None}


def bw_authenticated(
    *,
    user_id: str,
    email: str,
    server: str | None,
    access_token: str = "fixture-access-token-sentinel-7a1",
    refresh_token: str = "fixture-refresh-token-sentinel-7a2",
    region: str | None = None,
    cloud_urls: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A logged-in account exactly as ``bw login`` leaves ``data.json``.

    ``server`` configures the self-hosted environment (per-account and global,
    both written by the CLI); ``region`` instead stores a cloud environment
    whose ``urls`` is whatever the CLI left beside it (``None``, ``{}``, or an
    all-null record).  The access and refresh tokens sit under the flat keys
    migration 38 moved them to; the account record holds the email.
    """
    document = bw_blank_default()
    if server is not None:
        bw_config_server(document, server)
        document[f"user_{user_id}_environment_environment"] = copy.deepcopy(
            document["global_environment_environment"]
        )
    if region is not None:
        environment = bw_cloud_environment(region)
        if cloud_urls is not None:
            environment = {**environment, "urls": copy.deepcopy(cloud_urls)}
        document["global_environment_environment"] = copy.deepcopy(environment)
        document[f"user_{user_id}_environment_environment"] = copy.deepcopy(environment)
    document["global_account_activeAccountId"] = user_id
    document["global_account_accounts"] = {
        user_id: {"email": email, "emailVerified": True, "name": None,
                  "creationDate": "2026-12-13T08:00:00.000Z"}
    }
    document[f"user_{user_id}_token_accessToken"] = access_token
    document[f"user_{user_id}_token_refreshToken"] = refresh_token
    return document


def bw_logged_out(user_id: str, server: str | None = None) -> dict[str, Any]:
    """What ``bw logout`` leaves behind (captured from ``bw`` 2026.1.0).

    The account keeps its entry with an empty email (``AccountService.clean()``),
    the active id is nulled, the access token is cleared, and the refresh token
    and environment records may linger.  The CLI reports ``unauthenticated``.
    """
    document = bw_authenticated(user_id=user_id, email="logged-out@example.invalid", server=server)
    document["global_account_activeAccountId"] = None
    document["global_account_accounts"][user_id] = {"email": "", "emailVerified": False}
    document[f"user_{user_id}_token_accessToken"] = None
    return document


def bw_known_account_without_tokens(user_id: str, email: str, server: str | None = None) -> dict[str, Any]:
    """A named account whose credentials are gone (expired and not refreshed)."""
    document = bw_authenticated(user_id=user_id, email=email, server=server)
    document[f"user_{user_id}_token_accessToken"] = None
    document[f"user_{user_id}_token_refreshToken"] = None
    return document
