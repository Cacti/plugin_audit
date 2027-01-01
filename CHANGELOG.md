# ChangeLog

--- 2.0.1 ---

* issue#142: Record a web request without a signed-in user, or by the guest account, as a short anonymous event with its page, method, address and HTTP status, about 60 a minute at most. A request that signs the user in is recorded for that user, and the logout page records a logout only when a user was signed in. Events of signed-in users, CLI scripts and the poller are unchanged
* issue#134: Restore the missing event and Syslog delivery columns when upgrading on MySQL 8, and keep the old version recorded if the upgrade cannot read or add them so it is retried

--- 2.0 ---

* security: Refuse an external audit log path that is not an absolute path to a `.log` file, holds markup or control characters, or lies inside the Cacti directory outside its `log/` directory, when the settings are saved, before the file is created and before every write, so request text any client submits can no longer be appended to a file the web server executes or serves
* security: Redact Cacti custom data input values (`value_<field id>`) whose data input field name marks a credential, or whose field cannot be read, and add `pwd`, names ending in `pw`, SNMP read/write strings and private keys to the redacted field names, so such secrets no longer reach Audit Log users, CSV exports, the external log file or remote Syslog
* security: Resolve the objects named by a bulk action's `selected_items` only when the logged-in user holds the realm of the page, since the config_insert hook runs before Cacti checks the login and realm, and decode them with Cacti's `sanitize_unserialize_selected_items()`, so a denied request can no longer have device, user, group or template details looked up and recorded
* security: Add a version-safe CSP nonce (`plugin_audit_csp_nonce()`) to every inline `<script>` tag so pages stay compatible with Cacti's Content-Security-Policy nonce enforcement, while falling back cleanly on older Cacti releases that lack the `CactiSecureHeaders` class
* security: Record user_log result=1 as credentials_accepted with unknown outcome, not a confirmed login success
* security: Record ambiguous user_log result=3/user_id=0 and unsupported result codes as unknown rather than misclassifying them
* security: Restrict authentication auditing and brute-force detection settings to Audit Log Admin users and enforce authorization on save
* security: Make authentication auditing opt-in, seed upgrades at the current epoch, and preserve existing administrator choices
* security: Bound failed-row retries, reserve ingestion capacity for new rows, and recover interrupted finalization through deterministic event UUIDs
* security: Make marker cleanup replay-safe and rate-proportional, with terminal-loss evidence retained in the Cacti log when audit table writes fail
* security: Restrict the audit master switch, retention, and external file controls to Audit Log Admin users
* security: Restrict Syslog settings, tests, and dead-letter retries to Audit Log Admin with validated destinations and CSRF-protected POST actions
* security: Preserve unfinished Syslog evidence during scheduled retention and manual purge
* security: Group Audit Log User and Audit Log Admin permissions under Audit Plugin
* security: Bound nested request depth, field counts, string sizes, and JSON parsing
* security: Escape stored audit data before rendering to prevent stored XSS
* security: Require an authorized, CSRF-protected POST to purge the audit log
* security: Recursively redact sensitive web and CLI values
* security: Generate standards-compliant, spreadsheet-safe CSV exports
* issue#123: Coordinate the one-time activation of authentication auditing through Cacti's process registry instead of GET_LOCK() only on a Cacti whose registry records the host of each entry (1.3.0 and develop, and 1.2.x once Cacti/cacti#9360 is released), so it stays exclusive across database cluster nodes and Cacti hosts (Cacti/plugin_syslog#502); elsewhere, including 1.2.29 to 1.2.32 and hand-converted tables, keep GET_LOCK(), since 1.2.x poller maintenance removes entries other hosts hold. A holder releases only the registry row it won, by its id, also from a shutdown function so a fatal error or exit() no longer leaves it behind, and an abandoned row expires after 30 seconds instead of 300; activation is claimed and then published by compare-and-set, with epochs that only rise, so an unfinished claim is redone instead of read as an activation and a holder whose row expired while it stalled can not overwrite a successor's watermark
* issue#108: Fix duplicated word and spacing in the `audit_log_external_path` setting label (`External Audit Log File Path`), refresh `locales/po/cacti.pot`, and remove orphan `locales/LC_MESSAGES/ka.mo`
* issue#102: Prevent concurrent pollers from duplicating Syslog delivery
* issue#66: Require PHP 8.2 explicitly: on an older PHP, setup.php no longer loads the PHP 8 includes, so installing or enabling reports the requirement and Cacti keeps the plugin from being enabled, instead of failing with a parse error; every hook is registered against setup.php (existing rows are moved off includes/functions.php) and its callbacks do nothing there, and uninstalling still drops Audit's tables and settings
* issue#38: Graph Template table does not exist
* issue: Bump the plugin version so audit_check_upgrade() detects a version change and runs the manifest file prune (audit_prune_files()); otherwise an install already recording an earlier version never prunes the tombstoned audit_functions.php/audit_syslog.php, which fatally redeclare the functions now living in includes/ and disable the plugin
* issue: Pass a boolean (not the integer 1) to api_plugin_register_hook()'s $enable argument so the hook registration stays type-correct under Cacti 1.3's strict bool type-hint (the int only coerces while the file lacks declare(strict_types=1))
* issue: Replace the audit_utilities_array() CACTI_VERSION gate with a 1.3 feature-detect (CactiTableFilter), so a develop build that reports a version comparing < 1.3.0 no longer adds the Audit Log Utilities-page entry a second time (nor runs array_merge() against an unset Technical Support section) when 1.3 already lists it via config_arrays
* issue: Skip audit logging on CLI/poller requests until the `request_status` column exists, instead of emitting "Unknown column 'request_status'" errors when the audit_log schema migration (which only runs on plugins.php/audit.php page loads) has not yet applied; likewise make the shutdown-time request finalizer (`audit_finalize_request()`), which writes `request_status`, best-effort (its writes pass `$log = false`) so it fails quietly instead of logging "Table 'audit_log' doesn't exist" when the table was dropped (e.g. plugin uninstall) after `db_table_exists()`'s request-scoped cache was primed
* issue: PHPStan level 8 typing pass - fixed an invalid html_header_sort() argument and 3 html_start_box() argument-type mismatches in audit.php; this repo's functions were already extensively native-typed prior to this pass
* issue: Capture expected Syslog connection and write warnings without leaking PHP notices into the Cacti poller log
* issue: Harden external file logging, retention, malformed records, and replication
* issue: If the audit log does not exist or is not set, set it and create it
* issue: Audit assumes that all selected_items are numeric resulting in fatal error
* feature: Capture login failure, token, credentials-accepted, and authorization-denied events by polling the Cacti user_log table across all authentication methods
* feature: Ingest user_log every poller cycle with bounded high-water paging and retry-safe claim-first deduplication via audit_user_log_state
* feature: Apply the audit retention cutoff to every ingestion batch so historical rows are not replayed
* feature: Detect installation-wide failed-login volume anomalies every poller cycle with explicit global scope, source cardinality, and atomically throttled alerts
* feature: Add index-backed access paths for bounded user_log ingestion and failed-login aggregation
* feature: Create and remove plugin-owned user_log indexes only when authentication auditing is enabled or disabled
* feature: Capture authorization-denied events through Cacti's custom_denied hook without taking over the denied-page rendering, with referer paths and query strings redacted
* feature: Confirm session teardown through the logout_post_session_destroy hook, correlated with the existing pre-destroy logout event
* feature: Add standards-based remote Syslog delivery over UDP, TCP, and verified TLS
* feature: Add RFC 5424 headers with RFC 5424, CEF, or compact JSON message formats
* feature: Queue remote delivery in the poller with exponential backoff, dead-letter handling, health reporting, and audited admin actions
* feature: Include redacted submitted, object, and detail data in CEF Syslog records
* feature: Verify user realm permission saves against the resulting database state
* feature: Add normalized compliance event identifiers, categories, actors, targets, outcomes, timing, and integrity metadata
* feature: Deliver finalized request outcomes to external log consumers
* feature: Audit audit-log views, searches, event detail access, exports, and purges
* feature: Capture Cacti 1.2.x logout and session-timeout events through the supported logout hook
* feature: Finalize captured CLI activity and make it available to external log delivery
* feature: Add selectable text or JSON formats for external audit logging
* feature: Rename outcome to request_status with started/completed/failed values
* feature: Track and retry failed external audit-log delivery
* feature: Mark hook-time records explicitly as attempted actions
* feature: Finalize request outcomes and expose external-log delivery status
* feature: Support for Cacti 1.3
* dev: Refresh README release/source compatibility, installation guidance, source-checked behavior, the PHP 8.2 requirement, the external log path rules, and the lock requirements for high availability
* dev: Batch permission changes in plugin CI and fail the log check when the Cacti log is missing or unreadable
* dev: Run the CI poller with the shared runner group so RRD files and structured directories pass permission verification
* dev: Pin the CI database image and shared test dependencies, disable persisted checkout credentials, and limit workflow permissions and runtime
* dev: Enforce patch coverage of changed lines in CI and remove the inert COMPOSER_ROOT_VERSION env from the Pest step
* dev: Relocate the schema/DB provisioning helpers (`audit_setup_table()`, `audit_setup_syslog_table()`, `audit_setup_user_log_state_table()`, `audit_upgrade_event_schema()`, and the user_log index helpers) from `setup.php` into `includes/database.php` to align with the fleet schema/includes convention, and add a root `manifest.json` with upgrade-time file pruning (`audit_prune_files()`) plus a CI manifest drift check (`tests/bin/validate-manifest.php`)
* dev: Remove the redundant `tests/Security/Php81SyntaxTest.php` (short-array style check) - php-cs-fixer's `array_syntax` rule already enforces this; harmonizes the Security test suite with the rest of the plugin fleet, which standardizes on `PhpCompatibilityTest.php`
* dev: Harmonize CI workflow, issue/PR templates, and PHP-compatibility test structure with the shared Cacti plugin baseline
* dev: Migrate JS functions to js/functions.js

--- 1.2 ---

* feature:#15: Capture record details when a device is deleted instead of just id
* feature:#16 Capture template details for a deleted template instead of just id
* feature:#17 Capture data of user or group that is deleted instead of just id
* issue:#18  correct classification of action to reflect either delete or Disable
* issue: #11: audit does not upgrade the audit_log table
* feature:#29 Rename Tab name from Misc to Audit
* feature:#25  Record additional Device info when deleted
* feature: Capture Actions on the automation_devices.php page
* feature: Allow logging of audit events to a file

--- 1.0 ---

* Initial Release

-----------------------------------------------
Copyright (c) 2004-2026 - The Cacti Group, Inc.
