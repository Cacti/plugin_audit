# ChangeLog

Documentation update (unreleased): Refresh README release/source compatibility,
installation guidance and source-checked behavior.

--- 2.0 ---
* issue#123: Coordinate the one-time activation of authentication auditing through Cacti's process registry only on a Cacti whose registry records the host of each entry (1.3.0/develop, and 1.2.x once Cacti/cacti#9360 is released); elsewhere, including hand-converted 1.2.29-1.2.31 tables, keep GET_LOCK(), since 1.2.x poller maintenance removes entries other hosts hold. Release a held entry from a shutdown function as well, shorten its expiry from 300 to 30 seconds, and drop the unused local-pid probe
* issue#66: Require PHP 8.2 explicitly: on an older PHP, setup.php no longer loads the PHP 8 includes, so installing reports the requirement and Cacti keeps the plugin from being enabled instead of failing with a parse error
* dev: On Cacti 1.2.32 and later, the one-time activation of authentication auditing coordinates through Cacti's process registry instead of GET_LOCK(), so it stays exclusive on a database cluster where named locks are granted per node; on Cacti 1.2.29 to 1.2.31 the registry is used once the processes table has been converted to InnoDB as the README describes, and otherwise the named lock is kept; a holder releases only the registry row it won, by its id (Cacti/plugin_syslog#502)
* dev: Batch permission changes in plugin CI and fail the log check when the Cacti log is missing or unreadable.
* issue#108: Fix duplicated word and spacing in the `audit_log_external_path` setting label (`External Audit Log File Path`), refresh `locales/po/cacti.pot`, and remove orphan `locales/LC_MESSAGES/ka.mo`
* dev: Run the CI poller with the shared runner group so RRD files and structured directories pass permission verification
* dev: Pin the CI database image and shared test dependencies, disable persisted checkout credentials, and limit workflow permissions and runtime
* issue#102: Prevent concurrent pollers from duplicating Syslog delivery

--- 1.7 ---

* issue: Bump the plugin version to 1.7 so audit_check_upgrade() detects a version change and runs the manifest file prune (audit_prune_files()); without the bump, installs already recording 1.6 never prune the tombstoned audit_functions.php/audit_syslog.php, which fatally redeclare the functions now living in includes/ and disable the plugin
* bug: Pass a boolean (not the integer 1) to api_plugin_register_hook()'s $enable argument so the hook registration stays type-correct under Cacti 1.3's strict bool type-hint (the int only coerces while the file lacks declare(strict_types=1))
* bug: Replace the audit_utilities_array() CACTI_VERSION gate with a 1.3 feature-detect (CactiTableFilter), so a develop build that reports a version comparing < 1.3.0 no longer adds the Audit Log Utilities-page entry a second time (nor runs array_merge() against an unset Technical Support section) when 1.3 already lists it via config_arrays
* bug: Skip audit logging on CLI/poller requests until the `request_status` column exists, instead of emitting "Unknown column 'request_status'" errors when the audit_log schema migration (which only runs on plugins.php/audit.php page loads) has not yet applied; likewise make the shutdown-time request finalizer (`audit_finalize_request()`), which writes `request_status`, best-effort (its writes pass `$log = false`) so it fails quietly instead of logging "Table 'audit_log' doesn't exist" when the table was dropped (e.g. plugin uninstall) after `db_table_exists()`'s request-scoped cache was primed
* dev: Enforce patch coverage of changed lines in CI and remove the inert COMPOSER_ROOT_VERSION env from the Pest step
* dev: Relocate the schema/DB provisioning helpers (`audit_setup_table()`, `audit_setup_syslog_table()`, `audit_setup_user_log_state_table()`, `audit_upgrade_event_schema()`, and the user_log index helpers) from `setup.php` into `includes/database.php` to align with the fleet schema/includes convention, and add a root `manifest.json` with upgrade-time file pruning (`audit_prune_files()`) plus a CI manifest drift check (`tests/bin/validate-manifest.php`)
* issue: Remove the redundant `tests/Security/Php81SyntaxTest.php` (short-array style check) - php-cs-fixer's `array_syntax` rule already enforces this; harmonizes the Security test suite with the rest of the plugin fleet, which standardizes on `PhpCompatibilityTest.php`
* security: Add a version-safe CSP nonce (`plugin_audit_csp_nonce()`) to every inline `<script>` tag so pages stay compatible with Cacti's Content-Security-Policy nonce enforcement, while falling back cleanly on older Cacti releases that lack the `CactiSecureHeaders` class
* issue: PHPStan level 8 typing pass - fixed an invalid html_header_sort() argument and 3 html_start_box() argument-type mismatches in audit.php; this repo's functions were already extensively native-typed prior to this pass

--- 1.6 ---

* chore: Harmonize CI workflow, issue/PR templates, and PHP-compatibility test structure with the shared Cacti plugin baseline
* feature: Capture login failure, token, credentials-accepted, and authorization-denied events by polling the Cacti user_log table across all authentication methods
* feature: Ingest user_log every poller cycle with bounded high-water paging and retry-safe claim-first deduplication via audit_user_log_state
* feature: Apply the audit retention cutoff to every ingestion batch so historical rows are not replayed
* feature: Detect installation-wide failed-login volume anomalies every poller cycle with explicit global scope, source cardinality, and atomically throttled alerts
* performance: Add index-backed access paths for bounded user_log ingestion and failed-login aggregation
* feature: Capture authorization-denied events through Cacti's custom_denied hook without taking over the denied-page rendering, with referer paths and query strings redacted
* feature: Confirm session teardown through the logout_post_session_destroy hook, correlated with the existing pre-destroy logout event
* security: Record user_log result=1 as credentials_accepted with unknown outcome, not a confirmed login success
* security: Record ambiguous user_log result=3/user_id=0 and unsupported result codes as unknown rather than misclassifying them
* security: Restrict authentication auditing and brute-force detection settings to Audit Log Admin users and enforce authorization on save
* security: Make authentication auditing opt-in, seed upgrades at the current epoch, and preserve existing administrator choices
* security: Bound failed-row retries, reserve ingestion capacity for new rows, and recover interrupted finalization through deterministic event UUIDs
* security: Make marker cleanup replay-safe and rate-proportional, with terminal-loss evidence retained in the Cacti log when audit table writes fail
* security: Restrict the audit master switch, retention, and external file controls to Audit Log Admin users
* performance: Create and remove plugin-owned user_log indexes only when authentication auditing is enabled or disabled

* feature: Add standards-based remote Syslog delivery over UDP, TCP, and verified TLS
* feature: Add RFC 5424 headers with RFC 5424, CEF, or compact JSON message formats
* feature: Queue remote delivery in the poller with exponential backoff, dead-letter handling, health reporting, and audited admin actions
* security: Restrict Syslog settings, tests, and dead-letter retries to Audit Log Admin with validated destinations and CSRF-protected POST actions
* security: Preserve unfinished Syslog evidence during scheduled retention and manual purge
* issue: Capture expected Syslog connection and write warnings without leaking PHP notices into the Cacti poller log
* feature: Include redacted submitted, object, and detail data in CEF Syslog records
* feature: Verify user realm permission saves against the resulting database state
* security: Group Audit Log User and Audit Log Admin permissions under Audit Plugin
* feature: Add normalized compliance event identifiers, categories, actors, targets, outcomes, timing, and integrity metadata
* feature: Deliver finalized request outcomes to external log consumers
* feature: Audit audit-log views, searches, event detail access, exports, and purges
* feature: Capture Cacti 1.2.x logout and session-timeout events through the supported logout hook
* feature: Finalize captured CLI activity and make it available to external log delivery
* feature: Add selectable text or JSON formats for external audit logging
* feature: Rename outcome to request_status with started/completed/failed values
* feature: Track and retry failed external audit-log delivery
* security: Bound nested request depth, field counts, string sizes, and JSON parsing
* security: Escape stored audit data before rendering to prevent stored XSS
* security: Require an authorized, CSRF-protected POST to purge the audit log
* security: Recursively redact sensitive web and CLI values
* security: Generate standards-compliant, spreadsheet-safe CSV exports
* feature: Mark hook-time records explicitly as attempted actions
* feature: Finalize request outcomes and expose external-log delivery status
* issue: Harden external file logging, retention, malformed records, and replication
* issue#38: Graph Template table does not exist
* issue: If the audit log does not exist or is not set, set it and create it
* issue: Audit assumes that all selected_items are numeric resulting in fatal error
* feature: Support for Cacti 1.3
* Refactor: Migrats JS functions to functions.js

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
