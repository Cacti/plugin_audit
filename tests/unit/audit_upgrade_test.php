<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
*/

/*
 * Unit coverage for audit_check_upgrade()'s version-drift path in setup.php,
 * including the upgrade-time manifest prune (audit_prune_files()).
 */

beforeAll(function () {
	require_once dirname(__DIR__, 2) . '/setup.php';

	$stub = sys_get_temp_dir() . '/audit-lib-stub';

	if (!is_dir($stub)) {
		mkdir($stub, 0777, true);
	}

	file_put_contents($stub . '/database.php', "<?php\n");
	file_put_contents($stub . '/functions.php', "<?php\n");
	$GLOBALS['__audit_lib_stub'] = $stub;
});

beforeEach(function () {
	audit_test_reset_db_mocks();
	$GLOBALS['__test_db_calls']        = array();
	$GLOBALS['__test_cacti_log']       = array();
	$GLOBALS['config']['library_path'] = $GLOBALS['__audit_lib_stub'];
});

it('records the new version only after a successful schema check', function (bool $failure) {
	audit_test_mock_db('db_fetch_assoc', 'SHOW COLUMNS FROM', $failure ? false : [['Field' => 'id']]);
	$oldSelf             = $_SERVER['PHP_SELF'] ?? null;
	$_SERVER['PHP_SELF'] = '/plugins.php';

	// Sandbox base_path so plugin_audit_version() reads a temp INFO and the
	// upgrade-time prune runs against a throwaway tree, never the real checkout.
	$restore = $GLOBALS['config']['base_path'];
	$base    = sys_get_temp_dir() . '/audit-upg-' . uniqid();
	mkdir($base . '/plugins/audit', 0777, true);
	file_put_contents($base . '/plugins/audit/INFO', "[info]\nversion = 9.9.9\nname = audit\nlongname = Audit\nauthor = x\nhomepage = x\n");
	$GLOBALS['config']['base_path'] = $base;

	try {
		audit_check_upgrade();
	} finally {
		$GLOBALS['config']['base_path'] = $restore;
		unlink($base . '/plugins/audit/INFO');
		rmdir($base . '/plugins/audit');
		rmdir($base . '/plugins');
		rmdir($base);

		if ($oldSelf === null) {
			unset($_SERVER['PHP_SELF']);
		} else {
			$_SERVER['PHP_SELF'] = $oldSelf;
		}
	}

	$updates = array_values(array_filter($GLOBALS['__test_db_calls'], function ($call) {
		return ($call['fn'] ?? '') === 'db_execute_prepared' && stripos($call['sql'] ?? '', 'UPDATE plugin_config') !== false;
	}));

	if ($failure) {
		expect($updates)->toBeEmpty();
	} else {
		expect($updates)->not->toBeEmpty();
	}
})->with([false, true]);

it('adds only missing event and delivery columns using portable ALTER syntax', function () {
	require_once dirname(__DIR__, 2) . '/includes/database.php';

	audit_test_mock_db('db_fetch_assoc', 'SHOW COLUMNS FROM audit_syslog_delivery', [['Field' => 'node_id']]);
	audit_test_mock_db('db_fetch_assoc', 'SHOW COLUMNS FROM audit_log', [['Field' => 'event_uuid']]);

	audit_setup_syslog_table();
	audit_upgrade_event_schema();

	$sql = implode("\n", array_column($GLOBALS['__test_db_calls'], 'sql'));

	expect($sql)->not->toContain('ADD COLUMN IF NOT EXISTS', 'ADD COLUMN node_id', 'ADD COLUMN event_uuid');
	expect($sql)->toContain('ADD COLUMN poller_id', 'ADD COLUMN external_last_attempt');
});
