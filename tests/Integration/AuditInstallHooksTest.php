<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
*/

/*
 * Integration coverage for plugin_audit_install(): verifies every hook and
 * realm the plugin depends on at runtime are actually registered,
 * together with the tables and default settings it needs, in a single
 * end-to-end pass.
 *
 * audit_setup_table() include_once()s Cacti core's database.php via
 * $config['library_path'], so that is pointed at a throwaway empty stub
 * file for the duration of this test.
 */

beforeAll(function () {
	require_once dirname(__DIR__, 2) . '/setup.php';

	$stubLibraryPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'audit-test-lib-stub';

	if (!is_dir($stubLibraryPath)) {
		mkdir($stubLibraryPath, 0777, true);
	}

	file_put_contents($stubLibraryPath . '/database.php', "<?php\n");

	$GLOBALS['config']['library_path'] = $stubLibraryPath;
});

beforeEach(function () {
	audit_test_reset_db_mocks();
	$GLOBALS['__test_registered_hooks']  = [];
	$GLOBALS['__test_registered_realms'] = [];
});

it('registers every hook audit depends on, its realms, provisions its tables, and persists auth defaults', function () {
	plugin_audit_install();

	$hooks = [];
	foreach ($GLOBALS['__test_registered_hooks'] as $registered) {
		$hooks[$registered['hook']] = $registered;
	}

	foreach (['config_arrays', 'config_settings', 'config_insert', 'poller_bottom', 'draw_navigation_text', 'utilities_array', 'is_console_page', 'logout_pre_session_destroy', 'logout_post_session_destroy', 'custom_denied', 'replicate_out'] as $expected) {
		expect($hooks)->toHaveKey($expected);
		expect($hooks[$expected]['name'])->toBe('audit');
		// Cacti includes a hook's file directly; only setup.php is safe to include on an older PHP.
		expect($hooks[$expected]['file'])->toBe('setup.php');
	}

	$realms = array_column($GLOBALS['__test_registered_realms'], 'file');

	expect($realms)->toContain('audit.php');
	expect($realms)->toContain('audit_manage.php');

	$sql = implode("\n", array_column($GLOBALS['__test_db_calls'], 'sql'));

	expect($sql)->toContain('audit_log');
	expect($sql)->toContain('audit_syslog_delivery');
	expect($sql)->toContain('audit_user_log_state');

	expect($GLOBALS['__test_config_options']['audit_auth_log_enabled'])->toBe('off');
	expect($GLOBALS['__test_config_options']['audit_user_log_batch_size'])->toBe('1000');
});

// Cacti/plugin_audit#66: an older PHP gets a message instead of a parse error or a half install.
it('refuses to install or enable on PHP older than 8.2, and explains why', function () {
	$GLOBALS['audit_test_php_version_id'] = 80199;
	unset($GLOBALS['audit_php_notice_sent']);

	try {
		expect(plugin_audit_install())->toBeFalse()
			->and(plugin_audit_check_config())->toBeFalse()
			->and($GLOBALS['__test_registered_hooks'])->toBe([])
			->and($GLOBALS['__test_registered_realms'])->toBe([])
			->and($GLOBALS['__test_db_calls'])->toBe([])
			->and($GLOBALS['__test_logs'])->toHaveCount(1)
			->and($GLOBALS['__test_logs'][0])->toContain('Audit requires PHP 8.2 or later');

		// Cacti's enable dispatcher reports nothing itself, so each request explains it.
		unset($GLOBALS['audit_php_notice_sent']);
		expect(plugin_audit_check_config())->toBeFalse()
			->and($GLOBALS['__test_logs'])->toHaveCount(2);
	} finally {
		unset($GLOBALS['audit_test_php_version_id'], $GLOBALS['audit_php_notice_sent']);
	}

	// Cacti keeps the plugin record, so after a PHP upgrade the enable must finish the install first.
	expect($GLOBALS['__test_config_options']['audit_install_incomplete'])->toBe('on')
		->and(plugin_audit_check_config())->toBeTrue()
		->and(array_column($GLOBALS['__test_registered_hooks'], 'hook'))->toContain('config_arrays', 'custom_denied', 'replicate_out')
		->and(array_column($GLOBALS['__test_registered_realms'], 'file'))->toContain('audit.php')
		->and(implode("\n", array_column($GLOBALS['__test_db_calls'], 'sql')))->toContain('audit_log')
		->and($GLOBALS['__test_config_options']['audit_install_incomplete'])->toBe('');

	$hooks = count($GLOBALS['__test_registered_hooks']);

	expect(plugin_audit_check_config())->toBeTrue()
		->and($GLOBALS['__test_registered_hooks'])->toHaveCount($hooks);
});

// Cacti removes the plugin whatever uninstall returns, so its tables and settings must still go.
it('removes its user_log indexes on uninstall under a supported PHP', function () {
	plugin_audit_uninstall();

	$sql = array_column($GLOBALS['__test_db_calls'], 'sql');

	expect($sql)->toContain('DROP TABLE IF EXISTS audit_log')
		->and($GLOBALS['__test_logs'])->not->toContain('NOTE: Audit was uninstalled on a PHP older than 8.2; any user_log indexes it created were left in place');
});

it('cleans up on uninstall under PHP older than 8.2, keeping the user_log index record', function () {
	$GLOBALS['audit_test_php_version_id'] = 80199;

	try {
		plugin_audit_uninstall();
	} finally {
		unset($GLOBALS['audit_test_php_version_id']);
	}

	$sql      = array_column($GLOBALS['__test_db_calls'], 'sql');
	$settings = array_values(array_filter($GLOBALS['__test_db_calls'], fn ($call) => str_starts_with($call['sql'], 'DELETE FROM settings')));

	expect($sql)->toContain('DROP TABLE IF EXISTS audit_log')
		->toContain('DROP TABLE IF EXISTS audit_syslog_delivery')
		->toContain('DROP TABLE IF EXISTS audit_user_log_state')
		->and(implode("\n", $sql))->not->toContain('DROP INDEX')
		->and($settings[0]['params'])->not->toContain('audit_user_log_indexes_owned')->toContain('audit_enabled')
		->and($GLOBALS['__test_logs'][0])->toContain('user_log indexes it created were left in place');
});

// Hooks Cacti still dispatches after an upgrade onto an older PHP must not reach the PHP 8 includes.
it('keeps every setup.php hook callback inert on PHP older than 8.2', function () {
	global $menu, $utilities;

	$GLOBALS['audit_test_php_version_id'] = 80199;
	$menu      = [];
	$utilities = [];

	try {
		audit_config_arrays();
		audit_config_settings();
		audit_poller_bottom();
		audit_utilities_array();

		expect(audit_draw_navigation_text(['x' => 1]))->toBe(['x' => 1])
			->and(audit_replicate_out(['rcnn_id' => 1, 'class' => 'all']))->toBe(['rcnn_id' => 1, 'class' => 'all'])
			->and(audit_is_console_page('/plugins/audit/audit.php'))->toBeFalse()
			->and($menu)->toBe([])
			->and($utilities)->toBe([])
			->and($GLOBALS['__test_db_calls'])->toBe([]);

		audit_rehome_function_hooks();

		expect($GLOBALS['__test_db_calls'])->toHaveCount(1)
			->and($GLOBALS['__test_db_calls'][0]['sql'])->toContain('UPDATE plugin_hooks')
			->and($GLOBALS['__test_db_calls'][0]['params'])->toBe(['setup.php', 'audit', 'includes/functions.php']);
	} finally {
		unset($GLOBALS['audit_test_php_version_id']);
	}
});
