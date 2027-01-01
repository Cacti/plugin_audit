<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
*/

/*
 * The config_insert hook runs before Cacti checks the login. A web request
 * without a signed-in user is recorded at its end: with the normal event when
 * the request signed a user in, otherwise with a short, limited one. CLI
 * scripts and signed-in requests are recorded at once, as before.
 */

require_once dirname(__DIR__, 2) . '/includes/functions.php';
require_once dirname(__DIR__, 2) . '/setup.php';

if (!function_exists('get_client_addr')) {
	function get_client_addr(): string {
		return '192.0.2.10';
	}
}

if (!function_exists('get_guest_account')) {
	function get_guest_account() {
		return $GLOBALS['__test_guest_account'] ?? 0;
	}
}

/** The audit_log rows inserted so far, by column name. */
function audit_sessionless_rows(): array {
	$rows = [];

	foreach ($GLOBALS['__test_db_calls'] as $call) {
		if ($call['fn'] === 'db_execute_prepared' && preg_match('/INSERT INTO audit_log \((.*?)\)/s', $call['sql'], $match)) {
			$rows[] = array_combine(array_map('trim', explode(',', $match[1])), $call['params']);
		}
	}

	return $rows;
}

beforeEach(function () {
	$this->server  = $_SERVER;
	$this->session = $_SESSION ?? [];

	audit_test_reset_db_mocks();
	audit_test_set_config_option('audit_enabled', 'on');
	audit_test_set_request(['mode' => 'uninstall', 'id' => 'thold']);
	audit_test_mock_db('db_fetch_insert_id', '', 5);

	$GLOBALS['action']             = '';
	$GLOBALS['audit_request_sapi'] = 'fpm-fcgi';
	$_SESSION                      = [];
	$_SERVER['SCRIPT_NAME']     = '/plugins.php';
	$_SERVER['REQUEST_METHOD']  = 'GET';
	$_SERVER['HTTP_USER_AGENT'] = 'Client/1.0';
});

afterEach(function () {
	$_SERVER  = $this->server;
	$_SESSION = $this->session;

	$GLOBALS['action'] = '';
	unset($GLOBALS['__test_raise_message'], $GLOBALS['audit_request_sapi'], $GLOBALS['__test_guest_account'], $GLOBALS['database_sessions']);
	audit_test_reset_db_mocks();
	audit_test_set_request([]);
});

it('tells web requests without a user from signed-in requests and scripts', function () {
	expect(audit_request_without_session())->toBeTrue();

	$_SESSION['sess_user_id'] = 3;
	expect(audit_request_without_session())->toBeFalse();

	// The guest account needs no sign-in.
	audit_test_set_config_option('guest_user', 'guest');
	$GLOBALS['__test_guest_account'] = '3';
	expect(audit_request_without_session())->toBeTrue();

	$_SESSION['sess_user_id'] = 4;
	expect(audit_request_without_session())->toBeFalse();

	// A script keeps being one when it inherits the web server's environment.
	$_SESSION                      = [];
	$GLOBALS['audit_request_sapi'] = 'cli';
	expect(audit_request_without_session())->toBeFalse();
});

it('records nothing at the start of a request without a signed-in user', function () {
	audit_config_insert();

	expect(audit_sessionless_rows())->toBe([]);
});

it('records a request without a signed-in user at its end, and only then', function () {
	$script = tempnam(sys_get_temp_dir(), 'audit-request-');
	$tests  = dirname(__DIR__);

	file_put_contents($script, '<?php
		require ' . var_export($tests . '/bootstrap-unit.php', true) . ';
		require ' . var_export(dirname($tests) . '/includes/functions.php', true) . ';
		require ' . var_export(dirname($tests) . '/setup.php', true) . ';
		function get_client_addr() { return "192.0.2.10"; }
		function rows() { return count(array_filter($GLOBALS["__test_db_calls"], fn ($call) => str_contains($call["sql"], "INSERT INTO audit_log"))); }
		audit_test_reset_db_mocks();
		audit_test_set_config_option("audit_enabled", "on");
		audit_test_set_request(["mode" => "enable"]);
		$GLOBALS["audit_request_sapi"] = "fpm-fcgi";
		$_SESSION = [];
		$_SERVER["SCRIPT_NAME"] = "/plugins.php";
		$_SERVER["REQUEST_METHOD"] = "GET";
		audit_config_insert();
		print "start " . rows();
		register_shutdown_function(function () { print ", end " . rows(); });
	');

	try {
		expect((string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1'))->toBe('start 0, end 1');
	} finally {
		unlink($script);
	}
});

it('uses the connection of the request after the page footer closed it', function () {
	$connection = new stdClass();
	$other      = new stdClass();
	$slot       = audit_database_slot();

	$GLOBALS['database_sessions'] = [$slot => null];
	audit_record_sessionless_request(microtime(true), $connection);
	expect($GLOBALS['database_sessions'][$slot])->toBe($connection);

	// A connection that is still open stays.
	$GLOBALS['database_sessions'] = [$slot => $other];
	audit_record_sessionless_request(microtime(true), $connection);
	expect($GLOBALS['database_sessions'][$slot])->toBe($other);
});

it('records a page denied to the guest account as one short event', function (string $method, int $rows) {
	audit_test_set_config_option('audit_auth_log_enabled', 'on');
	audit_test_set_config_option('guest_user', 'guest');
	$GLOBALS['__test_guest_account'] = '3';
	$_SESSION['sess_user_id']        = 3;
	$_SERVER['SCRIPT_NAME']          = '/clog_user.php';
	$_SERVER['REQUEST_METHOD']       = $method;
	audit_test_set_request($method === 'POST' ? ['purge_continue' => '1'] : []);

	expect(audit_custom_denied('mode'))->toBe('mode')
		->and(audit_sessionless_rows())->toHaveCount($rows);
})->with([
	'recorded here'                      => ['GET', 1],
	'recorded at the end of the request' => ['POST', 0],
]);

it('records a logout only when a user was signed in', function (array $session, int $rows) {
	audit_test_set_config_option('audit_auth_log_enabled', 'on');
	audit_test_set_request(['action' => 'logout']);
	$_SESSION = $session;

	audit_logout_pre_session_destroy();
	$_SESSION = [];
	audit_logout_post_session_destroy();

	expect(audit_sessionless_rows())->toHaveCount($rows);
})->with([
	'signed in'     => [['sess_user_id' => 7], 2],
	'not signed in' => [[], 0],
]);

it('records a short anonymous event with nothing the client submitted', function () {
	audit_record_sessionless_request(microtime(true));

	$rows = audit_sessionless_rows();

	expect($rows)->toHaveCount(1)
		->and($rows[0])->toMatchArray([
			'page'              => 'plugins.php',
			'user_id'           => 0,
			'action'            => 'none',
			'user_agent'        => '',
			'post'              => '{}',
			'object_data'       => '[]',
			'details'           => '[]',
			'event_type'        => 'cacti.plugins.submitted',
			'actor_type'        => 'anonymous',
			'operation_outcome' => 'unknown',
			'outcome_reason'    => 'not_signed_in',
			'target_id'         => null,
			'http_method'       => 'GET',
		])
		->and($rows[0]['ip_address'])->not->toBe('');
});

it('stores a request method that fits its column', function () {
	$_SERVER['REQUEST_METHOD'] = str_repeat('LONG', 10);
	audit_record_sessionless_request(microtime(true));

	expect(audit_sessionless_rows()[0]['http_method'])->toBe('LONGLONGLO');
});

it('limits the anonymous events of a minute and notes it with the last one', function (int $recorded, int $rows, int $notes) {
	audit_test_mock_db('db_fetch_cell_prepared', "actor_type = 'anonymous'", $recorded);
	audit_record_sessionless_request(microtime(true));

	$counts = array_values(array_filter($GLOBALS['__test_db_calls'], fn ($call) => str_contains($call['sql'], "actor_type = 'anonymous'")));

	// Counted from the start of the clock minute, so the note comes once a minute.
	expect($counts[0]['params'][0])->toEndWith(':00.000000')
		->and(audit_sessionless_rows())->toHaveCount($rows)
		->and(array_filter($GLOBALS['__test_logs'], fn ($entry) => str_contains(json_encode($entry), 'without a signed-in user')))->toHaveCount($notes);
})->with([
	'below the limit' => [AUDIT_ANONYMOUS_REQUESTS_PER_MINUTE - 2, 1, 0],
	'last one'        => [AUDIT_ANONYMOUS_REQUESTS_PER_MINUTE - 1, 1, 1],
	'at the limit'    => [AUDIT_ANONYMOUS_REQUESTS_PER_MINUTE, 0, 0],
]);

it('records the normal event for a user signed in by the request, whatever the limit', function () {
	audit_test_mock_db('db_fetch_cell_prepared', "actor_type = 'anonymous'", AUDIT_ANONYMOUS_REQUESTS_PER_MINUTE);
	$GLOBALS['action']        = 'set by the page';
	$_SESSION['sess_user_id'] = 7;
	$started_at               = microtime(true) - 5;

	audit_record_sessionless_request($started_at);

	expect(audit_sessionless_rows())->toHaveCount(1)
		->and(audit_sessionless_rows()[0])->toMatchArray([
			'page'           => 'plugins.php',
			'user_id'        => 7,
			'action'         => 'uninstall',
			'request_status' => 'started',
			'user_agent'     => 'Client/1.0',
			'event_time'     => audit_utc_time($started_at),
			'event_type'     => 'cacti.plugins.uninstall',
			'actor_type'     => 'user',
		]);
});

it('records a signed-in request at once, as before', function () {
	$_SESSION['sess_user_id'] = 7;
	audit_config_insert();

	expect(audit_sessionless_rows())->toHaveCount(1)
		->and(audit_sessionless_rows()[0])->toMatchArray([
			'user_id' => 7, 'action' => 'uninstall', 'request_status' => 'started', 'actor_type' => 'user', 'user_agent' => 'Client/1.0',
		]);
});

it('records scripts as before and skips the poller', function (array $arguments, int $rows) {
	$GLOBALS['audit_request_sapi'] = 'cli';
	$_SERVER['SCRIPT_NAME']        = $arguments[0];
	$_SERVER['argv']               = $arguments;
	audit_test_set_request([]);

	audit_config_insert();

	expect(audit_sessionless_rows())->toHaveCount($rows);

	if ($rows) {
		expect(audit_sessionless_rows()[0])->toMatchArray([
			'page' => 'add_device.php', 'user_id' => 0, 'action' => 'cli', 'actor_type' => 'system',
			'event_type' => 'cacti.cli.executed', 'post' => 'cli/add_device.php --ip=192.0.2.1',
		]);
	}
})->with([
	'script' => [['cli/add_device.php', '--ip=192.0.2.1'], 1],
	'poller' => [['poller.php', '--force'], 0],
]);

it('does not take the query of a web request for script arguments', function () {
	$_SERVER['SCRIPT_NAME'] = '/host.php';
	$_SERVER['argv']        = ['action=edit&id=1'];
	audit_test_set_request([]);

	audit_config_insert();

	expect(audit_sessionless_rows())->toBe([]);
});

it('refuses an Audit Settings save and records it once', function (array $session, array $fields, array $events) {
	$_SESSION                  = $session;
	$_SERVER['SCRIPT_NAME']    = '/settings.php';
	$_SERVER['REQUEST_METHOD'] = 'POST';

	// Stop where the page would redirect and exit.
	$GLOBALS['__test_raise_message'] = fn ($id) => throw new RuntimeException($id);

	expect(fn () => audit_enforce_syslog_settings_request(['action' => 'save', 'tab' => 'audit'] + $fields))
		->toThrow(RuntimeException::class, 'audit_configuration_authorization');

	expect(array_column(audit_sessionless_rows(), 'event_type'))->toBe($events);
})->with([
	'signed-in user, Syslog settings'         => [['sess_user_id' => 7], ['audit_syslog_enabled' => 'on'], ['audit.syslog.configuration.denied']],
	'signed-in user, authentication settings' => [['sess_user_id' => 7], ['audit_auth_log_enabled' => 'on'], ['audit.configuration.denied']],
	// Recorded at the end of the request instead.
	'no signed-in user'                       => [[], ['audit_syslog_enabled' => 'on'], []],
]);
