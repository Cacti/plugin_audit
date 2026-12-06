<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
*/

/*
 * audit_task_lock(): Audit's work that must not run twice at once is held in
 * Cacti's process registry when the registry admits one holder across a
 * database cluster, and in the caller's named lock otherwise
 * (Cacti/plugin_syslog#502).
 */

require_once dirname(__DIR__, 2) . '/includes/functions.php';

beforeEach(function () {
	audit_test_reset_db_mocks();
});

afterEach(function () {
	audit_test_reset_db_mocks();
});

/** The processes table as information_schema reports it. */
function audit_task_test_table(string $engine, int $task_key): void {
	audit_test_mock_db('db_fetch_row_prepared', 'information_schema.TABLES', ['engine' => $engine, 'task_key' => $task_key]);
}

/** @return array<int, array{fn: string, sql: string, params: array}> */
function audit_task_test_calls(string $fragment): array {
	return array_values(array_filter($GLOBALS['__test_db_calls'], fn ($call) => str_contains($call['sql'], $fragment)));
}

describe('registry readiness', function () {
	it('keeps the named lock when the processes table was not converted', function (string $engine, int $task_key) {
		audit_task_test_table($engine, $task_key);

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeNull()
			->and(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeNull()
			->and(audit_task_test_calls('information_schema.TABLES'))->toHaveCount(1)
			->and(audit_task_test_calls('processes ('))->toBe([])
			->and($GLOBALS['__test_processes']['registered'])->toBe([]);
	})->with([
		'MEMORY'             => ['MEMORY', 0],
		'InnoDB without key' => ['InnoDB', 0],
		'no table'           => ['', 0],
	]);

	it('keeps the named lock when Cacti cannot make its registry cluster-safe', function () {
		audit_test_task_registry();
		$GLOBALS['audit_task_registry_ensure'] = fn () => false;

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeNull()
			->and($GLOBALS['__test_processes']['registered'])->toBe([]);
	});

	it('registers through Cacti when its registry is cluster-safe', function () {
		audit_test_task_registry();

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeTrue()
			->and($GLOBALS['__test_processes']['registered'])->toBe([['audit', 'auth_log_activation', 0, getmypid(), 300]])
			->and(audit_task_test_calls('information_schema.TABLES'))->toBe([])
			->and($GLOBALS['audit_task_lock_rows'])->toBe(['auth_log_activation:0' => 41])
			->and(audit_task_test_calls('SELECT id'))->toBe([]);
	});

	it('registers with its own insert in a table converted by hand', function () {
		audit_task_test_table('InnoDB', 3);
		audit_test_set_affected_rows(1);
		audit_test_mock_db('db_fetch_insert_id', '', '7');

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeTrue()
			->and($GLOBALS['audit_task_lock_rows'])->toBe(['auth_log_activation:0' => 7]);

		$insert = audit_task_test_calls('INSERT IGNORE INTO processes');
		expect($insert)->toHaveCount(1)
			->and($insert[0]['params'])->toBe(['audit', 'auth_log_activation', 0, getmypid(), 300])
			->and($GLOBALS['__test_processes']['registered'])->toBe([]);
	});

	it('on Cacti 1.3.0 registers through its host-aware register_process() once the upgrade converted the table', function () {
		audit_task_test_table('InnoDB', 3);
		$GLOBALS['audit_task_registry_hostname'] = fn () => 'poller-a';
		audit_test_mock_db('db_fetch_insert_id', '', 41);

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeTrue()
			->and($GLOBALS['__test_processes']['registered'])->toBe([['audit', 'auth_log_activation', 0, getmypid(), 300]])
			->and(audit_task_test_calls('INSERT IGNORE INTO processes'))->toBe([])
			->and($GLOBALS['audit_task_lock_rows'])->toBe(['auth_log_activation:0' => 41]);
	});

	it('on Cacti 1.3.0 keeps the named lock until the upgrade converted the table', function () {
		audit_task_test_table('MEMORY', 0);
		$GLOBALS['audit_task_registry_hostname'] = fn () => 'poller-a';

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeNull()
			->and($GLOBALS['__test_processes']['registered'])->toBe([]);
	});
	it('reports the task busy when its insert into a converted table loses', function () {
		audit_task_test_table('InnoDB', 3);
		audit_test_set_affected_rows(0);

		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeFalse()
			->and(audit_task_test_calls('INSERT IGNORE INTO processes'))->toHaveCount(1)
			->and(array_column($GLOBALS['__test_db_calls'], 'fn'))->not->toContain('db_fetch_insert_id')
			->and($GLOBALS)->not->toHaveKey('audit_task_lock_rows');
	});
});

describe('waiting for a holder', function () {
	it('tries once when it may not wait', function () {
		audit_test_task_registry([false]);
		unset($GLOBALS['audit_task_lock_clock']);
		$start = microtime(true);

		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeFalse()
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(1)
			->and(microtime(true) - $start)->toBeLessThan(0.2);
	});

	it('waits for the holder until the deadline', function () {
		audit_test_task_registry([false]);
		$start = microtime(true);

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeFalse()
			->and($GLOBALS['__test_processes']['now'] - 1000.0)->toBe(5.0)
			->and($GLOBALS['__test_processes']['paused'])->toBe(array_fill(0, 20, 250000))
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(21)
			->and(microtime(true) - $start)->toBeLessThan(0.5);
	});

	it('takes the task when the holder finishes during the wait', function () {
		audit_test_task_registry([false, false, true]);

		expect(audit_task_lock('auth_log_activation', 0, 5, 300))->toBeTrue()
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(3);
	});

	it('pauses for the time it is given and reads the time as a float', function () {
		$start = microtime(true);
		$now   = audit_task_lock_clock(200000);

		expect(microtime(true) - $start)->toBeGreaterThanOrEqual(0.19)
			->and($now)->toBeFloat()
			->and($now)->toBeGreaterThanOrEqual($start + 0.19);
	});
});

describe('an entry past its expiry', function () {
	it('is retired on age alone and the task taken at once', function () {
		audit_test_task_registry([false, true]);
		audit_test_set_affected_rows(1);

		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeTrue()
			->and($GLOBALS['__test_processes']['registered'])->toBe([
				['audit', 'auth_log_activation', 0, getmypid(), 300],
				['audit', 'auth_log_activation', 0, getmypid(), 300],
			]);

		$sweep = audit_task_test_calls('DELETE FROM processes');
		expect($sweep)->toHaveCount(1)
			->and($sweep[0]['sql'])->toContain('UNIX_TIMESTAMP(started) + timeout < UNIX_TIMESTAMP()')->not->toContain('pid = ?')
			->and($sweep[0]['params'])->toBe(['audit', 'auth_log_activation', 0]);
	});

	it('is not retried after a sweep that removed nothing', function () {
		audit_test_task_registry([false]);
		audit_test_set_affected_rows(0);

		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeFalse()
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(1)
			->and(audit_task_test_calls('DELETE FROM processes'))->toHaveCount(1);
	});

	it('is kept while its local process runs', function (int $pid) {
		audit_test_task_registry([false]);
		audit_test_set_affected_rows(1);
		audit_test_mock_db('db_fetch_row_prepared', 'SELECT id, pid', ['id' => '9', 'pid' => (string) $pid]);

		expect(audit_task_lock('poller_task', 1, 0, 300, true))->toBeFalse()
			->and(audit_task_test_calls('DELETE FROM processes'))->toBe([])
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(1);
	})->with([
		'signalable'                 => [getmypid()],
		// init: an unprivileged probe gets EPERM, which still means running.
		'running as another account' => [1],
	]);

	it('is kept when no expired entry is found', function () {
		audit_test_task_registry([false]);
		audit_test_set_affected_rows(1);

		expect(audit_task_lock('poller_task', 1, 0, 300, true))->toBeFalse()
			->and(audit_task_test_calls('DELETE FROM processes'))->toBe([]);
	});

	it('is retired once its local process has exited', function () {
		audit_test_task_registry([false, true]);
		audit_test_set_affected_rows(1);
		// Above any pid_max, so no process can have it.
		audit_test_mock_db('db_fetch_row_prepared', 'SELECT id, pid', ['id' => '9', 'pid' => '2147483646']);

		expect(audit_task_lock('poller_task', 1, 0, 300, true))->toBeTrue()
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(2);

		$lookup = audit_task_test_calls('SELECT id, pid');
		$sweep  = audit_task_test_calls('DELETE FROM processes');
		expect($lookup[0]['sql'])->toContain('UNIX_TIMESTAMP(started) + timeout < UNIX_TIMESTAMP()')
			->and($lookup[0]['params'])->toBe(['audit', 'poller_task', 1])
			->and($sweep)->toHaveCount(1)
			->and($sweep[0]['sql'])->toContain('WHERE id = ?')->toContain('UNIX_TIMESTAMP(started) + timeout < UNIX_TIMESTAMP()')->not->toContain('pid')
			->and($sweep[0]['params'])->toBe([9, 'audit', 'poller_task', 1]);
	});
});

describe('release', function () {
	it('removes only the row this process won, by its id', function () {
		audit_test_task_registry();

		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeTrue();
		audit_task_unlock('auth_log_activation', 0);

		expect(audit_test_task_releases())->toBe([[41, 'audit', 'auth_log_activation', 0]])
			->and($GLOBALS['audit_task_lock_rows'])->toBe([]);
	});

	it('leaves a successor that registered with the same pid on another host', function () {
		audit_test_task_registry();
		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeTrue();

		// This holder's row 41 expired and was retired; the same pid on another host now holds row 42.
		$rows = [42 => ['tasktype' => 'audit', 'taskname' => 'auth_log_activation', 'taskid' => 0, 'pid' => getmypid()]];
		audit_test_mock_db('db_execute_prepared', 'DELETE FROM processes', function (string $sql, array $params) use (&$rows): bool {
			[$id, $type, $name, $taskid] = $params;
			$row                       = $rows[$id] ?? null;

			if ($row !== null && [$row['tasktype'], $row['taskname'], $row['taskid']] === [$type, $name, $taskid]) {
				unset($rows[$id]);
			}

			return true;
		});

		audit_task_unlock('auth_log_activation', 0);

		expect($rows)->toHaveKey(42)
			->and(audit_test_task_releases())->toBe([[41, 'audit', 'auth_log_activation', 0]]);
	});

	it('does not hold a task whose winning insert reported no row id', function ($id) {
		audit_test_task_registry();
		audit_test_mock_db('db_fetch_insert_id', '', $id);

		expect(audit_task_lock('auth_log_activation', 0, 0, 300))->toBeFalse()
			->and($GLOBALS['__test_processes']['registered'])->toHaveCount(1)
			->and($GLOBALS)->not->toHaveKey('audit_task_lock_rows')
			->and(audit_test_task_releases())->toBe([]);
	})->with([
		'zero'     => [0],
		'negative' => [-1],
		'failure'  => [false],
	]);
});
