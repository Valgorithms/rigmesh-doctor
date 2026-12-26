<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Doctor\Adapter\FilesystemInspectorInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\FirewallInspectorInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\PortProbeInterface;
use Valgorithms\Rigmesh\Doctor\Adapter\ProcessInspectorInterface;
use Valgorithms\Rigmesh\Doctor\Check\AuditChainCheck;
use Valgorithms\Rigmesh\Doctor\Check\FirewallRulesCheck;
use Valgorithms\Rigmesh\Doctor\Check\GitHygieneCheck;
use Valgorithms\Rigmesh\Doctor\Check\NativeBinariesCheck;
use Valgorithms\Rigmesh\Doctor\Check\PortBindingsCheck;
use Valgorithms\Rigmesh\Doctor\Check\StaleLocksCheck;
use Valgorithms\Rigmesh\Doctor\Check\StateIntegrityCheck;
use Valgorithms\Rigmesh\Doctor\Check\ToolchainsCheck;
use Valgorithms\Rigmesh\Doctor\Check\VendorMirrorsCheck;
use Valgorithms\Rigmesh\Doctor\Dto\PortProbeResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Env\Toolchain\CommandResult;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ToolchainProviderInterface;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class ChecksTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doctor-test-' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        $this->deleteDir($this->tmpDir);
    }

    public function testToolchainsCheckTreatsPythonAsOptional(): void
    {
        $envDoctor = new EnvDoctor([
            $this->makeProvider('php', true),
            $this->makeProvider('composer', true),
            $this->makeProvider('python', false),
        ], OsEnvironment::Windows, Provenance::Simulated);

        $res = (new ToolchainsCheck($envDoctor))->diagnose();
        self::assertSame(CheckSeverity::Warn, $res->severity);
        self::assertSame(Provenance::Simulated, $res->provenance);
        self::assertArrayHasKey('toolchains', $res->details);

        $failDoctor = new EnvDoctor([
            $this->makeProvider('php', true),
            $this->makeProvider('composer', false),
        ], OsEnvironment::Windows, Provenance::Simulated);
        self::assertSame(CheckSeverity::Fail, (new ToolchainsCheck($failDoctor))->diagnose()->severity);
    }

    public function testStaleLocksSafetyAndNoSessionTokenLeak(): void
    {
        $stateDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'state';
        $repoDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'repo';
        mkdir($stateDir, 0700, true);
        mkdir($repoDir, 0700, true);

        // 1. Dead PID lock -> removable
        $deadLock = $stateDir . DIRECTORY_SEPARATOR . 'update.lock';
        file_put_contents($deadLock, '4242');

        // 2. Empty lock (like Windows FileShare::None 0-byte lock) -> Warn/Manual, NEVER removed
        $emptyLock = $this->tmpDir . DIRECTORY_SEPARATOR . 'update.lock';
        file_put_contents($emptyLock, '');

        // 3. desktop-session.json with bearer token + url -> NEVER leaked!
        $sessionFile = $stateDir . DIRECTORY_SEPARATOR . 'desktop-session.json';
        $secretToken = 'deadbeef1234567890supersecret';
        file_put_contents($sessionFile, (string) json_encode([
            'pid' => 9999,
            'token' => $secretToken,
            'url' => "http://127.0.0.1:45130/?token={$secretToken}",
            'started_at_unix' => 1700000000,
        ]));

        // Live PID=9999, dead PID=4242, ambiguous PID=5555.
        $inspector = new class implements ProcessInspectorInterface {
            public function isPidAlive(int $pid): ?bool
            {
                return match ($pid) {
                    4242 => false,
                    9999 => true,
                    default => null,
                };
            }
        };

        $check = new StaleLocksCheck($stateDir, $repoDir, $inspector, currentPidOverride: 100);
        $diag = $check->diagnose();
        $json = (string) json_encode($diag->toArray());

        self::assertSame(CheckSeverity::Fail, $diag->severity);
        self::assertTrue($diag->fixAvailable);
        self::assertStringNotContainsString($secretToken, $json);
        self::assertStringNotContainsString('?token=', $json);
        self::assertStringNotContainsString('url', $json);

        // Dry run removes nothing
        $dry = $check->fix(dryRun: true);
        self::assertFalse($dry->applied);
        self::assertFileExists($deadLock);
        self::assertFileExists($emptyLock);
        self::assertFileExists($sessionFile);

        // Real fix removes ONLY dead PID lock, keeps empty lock and live session
        $fixed = $check->fix(dryRun: false);
        self::assertTrue($fixed->applied);
        self::assertFileDoesNotExist($deadLock);
        self::assertFileExists($emptyLock);
        self::assertFileExists($sessionFile);

        // Ambiguous PID is NEVER deleted
        file_put_contents($deadLock, '5555');
        $ambigFix = $check->fix(dryRun: false);
        self::assertFalse($ambigFix->applied);
        self::assertFileExists($deadLock);
    }

    public function testVendorMirrorsFlagsMissingAndRemovesStaleNestedViaInspector(): void
    {
        $repo = $this->tmpDir . DIRECTORY_SEPARATOR . 'repo-vendor';
        mkdir($repo . '/vendor/valgorithms/rigmesh-protocol', 0700, true);
        file_put_contents($repo . '/vendor/valgorithms/rigmesh-protocol/composer.json', '{}');
        mkdir($repo . '/components/rigmesh-foo/vendor', 0700, true);
        file_put_contents($repo . '/composer.json', (string) json_encode([
            'require' => [
                'php' => '^8.6',
                'valgorithms/rigmesh-protocol' => 'dev-master',
                'valgorithms/rigmesh-missing' => 'dev-master',
            ],
        ]));

        $removedDirs = [];
        $diagnoseReparseCalls = 0;
        $fs = new class($removedDirs, $diagnoseReparseCalls) implements FilesystemInspectorInterface {
            /** @param list<string> $removedDirs */
            public function __construct(public array &$removedDirs, public int &$reparseCalls)
            {
            }

            public function isSymlinkOrJunction(string $path): bool
            {
                $this->reparseCalls++;

                return false;
            }

            public function unlinkJunctionOrSymlink(string $path): bool
            {
                return false;
            }

            public function removeDirectorySafely(string $path): bool
            {
                $this->removedDirs[] = $path;

                return true;
            }
        };

        $check = new VendorMirrorsCheck($repo, $fs);
        $diag = $check->diagnose();
        self::assertSame(CheckSeverity::Fail, $diag->severity);
        self::assertSame(0, $diagnoseReparseCalls); // Zero PowerShell reparse spawns during read-only diagnose!
        self::assertSame(['valgorithms/rigmesh-missing'], $diag->details['missing_mirrors']);
        self::assertSame(['components/rigmesh-foo/vendor'], $diag->details['stale_nested_vendors']);

        $fix = $check->fix(dryRun: false);
        self::assertTrue($fix->applied);
        self::assertCount(1, $removedDirs);
        self::assertStringEndsWith('vendor', $removedDirs[0]);
    }

    public function testNativeBinariesCheckMissingAndSyncCallback(): void
    {
        $repo = $this->tmpDir . DIRECTORY_SEPARATOR . 'repo-bin';
        $winBinDir = $repo . '/components/rigmesh-stream/native/stream_host/build/Release';
        mkdir($winBinDir, 0700, true);
        file_put_contents($winBinDir . '/rigmesh_stream_host.exe', 'bin');
        file_put_contents($winBinDir . '/rigmesh_stream_host.exe.version', '1.2.3');

        $syncedMissing = [];
        $check = new NativeBinariesCheck(
            $repo,
            OsEnvironment::Windows,
            ['rigmesh_stream_host', 'rigmesh_hid_bridge'],
            static function (bool $dryRun, array $missing) use (&$syncedMissing): array {
                $syncedMissing = $missing;

                return ['applied' => !$dryRun, 'message' => 'synced'];
            },
        );

        $diag = $check->diagnose();
        self::assertSame(CheckSeverity::Warn, $diag->severity);
        self::assertTrue($diag->fixAvailable);
        self::assertSame(FixRiskTier::Safe, $diag->fixRiskTier);
        self::assertSame(['rigmesh_hid_bridge'], $diag->details['missing']);

        $dry = $check->fix(dryRun: true);
        self::assertFalse($dry->applied);
        self::assertSame(['rigmesh_hid_bridge'], $syncedMissing);

        $real = $check->fix(dryRun: false);
        self::assertTrue($real->applied);

        // Verify canonical POSIX layout matches NativeBinaryUpdater.
        $posixBinDir = $repo . '/components/rigmesh-stream/native/stream_host/build';
        $posixBin = $posixBinDir . '/rigmesh_stream_host';
        file_put_contents($posixBin, 'elf');
        @chmod($posixBin, 0755);
        $posixCheck = new NativeBinariesCheck($repo, OsEnvironment::LinuxNative, ['rigmesh_stream_host']);
        $posixDiag = $posixCheck->diagnose();
        self::assertTrue($posixDiag->details['binaries'][0]['present']);
    }

    public function testPortBindingsRespectsExpectedBoundPortsAndAvoidsCollidingKeys(): void
    {
        $probe = new class implements PortProbeInterface {
            public function probe(string $protocol, int $port): PortProbeResult
            {
                return new PortProbeResult($protocol, $port, $port !== 45120 && $port !== 45130, $port === 45120 || $port === 45130 ? 'busy' : null);
            }
        };

        $okCheck = new PortBindingsCheck($probe, [45120 => 'desktop_host', 45130 => 'ipc_self'], OsEnvironment::Windows);
        $ok = $okCheck->diagnose();
        self::assertSame(CheckSeverity::Ok, $ok->severity);

        $warnCheck = new PortBindingsCheck($probe, [45120 => 'desktop_host'], OsEnvironment::Windows);
        $warn = $warnCheck->diagnose();
        self::assertSame(CheckSeverity::Warn, $warn->severity);
        self::assertSame(['tcp/45130'], $warn->details['conflicts']);

        foreach ($warn->details['ports'] as $row) {
            self::assertArrayNotHasKey('host', $row);
            self::assertArrayNotHasKey('ip', $row);
            self::assertArrayNotHasKey('address', $row);
            self::assertSame('loopback', $row['bind_scope']);
        }
    }

    public function testFirewallRulesRefusesWithoutAllowElevatedAndOmitsIpv4Literals(): void
    {
        $inspector = new class implements FirewallInspectorInterface {
            public function inspect(OsEnvironment $osEnv, array $rules): array
            {
                return [
                    'supported' => true,
                    'active' => true,
                    'provenance' => Provenance::Measured,
                    'rules' => array_map(static fn (array $r): array => [...$r, 'present' => false], $rules),
                    'note' => 'missing',
                ];
            }
        };

        $applyCalled = false;
        $check = new FirewallRulesCheck($inspector, OsEnvironment::Windows, static function () use (&$applyCalled): array {
            $applyCalled = true;

            return ['applied' => true];
        });

        $diag = $check->diagnose();
        self::assertSame(CheckSeverity::Warn, $diag->severity);
        self::assertSame(FixRiskTier::Elevated, $diag->fixRiskTier);
        self::assertDoesNotMatchRegularExpression('/\d+\.\d+\.\d+\.\d+/', (string) $diag->suggestedCommand);

        $refused = $check->fix(dryRun: false, allowElevated: false);
        self::assertFalse($refused->applied);
        self::assertFalse($applyCalled);

        $allowed = $check->fix(dryRun: false, allowElevated: true);
        self::assertTrue($allowed->applied);
        self::assertTrue($applyCalled);
    }

    public function testStateIntegrityValidatesSchemasRejectsInjectedPeerIdAndNeverWidensScopes(): void
    {
        $stateDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'state-int';
        mkdir($stateDir, 0700, true);

        // Fresh empty state dir is Ok
        $check = new StateIntegrityCheck($stateDir);
        self::assertSame(CheckSeverity::Ok, $check->diagnose()->severity);

        // Valid identity + owner_device missing input_keyboard + malicious peer_id injection
        $secretB64 = base64_encode(str_repeat('S', 64));
        file_put_contents($stateDir . '/identity.json', (string) json_encode([
            'peer_id' => 'peer_local',
            'public_key_b64' => base64_encode(str_repeat('P', 32)),
            'secret_key_b64' => $secretB64,
        ]));
        file_put_contents($stateDir . '/trust.json', (string) json_encode([
            'peers' => [
                [
                    'peer_id' => 'peer_owner_1',
                    'trust_tier' => 'owner_device',
                    'revoked' => false,
                    'scopes' => ['observe'],
                ],
                [
                    'peer_id' => 'evil; rm -rf /',
                    'trust_tier' => 'owner_device',
                    'revoked' => false,
                    'scopes' => ['observe'],
                ],
            ],
        ]));
        file_put_contents($stateDir . '/peers.json', (string) json_encode([
            'endpoints' => ['peer_owner_1' => '10.20.30.40:45120'],
        ]));

        $diag = $check->diagnose();
        $json = (string) json_encode($diag->toArray());

        self::assertSame(CheckSeverity::Warn, $diag->severity);
        self::assertSame('php bin/rigmesh peer-grant-scope peer_owner_1 input_keyboard', $diag->suggestedCommand);
        self::assertStringNotContainsString('evil; rm -rf /', $json);
        self::assertStringNotContainsString($secretB64, $json);
        self::assertStringNotContainsString('10.20.30.40', $json);

        // Fix NEVER modifies trust.json or widens scopes
        $beforeTrust = (string) file_get_contents($stateDir . '/trust.json');
        $fix = $check->fix(dryRun: false, allowElevated: true);
        self::assertFalse($fix->applied);
        self::assertSame($beforeTrust, (string) file_get_contents($stateDir . '/trust.json'));
    }

    public function testAuditChainStreamingDetectsTamperAndNeverTruncates(): void
    {
        $stateDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'state-audit';
        mkdir($stateDir, 0700, true);
        $auditFile = $stateDir . '/agent_audit.jsonl';

        // Missing audit file is Ok
        $check = new AuditChainCheck($stateDir);
        self::assertSame(CheckSeverity::Ok, $check->diagnose()->severity);

        // Valid 2-entry chain
        $e1 = [
            'schema' => 'rigmesh.agent_audit.v1',
            'prev_hash' => str_repeat('0', 64),
            'ts_unix' => 1700000001,
            'actor_peer_id' => 'peer_a',
            'op' => 'agent_info',
            'tier_active' => 'observe',
            'allowed' => true,
            'reason' => 'ok',
            'args_summary' => [],
            'provenance' => 'measured',
        ];
        $e1['hash'] = hash('sha256', (string) json_encode($e1, JSON_UNESCAPED_SLASHES));

        $e2 = $e1;
        unset($e2['hash']);
        $e2['prev_hash'] = $e1['hash'];
        $e2['ts_unix'] = 1700000002;
        $e2['hash'] = hash('sha256', (string) json_encode($e2, JSON_UNESCAPED_SLASHES));

        file_put_contents($auditFile, json_encode($e1, JSON_UNESCAPED_SLASHES) . "\n" . json_encode($e2, JSON_UNESCAPED_SLASHES) . "\n");
        $ok = $check->diagnose();
        self::assertSame(CheckSeverity::Ok, $ok->severity);
        self::assertSame(2, $ok->details['entry_count']);

        // Tamper entry 2
        $tampered = $e2;
        $tampered['reason'] = 'tampered';
        $badContent = json_encode($e1, JSON_UNESCAPED_SLASHES) . "\n" . json_encode($tampered, JSON_UNESCAPED_SLASHES) . "\n";
        file_put_contents($auditFile, $badContent);

        $fail = $check->diagnose();
        self::assertSame(CheckSeverity::Fail, $fail->severity);

        // Fix NEVER truncates or rewrites audit history
        $fix = $check->fix(dryRun: false, allowElevated: true);
        self::assertFalse($fix->applied);
        self::assertSame($badContent, (string) file_get_contents($auditFile));

        // Canonical out-of-order key hash match (matches RigmeshMcpServer::verifyAuditEntries())
        $reordered = [
            'provenance' => $e1['provenance'],
            'args_summary' => ['z' => 1, 'a' => 2],
            'reason' => $e1['reason'],
            'allowed' => $e1['allowed'],
            'tier_active' => $e1['tier_active'],
            'op' => $e1['op'],
            'actor_peer_id' => $e1['actor_peer_id'],
            'ts_unix' => $e1['ts_unix'],
            'prev_hash' => $e1['prev_hash'],
            'schema' => $e1['schema'],
        ];
        $canonicalForHash = [
            'schema' => $e1['schema'],
            'prev_hash' => $e1['prev_hash'],
            'ts_unix' => $e1['ts_unix'],
            'actor_peer_id' => $e1['actor_peer_id'],
            'op' => $e1['op'],
            'tier_active' => $e1['tier_active'],
            'allowed' => $e1['allowed'],
            'reason' => $e1['reason'],
            'args_summary' => ['a' => 2, 'z' => 1],
            'provenance' => $e1['provenance'],
        ];
        $reordered['hash'] = hash('sha256', (string) json_encode($canonicalForHash, JSON_UNESCAPED_SLASHES));
        file_put_contents($auditFile, json_encode($reordered, JSON_UNESCAPED_SLASHES) . "\n");
        self::assertSame(CheckSeverity::Ok, $check->diagnose()->severity);

        // Symlinked audit log refused before is_file()
        $symDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'state-audit-sym';
        mkdir($symDir, 0700, true);
        $symLink = $symDir . DIRECTORY_SEPARATOR . 'agent_audit.jsonl';
        if (@symlink($auditFile, $symLink)) {
            $symRes = (new AuditChainCheck($symDir))->diagnose();
            self::assertSame(CheckSeverity::Fail, $symRes->severity);
            self::assertTrue($symRes->details['symlink'] ?? false);
            @unlink($symLink);
        }
    }

    public function testGitHygieneUsesNoOptionalLocksAndSkipsNonGit(): void
    {
        $nonGit = $this->tmpDir . DIRECTORY_SEPARATOR . 'not-git';
        mkdir($nonGit, 0700, true);
        $skipRes = (new GitHygieneCheck($nonGit))->diagnose();
        self::assertSame(CheckSeverity::Ok, $skipRes->severity);
        self::assertSame(Provenance::Untested, $skipRes->provenance);
        self::assertTrue($skipRes->details['skipped']);

        $gitDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'fake-git';
        mkdir($gitDir . '/.git', 0700, true);
        $commands = [];
        $runner = new class($commands) implements CommandRunnerInterface {
            /** @param list<list<string>> $commands */
            public function __construct(public array &$commands)
            {
            }

            public function run(array $command): CommandResult
            {
                $this->commands[] = $command;
                if (in_array('status', $command, true)) {
                    return new CommandResult(0, "# branch.head master\n1 .M N... 100644 100644 100644 abc def src/Foo.php\n");
                }

                return new CommandResult(0, '');
            }
        };

        $check = new GitHygieneCheck($gitDir, $runner);
        $res = $check->diagnose();
        self::assertSame(CheckSeverity::Warn, $res->severity);
        // Combined porcelain=v2 --branch call AND skipped submodule status because .gitmodules is absent!
        self::assertCount(1, $commands);
        self::assertContains('--no-optional-locks', $commands[0]);
        self::assertContains('--porcelain=v2', $commands[0]);

        // Never executes reset/clean/checkout
        $fix = $check->fix(dryRun: false, allowElevated: true);
        self::assertFalse($fix->applied);
        self::assertCount(1, $commands);

        // Non-zero status exit -> Warn with Provenance::Untested (never silent Ok).
        $failingRunner = new class implements CommandRunnerInterface {
            public function run(array $command): CommandResult
            {
                return new CommandResult(128, '', 'fatal: dubious ownership');
            }
        };
        $failRes = (new GitHygieneCheck($gitDir, $failingRunner))->diagnose();
        self::assertSame(CheckSeverity::Warn, $failRes->severity);
        self::assertSame(Provenance::Untested, $failRes->provenance);
    }

    public function testStaleLocksRefusesExternalGitdirAndAllowsRelativeSubmoduleGitdir(): void
    {
        $stateDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'state-ext-git';
        $repoDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'repo-ext-git';
        $subDir = $repoDir . DIRECTORY_SEPARATOR . 'components' . DIRECTORY_SEPARATOR . 'sub';
        $moduleDir = $repoDir . DIRECTORY_SEPARATOR . '.git' . DIRECTORY_SEPARATOR . 'modules' . DIRECTORY_SEPARATOR . 'sub';
        $outsideDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'outside-sensitive';
        mkdir($stateDir, 0700, true);
        mkdir($subDir, 0700, true);
        mkdir($moduleDir, 0700, true);
        mkdir($outsideDir, 0700, true);

        $deadInspector = new class implements ProcessInspectorInterface {
            public function isPidAlive(int $pid): ?bool
            {
                return false;
            }
        };

        // 1. Relative external gitdir (../../outside-sensitive) is REJECTED.
        $decoyLock = $outsideDir . DIRECTORY_SEPARATOR . 'index.lock';
        file_put_contents($decoyLock, '4242');
        file_put_contents($subDir . DIRECTORY_SEPARATOR . '.git', "gitdir: ../../../outside-sensitive\n");
        $extCheck = new StaleLocksCheck($stateDir, $subDir, $deadInspector, currentPidOverride: 100);
        self::assertSame(CheckSeverity::Ok, $extCheck->diagnose()->severity);
        self::assertFalse($extCheck->fix(dryRun: false)->applied);
        self::assertFileExists($decoyLock);

        // 2. Valid relative submodule gitdir (../../.git/modules/sub) IS resolved and cleaned.
        $subLock = $moduleDir . DIRECTORY_SEPARATOR . 'index.lock';
        file_put_contents($subLock, '4242');
        file_put_contents($subDir . DIRECTORY_SEPARATOR . '.git', "gitdir: ../../.git/modules/sub\n");
        $subCheck = new StaleLocksCheck($stateDir, $subDir, $deadInspector, currentPidOverride: 100);
        self::assertSame(CheckSeverity::Fail, $subCheck->diagnose()->severity);
        self::assertTrue($subCheck->fix(dryRun: false)->applied);
        self::assertFileDoesNotExist($subLock);
        self::assertFileExists($decoyLock);
    }

    private function makeProvider(string $name, bool $healthy): ToolchainProviderInterface
    {
        return new class($name, $healthy) implements ToolchainProviderInterface {
            public function __construct(
                private readonly string $name,
                private readonly bool $healthy,
            ) {
            }

            public function name(): string
            {
                return $this->name;
            }

            public function inspect(): array
            {
                return ['available' => $this->healthy, 'healthy' => $this->healthy];
            }
        };
    }

    private function deleteDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = @scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($path) && !is_link($path)) {
                $this->deleteDir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
