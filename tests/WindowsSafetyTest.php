<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Doctor\Adapter\CrossOsFilesystemInspector;
use Valgorithms\Rigmesh\Doctor\Adapter\CrossOsFirewallInspector;
use Valgorithms\Rigmesh\Doctor\Adapter\CrossOsProcessInspector;
use Valgorithms\Rigmesh\Doctor\Adapter\SocketPortProbe;
use Valgorithms\Rigmesh\Env\Toolchain\CommandResult;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;

final class WindowsSafetyTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-doctor-win-' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        $this->deleteDir($this->tmpDir);
    }

    public function testWindowsTasklistCsvParsingIsLocaleIndependent(): void
    {
        // Localized German "INFO:" output on exit 0 with zero CSV rows -> confirmed dead (false)
        $deadRunner = $this->fixedRunner(new CommandResult(0, "INFORMATION: Es werden keine Aufgaben mit den angegebenen Kriterien ausgeführt.\r\n", ''));
        $deadInspector = new CrossOsProcessInspector($deadRunner, OsEnvironment::Windows);
        self::assertFalse($deadInspector->isPidAlive(4242));

        // Valid 5-column CSV match -> confirmed alive (true)
        $aliveRunner = $this->fixedRunner(new CommandResult(0, "\"php.exe\",\"4242\",\"Console\",\"1\",\"24,512 K\"\r\n", ''));
        $aliveInspector = new CrossOsProcessInspector($aliveRunner, OsEnvironment::Windows);
        self::assertTrue($aliveInspector->isPidAlive(4242));

        // Non-zero exit or stderr or empty stdout -> indeterminate (null)
        self::assertNull((new CrossOsProcessInspector($this->fixedRunner(new CommandResult(1, '', '')), OsEnvironment::Windows))->isPidAlive(4242));
        self::assertNull((new CrossOsProcessInspector($this->fixedRunner(new CommandResult(0, 'INFO: none', 'warn')), OsEnvironment::Windows))->isPidAlive(4242));
        self::assertNull((new CrossOsProcessInspector($this->fixedRunner(new CommandResult(0, '', '')), OsEnvironment::Windows))->isPidAlive(4242));
        self::assertNull($aliveInspector->isPidAlive(0));
        self::assertNull($aliveInspector->isPidAlive(-5));
    }

    public function testFilesystemInspectorBase64EncodesPathsAndBatchesOnePowerShellScan(): void
    {
        $targetDir = $this->tmpDir . DIRECTORY_SEPARATOR . "dir'with;\$chars";
        mkdir($targetDir . DIRECTORY_SEPARATOR . 'sub', 0700, true);
        file_put_contents($targetDir . DIRECTORY_SEPARATOR . 'sub' . DIRECTORY_SEPARATOR . 'file.txt', 'hello');

        $commands = [];
        $runner = new class($commands) implements CommandRunnerInterface {
            /** @param list<list<string>> $commands */
            public function __construct(public array &$commands)
            {
            }

            public function run(array $command): CommandResult
            {
                $this->commands[] = $command;
                if (count($this->commands) === 1) {
                    return new CommandResult(0, "NORMAL\r\n", '');
                }

                return new CommandResult(0, '{"root_is_reparse":false,"children":[]}', '');
            }
        };

        $fs = new CrossOsFilesystemInspector($runner, OsEnvironment::Windows);
        self::assertTrue($fs->removeDirectorySafely($targetDir));
        self::assertDirectoryDoesNotExist($targetDir);

        // 1 root reparse check BEFORE realpath() + 1 batched non-following BFS scan returning relative paths.
        self::assertCount(2, $commands);
        foreach ($commands as $cmd) {
            self::assertStringContainsString('FromBase64String', $cmd[4]);
            self::assertStringNotContainsString("dir'with;\$chars", $cmd[4]);
        }
        self::assertStringContainsString(base64_encode($targetDir), $commands[0][4]);
        self::assertStringContainsString('Queue[string]', $commands[1][4]);
        self::assertStringContainsString(base64_encode((string) realpath(dirname($targetDir)) . DIRECTORY_SEPARATOR . basename($targetDir)), $commands[1][4]);
    }

    public function testNestedWindowsJunctionUnderRelativePathNeverDeletesTarget(): void
    {
        $outside = $this->tmpDir . DIRECTORY_SEPARATOR . 'outside-target';
        mkdir($outside, 0700, true);
        $sentinel = $outside . DIRECTORY_SEPARATOR . 'precious.txt';
        file_put_contents($sentinel, 'do-not-delete');

        $root = $this->tmpDir . DIRECTORY_SEPARATOR . 'vendor-root';
        mkdir($root . DIRECTORY_SEPARATOR . 'sub', 0700, true);
        $junction = $root . DIRECTORY_SEPARATOR . 'sub' . DIRECTORY_SEPARATOR . 'junc';

        if (PHP_OS_FAMILY === 'Windows') {
            $proc = @proc_open(['cmd', '/c', 'mklink', '/J', $junction, $outside], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            if (is_resource($proc)) {
                fclose($pipes[0]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                $exit = proc_close($proc);
                if ($exit === 0) {
                    $prevCwd = getcwd();
                    chdir($this->tmpDir);
                    try {
                        $fs = new CrossOsFilesystemInspector(null, OsEnvironment::Windows);
                        self::assertTrue($fs->removeDirectorySafely('vendor-root'));
                        self::assertDirectoryDoesNotExist($root);
                        self::assertFileExists($sentinel);
                        self::assertSame('do-not-delete', (string) file_get_contents($sentinel));

                        return;
                    } finally {
                        if (is_string($prevCwd)) {
                            chdir($prevCwd);
                        }
                    }
                }
            }
        }

        // Cross-OS mocked relative-path BFS verification for Linux/CI without junctions.
        $mockRunner = new class implements CommandRunnerInterface {
            private int $call = 0;

            public function run(array $command): CommandResult
            {
                $this->call++;
                if ($this->call === 1) {
                    return new CommandResult(0, "NORMAL\r\n", '');
                }

                return new CommandResult(0, '{"root_is_reparse":false,"children":["sub/junc"]}', '');
            }
        };
        mkdir($junction, 0700, true);
        $fs = new CrossOsFilesystemInspector($mockRunner, OsEnvironment::Windows);
        // Empty dir junction mock: rmdir removes 'sub/junc' without recursing, and $outside is untouched.
        self::assertTrue($fs->removeDirectorySafely($root));
        self::assertDirectoryDoesNotExist($root);
        self::assertFileExists($sentinel);
    }

    public function testLinuxUfwPerLineParsingRejectsDenyWithUnrelatedAllow(): void
    {
        $ufwOut = "Status: active\n\n"
            . "To                         Action      From\n"
            . "--                         ------      ----\n"
            . "22/tcp                     ALLOW       Anywhere\n"
            . "45120/tcp                  DENY        Anywhere\n"
            . "45120/udp (v6)             ALLOW IN    Anywhere (v6)\n";

        $inspector = new CrossOsFirewallInspector($this->fixedRunner(new CommandResult(0, $ufwOut, '')));
        $res = $inspector->inspect(OsEnvironment::LinuxNative, [
            ['name' => 'TCP 45120', 'protocol' => 'TCP', 'port' => 45120],
            ['name' => 'UDP 45120', 'protocol' => 'UDP', 'port' => 45120],
            ['name' => 'UDP 45121', 'protocol' => 'UDP', 'port' => 45121],
        ]);

        self::assertFalse($res['rules'][0]['present']); // 45120/tcp DENY must NOT false-pass!
        self::assertTrue($res['rules'][1]['present']);  // 45120/udp (v6) ALLOW IN matches!
        self::assertFalse($res['rules'][2]['present']); // missing rule is false!
    }

    public function testFilesystemInspectorFailsClosedOnWindowsReparseScanError(): void
    {
        $targetDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'protected';
        mkdir($targetDir, 0700, true);
        $sentinel = $targetDir . DIRECTORY_SEPARATOR . 'keep.txt';
        file_put_contents($sentinel, 'keep');

        $failingRunner = $this->fixedRunner(new CommandResult(1, '', 'Access denied'));
        $fs = new CrossOsFilesystemInspector($failingRunner, OsEnvironment::Windows);

        // Fails closed: refuses deletion AND treats uncertain path as potential reparse point.
        self::assertFalse($fs->removeDirectorySafely($targetDir));
        self::assertFileExists($sentinel);
        self::assertTrue($fs->isSymlinkOrJunction($targetDir));
        self::assertFalse($fs->unlinkJunctionOrSymlink($targetDir));
        self::assertDirectoryExists($targetDir);

        // Normal regular directory is NOT misclassified when PowerShell confirms NORMAL.
        $normalFs = new CrossOsFilesystemInspector($this->fixedRunner(new CommandResult(0, "NORMAL\r\n", '')), OsEnvironment::Windows);
        self::assertFalse($normalFs->isSymlinkOrJunction($targetDir));
    }

    public function testFilesystemInspectorRefusesReparseRootWithoutDeleting(): void
    {
        $targetDir = $this->tmpDir . DIRECTORY_SEPARATOR . 'junction-root';
        mkdir($targetDir, 0700, true);
        file_put_contents($targetDir . DIRECTORY_SEPARATOR . 'inside.txt', 'must stay');

        $reparseRunner = $this->fixedRunner(new CommandResult(0, "REPARSE\r\n", ''));
        $fs = new CrossOsFilesystemInspector($reparseRunner, OsEnvironment::Windows);

        self::assertFalse($fs->removeDirectorySafely($targetDir));
        self::assertFileExists($targetDir . DIRECTORY_SEPARATOR . 'inside.txt');
    }

    public function testSocketPortProbeDetectsBoundLoopbackPort(): void
    {
        $ctx = PHP_OS_FAMILY === 'Windows'
            ? stream_context_create(['socket' => ['so_reuseaddr' => false]])
            : null;
        $errno = 0;
        $errstr = '';
        $server = $ctx !== null
            ? @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx)
            : @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN);
        self::assertIsResource($server);

        try {
            $name = stream_socket_get_name($server, false);
            self::assertIsString($name);
            $port = (int) substr(strrchr($name, ':') ?: ':0', 1);
            self::assertGreaterThan(0, $port);

            $probe = new SocketPortProbe();
            $busy = $probe->probe('tcp', $port);
            self::assertFalse($busy->available);
            self::assertSame('loopback', $busy->bindScope);
        } finally {
            fclose($server);
        }

        $free = (new SocketPortProbe())->probe('tcp', $port);
        self::assertTrue($free->available);
    }

    private function fixedRunner(CommandResult $result): CommandRunnerInterface
    {
        return new class($result) implements CommandRunnerInterface {
            public function __construct(private readonly CommandResult $result)
            {
            }

            public function run(array $command): CommandResult
            {
                return $this->result;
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
