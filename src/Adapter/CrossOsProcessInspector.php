<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ProcOpenCommandRunner;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;

/**
 * Cross-OS PID liveness inspector avoiding pcntl, POSIX signals, and wmic.
 */
final class CrossOsProcessInspector implements ProcessInspectorInterface
{
    private readonly CommandRunnerInterface $runner;
    private readonly OsEnvironment $osEnv;

    public function __construct(
        ?CommandRunnerInterface $runner = null,
        ?OsEnvironment $osEnv = null,
    ) {
        $this->runner = $runner ?? new ProcOpenCommandRunner();
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
    }

    public function isPidAlive(int $pid): ?bool
    {
        if ($pid <= 0) {
            return null;
        }

        if ($this->osEnv === OsEnvironment::Windows) {
            return $this->isPidAliveWindows($pid);
        }

        return $this->isPidAlivePosix($pid);
    }

    private function isPidAliveWindows(int $pid): ?bool
    {
        $result = $this->runner->run(['tasklist', '/FI', "PID eq {$pid}", '/FO', 'CSV', '/NH']);
        if ($result->exitCode !== 0 || trim($result->stderr) !== '') {
            return null;
        }

        $trimmed = trim($result->stdout);
        if ($trimmed === '') {
            return null;
        }

        $targetPid = (string) $pid;
        $lines = preg_split('/\r?\n/', $trimmed);
        if (!is_array($lines)) {
            return null;
        }

        // Locale-independent check: never match English "INFO:" text.
        // Parse 5-column CSV rows ("Image Name","PID","Session Name","Session#","Mem Usage").
        foreach ($lines as $line) {
            $row = trim($line);
            if ($row === '') {
                continue;
            }
            $cols = str_getcsv($row, ',', '"', '');
            if (count($cols) === 5 && is_string($cols[1] ?? null) && trim($cols[1]) === $targetPid) {
                return true;
            }
        }

        return false;
    }

    private function isPidAlivePosix(int $pid): ?bool
    {
        if (is_dir('/proc/self')) {
            return is_dir("/proc/{$pid}");
        }

        $result = $this->runner->run(['ps', '-p', (string) $pid, '-o', 'pid=']);
        $trimmed = trim($result->stdout);
        if ($result->exitCode === 0) {
            if ($trimmed === '') {
                return false;
            }

            return preg_match('/^\s*' . $pid . '\s*$/m', $trimmed) === 1 ? true : null;
        }

        // ps exits 1 with empty stdout/stderr when the PID is not found.
        if ($result->exitCode === 1 && $trimmed === '' && trim($result->stderr) === '') {
            return false;
        }

        return null;
    }
}
