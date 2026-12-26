<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Valgorithms\Rigmesh\Doctor\Adapter\ProcessInspectorInterface;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Inspects lock and desktop session files and safely removes ONLY confirmed dead-PID locks.
 *
 * Security invariants:
 * - Never follows or deletes symlinks.
 * - Never deletes empty, exclusively locked (FileShare::None), or indeterminate-PID locks.
 * - Extracts ONLY pid and started_at_unix from desktop-session.json (never token/url/raw contents).
 * - Re-verifies !is_link() and dead PID immediately before unlink() (TOCTOU guard).
 */
final class StaleLocksCheck implements DiagnosticCheckInterface
{
    private readonly string $stateDir;
    private readonly string $repoRoot;

    public function __construct(
        string $stateDir,
        string $repoRoot,
        private readonly ProcessInspectorInterface $processInspector,
        private readonly ?int $currentPidOverride = null,
    ) {
        $this->stateDir = rtrim($stateDir, '/\\');
        $this->repoRoot = rtrim($repoRoot, '/\\');
    }

    public function id(): string
    {
        return 'stale_locks';
    }

    public function title(): string
    {
        return 'Stale Locks & Session Files';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Safe;
    }

    public function diagnose(): CheckResult
    {
        $entries = [];
        $hasFail = false;
        $hasWarn = false;
        $hasFixable = false;
        $hasManual = false;

        foreach ($this->candidateTargets() as $target) {
            $inspected = $this->inspectTarget($target);
            if ($inspected === null) {
                continue;
            }
            $entries[] = $inspected;
            if ($inspected['severity'] === CheckSeverity::Fail->value) {
                $hasFail = true;
            } elseif ($inspected['severity'] === CheckSeverity::Warn->value) {
                $hasWarn = true;
            }
            if ($inspected['removable'] === true) {
                $hasFixable = true;
            } elseif ($inspected['severity'] !== CheckSeverity::Ok->value) {
                $hasManual = true;
            }
        }

        if ($entries === []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: 'No lock or session files present.',
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: ['files' => []],
                provenance: Provenance::Measured,
            );
        }

        if (!$hasFail && !$hasWarn) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: sprintf('Checked %d lock/session file(s); all belong to active processes.', count($entries)),
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: ['files' => $entries],
                provenance: Provenance::Measured,
            );
        }

        $severity = $hasFail ? CheckSeverity::Fail : CheckSeverity::Warn;
        $riskTier = $hasFixable ? FixRiskTier::Safe : FixRiskTier::Manual;
        $summaryParts = [];
        if ($hasFixable) {
            $staleCount = count(array_filter($entries, static fn (array $e): bool => $e['removable'] === true));
            $summaryParts[] = "{$staleCount} stale dead-PID file(s) can be removed safely";
        }
        if ($hasManual) {
            $manualCount = count(array_filter(
                $entries,
                static fn (array $e): bool => $e['severity'] !== CheckSeverity::Ok->value && $e['removable'] !== true,
            ));
            $summaryParts[] = "{$manualCount} file(s) require manual review";
        }

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: $severity,
            summary: implode('; ', $summaryParts) . '.',
            fixRiskTier: $riskTier,
            fixAvailable: $hasFixable,
            suggestedCommand: $hasFixable ? 'php bin/rigmesh doctor --fix=stale_locks' : null,
            details: ['files' => $entries],
            provenance: Provenance::Measured,
        );
    }

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
    {
        $actions = [];
        $removed = 0;
        $skipped = 0;
        $failed = 0;
        $currentPid = $this->currentPid();

        foreach ($this->candidateTargets() as $target) {
            $path = $target['path'];
            if (!file_exists($path) && !is_link($path)) {
                continue;
            }
            if (is_link($path)) {
                $skipped++;
                $actions[] = "Refused symlink {$target['label']}.";
                continue;
            }

            $meta = $this->readLockMetadata($target);
            if ($meta['status'] !== 'ok' || $meta['pid'] === null || $meta['pid'] <= 0) {
                $skipped++;
                $actions[] = "Skipped {$target['label']}: {$meta['reason']}";
                continue;
            }

            $pid = $meta['pid'];
            if ($pid === $currentPid) {
                $skipped++;
                continue;
            }

            $alive = $this->processInspector->isPidAlive($pid);
            if ($alive !== false) {
                $skipped++;
                $actions[] = $alive === true
                    ? "Skipped {$target['label']}: PID {$pid} is active."
                    : "Skipped {$target['label']}: PID {$pid} liveness is indeterminate.";
                continue;
            }

            if ($dryRun) {
                $actions[] = "Would remove stale {$target['label']} (dead PID {$pid}).";
                continue;
            }

            // TOCTOU guard: re-check symlink status and PID liveness immediately before unlink().
            if (is_link($path)) {
                $skipped++;
                $actions[] = "Refused symlink {$target['label']} on re-check.";
                continue;
            }
            $recheck = $this->readLockMetadata($target);
            if ($recheck['status'] !== 'ok' || $recheck['pid'] !== $pid) {
                $skipped++;
                $actions[] = "Skipped {$target['label']}: contents changed before unlink.";
                continue;
            }
            if ($this->processInspector->isPidAlive($pid) !== false) {
                $skipped++;
                $actions[] = "Skipped {$target['label']}: PID {$pid} changed state before unlink.";
                continue;
            }

            if (@unlink($path)) {
                $removed++;
                $actions[] = "Removed stale {$target['label']} (dead PID {$pid}).";
            } else {
                $failed++;
                $actions[] = "Failed to remove stale {$target['label']}.";
            }
        }

        if ($dryRun) {
            return new FixResult(
                checkId: $this->id(),
                attempted: true,
                applied: false,
                dryRun: true,
                riskTier: FixRiskTier::Safe,
                message: $actions !== [] ? 'Dry run complete; no files removed.' : 'No removable stale lock files found.',
                actions: $actions,
                provenance: Provenance::Measured,
            );
        }

        return new FixResult(
            checkId: $this->id(),
            attempted: true,
            applied: $removed > 0,
            dryRun: false,
            riskTier: FixRiskTier::Safe,
            message: $removed > 0
                ? "Removed {$removed} stale lock/session file(s)" . ($skipped > 0 ? " ({$skipped} skipped)." : '.')
                : ($failed > 0 ? "Failed to remove {$failed} stale file(s)." : 'No stale lock files were safely removable.'),
            actions: $actions,
            provenance: Provenance::Measured,
        );
    }

    /**
     * @return list<array{label: string, path: string, kind: 'lock'|'session', dead_severity: CheckSeverity}>
     */
    private function candidateTargets(): array
    {
        $targets = [];
        $seen = [];

        $parentDir = dirname($this->stateDir);
        if ($parentDir !== '' && $parentDir !== $this->stateDir && $parentDir !== '.' && $parentDir !== '/') {
            $parentUpdateLock = $parentDir . DIRECTORY_SEPARATOR . 'update.lock';
            $targets[] = [
                'label' => 'parent/update.lock',
                'path' => $parentUpdateLock,
                'kind' => 'lock',
                'dead_severity' => CheckSeverity::Fail,
            ];
            $seen[$this->normKey($parentUpdateLock)] = true;
        }

        $stateUpdateLock = $this->stateDir . DIRECTORY_SEPARATOR . 'update.lock';
        if (!isset($seen[$this->normKey($stateUpdateLock)])) {
            $targets[] = [
                'label' => 'state/update.lock',
                'path' => $stateUpdateLock,
                'kind' => 'lock',
                'dead_severity' => CheckSeverity::Fail,
            ];
        }

        $targets[] = [
            'label' => 'state/desktop-session.json',
            'path' => $this->stateDir . DIRECTORY_SEPARATOR . 'desktop-session.json',
            'kind' => 'session',
            'dead_severity' => CheckSeverity::Warn,
        ];

        $gitIndexLock = $this->resolveGitIndexLockPath();
        if ($gitIndexLock !== null) {
            $targets[] = [
                'label' => '.git/index.lock',
                'path' => $gitIndexLock,
                'kind' => 'lock',
                'dead_severity' => CheckSeverity::Fail,
            ];
        }

        return $targets;
    }

    private function resolveGitIndexLockPath(): ?string
    {
        $dotGit = $this->repoRoot . DIRECTORY_SEPARATOR . '.git';
        if (is_link($dotGit)) {
            return null;
        }

        if (is_dir($dotGit)) {
            return $dotGit . DIRECTORY_SEPARATOR . 'index.lock';
        }

        if (is_file($dotGit) && is_readable($dotGit)) {
            $raw = @file_get_contents($dotGit);
            if (!is_string($raw)) {
                return null;
            }
            if (preg_match('/^gitdir:\s*(.+)$/mi', trim($raw), $m) !== 1) {
                return null;
            }
            $gitDir = trim($m[1]);
            if ($gitDir === '' || str_contains($gitDir, "\0")) {
                return null;
            }
            if (!self::isAbsolutePath($gitDir)) {
                $gitDir = $this->repoRoot . DIRECTORY_SEPARATOR . $gitDir;
            }
            if (is_link($gitDir) || !is_dir($gitDir)) {
                return null;
            }

            // Boundary check: only accept resolved .git directories or .git/(worktrees|modules)/... paths.
            $normGit = rtrim(str_replace('\\', '/', $gitDir), '/');
            if (preg_match('#(?:^|/)\.\.(?:/|$)#', $normGit) === 1) {
                return null;
            }
            $realGit = realpath($gitDir);
            if ($realGit === false) {
                return null;
            }
            $normReal = rtrim(str_replace('\\', '/', $realGit), '/');
            $cmp = PHP_OS_FAMILY === 'Windows' ? strtolower($normReal) : $normReal;
            $isAllowedGitDir = str_ends_with($cmp, '/.git')
                || str_contains($cmp, '/.git/worktrees/')
                || str_contains($cmp, '/.git/modules/');
            if (!$isAllowedGitDir) {
                return null;
            }

            return rtrim($realGit, '/\\') . DIRECTORY_SEPARATOR . 'index.lock';
        }

        return null;
    }

    /**
     * @param array{label: string, path: string, kind: 'lock'|'session', dead_severity: CheckSeverity} $target
     * @return array<string, mixed>|null
     */
    private function inspectTarget(array $target): ?array
    {
        $path = $target['path'];
        if (is_link($path)) {
            return [
                'label' => $target['label'],
                'state' => 'symlink_refused',
                'severity' => CheckSeverity::Warn->value,
                'removable' => false,
                'pid' => null,
                'started_at_unix' => null,
                'reason' => 'Symlink lock/session file refused.',
            ];
        }

        if (!file_exists($path)) {
            return null;
        }

        $meta = $this->readLockMetadata($target);
        if ($meta['status'] !== 'ok' || $meta['pid'] === null || $meta['pid'] <= 0) {
            return [
                'label' => $target['label'],
                'state' => $meta['status'],
                'severity' => CheckSeverity::Warn->value,
                'removable' => false,
                'pid' => null,
                'started_at_unix' => $meta['started_at_unix'],
                'reason' => $meta['reason'],
            ];
        }

        $pid = $meta['pid'];
        if ($pid === $this->currentPid()) {
            return [
                'label' => $target['label'],
                'state' => 'active_self',
                'severity' => CheckSeverity::Ok->value,
                'removable' => false,
                'pid' => $pid,
                'started_at_unix' => $meta['started_at_unix'],
                'reason' => 'Owned by the current process.',
            ];
        }

        $alive = $this->processInspector->isPidAlive($pid);
        if ($alive === true) {
            return [
                'label' => $target['label'],
                'state' => 'active',
                'severity' => CheckSeverity::Ok->value,
                'removable' => false,
                'pid' => $pid,
                'started_at_unix' => $meta['started_at_unix'],
                'reason' => "PID {$pid} is running.",
            ];
        }

        if ($alive === false) {
            return [
                'label' => $target['label'],
                'state' => 'stale_dead_pid',
                'severity' => $target['dead_severity']->value,
                'removable' => true,
                'pid' => $pid,
                'started_at_unix' => $meta['started_at_unix'],
                'reason' => "Confirmed dead PID {$pid}.",
            ];
        }

        return [
            'label' => $target['label'],
            'state' => 'pid_indeterminate',
            'severity' => CheckSeverity::Warn->value,
            'removable' => false,
            'pid' => $pid,
            'started_at_unix' => $meta['started_at_unix'],
            'reason' => "Unable to determine whether PID {$pid} is alive; refusing deletion.",
        ];
    }

    /**
     * Reads only safe PID/timestamp metadata. Never returns bearer tokens, URLs, or raw contents.
     *
     * @param array{label: string, path: string, kind: 'lock'|'session', dead_severity: CheckSeverity} $target
     * @return array{status: string, pid: ?int, started_at_unix: ?int, reason: string}
     */
    private function readLockMetadata(array $target): array
    {
        $path = $target['path'];
        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return [
                'status' => 'locked_or_unreadable',
                'pid' => null,
                'started_at_unix' => null,
                'reason' => 'File is unreadable or held exclusively by another process.',
            ];
        }

        $raw = @stream_get_contents($fh, 16_384);
        fclose($fh);

        if (!is_string($raw)) {
            return [
                'status' => 'unreadable',
                'pid' => null,
                'started_at_unix' => null,
                'reason' => 'Failed to read lock file contents.',
            ];
        }

        $trimmed = trim($raw);
        if ($trimmed === '') {
            return [
                'status' => 'missing_pid',
                'pid' => null,
                'started_at_unix' => null,
                'reason' => 'Empty lock file with no recorded PID; refusing automatic deletion.',
            ];
        }

        if ($target['kind'] === 'session') {
            $decoded = json_decode($trimmed, true);
            if (!is_array($decoded)) {
                return [
                    'status' => 'invalid_session_json',
                    'pid' => null,
                    'started_at_unix' => null,
                    'reason' => 'Session file is not valid JSON; refusing automatic deletion.',
                ];
            }
            $rawPid = $decoded['pid'] ?? null;
            $pid = is_int($rawPid) && $rawPid > 0
                ? $rawPid
                : (is_string($rawPid) && ctype_digit($rawPid) && (int) $rawPid > 0 ? (int) $rawPid : null);
            $startedAt = is_int($decoded['started_at_unix'] ?? null) ? $decoded['started_at_unix'] : null;
            if ($pid === null) {
                return [
                    'status' => 'missing_pid',
                    'pid' => null,
                    'started_at_unix' => $startedAt,
                    'reason' => 'Session file has no valid positive PID; refusing automatic deletion.',
                ];
            }

            return [
                'status' => 'ok',
                'pid' => $pid,
                'started_at_unix' => $startedAt,
                'reason' => 'ok',
            ];
        }

        // Plain lock file: accept pure integer PID or JSON object with positive integer "pid".
        if (ctype_digit($trimmed) && (int) $trimmed > 0) {
            return [
                'status' => 'ok',
                'pid' => (int) $trimmed,
                'started_at_unix' => null,
                'reason' => 'ok',
            ];
        }

        if (str_starts_with($trimmed, '{')) {
            $decoded = json_decode($trimmed, true);
            if (is_array($decoded)) {
                $rawPid = $decoded['pid'] ?? null;
                $pid = is_int($rawPid) && $rawPid > 0
                    ? $rawPid
                    : (is_string($rawPid) && ctype_digit($rawPid) && (int) $rawPid > 0 ? (int) $rawPid : null);
                if ($pid !== null) {
                    $startedAt = is_int($decoded['started_at_unix'] ?? null) ? $decoded['started_at_unix'] : null;

                    return [
                        'status' => 'ok',
                        'pid' => $pid,
                        'started_at_unix' => $startedAt,
                        'reason' => 'ok',
                    ];
                }
            }
        }

        return [
            'status' => 'missing_pid',
            'pid' => null,
            'started_at_unix' => null,
            'reason' => 'Lock file does not record a valid PID; refusing automatic deletion.',
        ];
    }

    private function currentPid(): int
    {
        return $this->currentPidOverride ?? (int) getmypid();
    }

    private function normKey(string $path): string
    {
        $norm = rtrim(str_replace('\\', '/', $path), '/');

        return PHP_OS_FAMILY === 'Windows' ? strtolower($norm) : $norm;
    }

    private static function isAbsolutePath(string $path): bool
    {
        if (str_starts_with($path, '/') || str_starts_with($path, '\\')) {
            return true;
        }

        return preg_match('/^[A-Za-z]:[\/\\\\]/', $path) === 1;
    }
}
