<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ProcOpenCommandRunner;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Read-only git working tree and submodule check.
 * Uses --no-optional-locks on every git invocation and never runs reset/clean/checkout.
 */
final class GitHygieneCheck implements DiagnosticCheckInterface
{
    private readonly string $repoRoot;
    private readonly CommandRunnerInterface $runner;

    public function __construct(
        string $repoRoot,
        ?CommandRunnerInterface $runner = null,
    ) {
        $this->repoRoot = rtrim($repoRoot, '/\\');
        $this->runner = $runner ?? new ProcOpenCommandRunner();
    }

    public function id(): string
    {
        return 'git_hygiene';
    }

    public function title(): string
    {
        return 'Git Repository Hygiene';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Manual;
    }

    public function diagnose(): CheckResult
    {
        $dotGit = $this->repoRoot . DIRECTORY_SEPARATOR . '.git';
        if (!file_exists($dotGit)) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: 'Not a git checkout; skipped.',
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: ['skipped' => true, 'reason' => 'non_git_checkout'],
                provenance: Provenance::Untested,
            );
        }

        // Combine branch/HEAD and working-tree status into ONE git --no-optional-locks invocation.
        $statusRes = $this->runner->run([
            'git',
            '-C',
            $this->repoRoot,
            '--no-optional-locks',
            'status',
            '--porcelain=v2',
            '--branch',
            '--ignore-submodules=dirty',
        ]);
        if ($statusRes->exitCode !== 0) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Warn,
                summary: 'Unable to inspect git working tree status.',
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                details: ['skipped' => false, 'status_exit_code' => $statusRes->exitCode],
                provenance: Provenance::Untested,
            );
        }

        $branch = 'HEAD';
        $detached = true;
        $dirtyCount = 0;
        if (trim($statusRes->stdout) !== '') {
            $split = preg_split('/\r?\n/', trim($statusRes->stdout));
            if (is_array($split)) {
                foreach ($split as $line) {
                    if ($line === '') {
                        continue;
                    }
                    if (str_starts_with($line, '# branch.head ')) {
                        $headVal = trim(substr($line, strlen('# branch.head ')));
                        $branch = $headVal === '(detached)' ? 'HEAD' : $headVal;
                        $detached = ($headVal === '(detached)' || $headVal === 'HEAD');
                        continue;
                    }
                    if (!str_starts_with($line, '# ')) {
                        $dirtyCount++;
                    }
                }
            }
        }

        $uninitializedSubs = [];
        $driftedSubs = [];
        $submoduleError = null;
        if (is_file($this->repoRoot . DIRECTORY_SEPARATOR . '.gitmodules')) {
            $subRes = $this->runner->run(['git', '-C', $this->repoRoot, '--no-optional-locks', 'submodule', 'status']);
            if ($subRes->exitCode !== 0) {
                $submoduleError = 'Unable to inspect git submodule status.';
            } elseif (trim($subRes->stdout) !== '') {
                $split = preg_split('/\r?\n/', $subRes->stdout);
                if (is_array($split)) {
                    foreach ($split as $line) {
                        if ($line === '') {
                            continue;
                        }
                        $prefix = $line[0];
                        $parts = preg_split('/\s+/', trim(substr($line, 1)));
                        $name = is_array($parts) && isset($parts[1]) ? $parts[1] : 'unknown';
                        if ($prefix === '-') {
                            $uninitializedSubs[] = $name;
                        } elseif ($prefix === '+' || $prefix === 'U') {
                            $driftedSubs[] = $name;
                        }
                    }
                }
            }
        }

        $issues = [];
        $suggested = null;
        if ($dirtyCount > 0) {
            $issues[] = "{$dirtyCount} uncommitted change(s)";
            $suggested = 'git status';
        }
        if ($detached) {
            $issues[] = 'detached HEAD';
            $suggested ??= 'git status';
        }
        if ($submoduleError !== null) {
            $issues[] = 'submodule status check failed';
            $suggested ??= 'git submodule status';
        }
        if ($uninitializedSubs !== []) {
            $issues[] = count($uninitializedSubs) . ' uninitialized submodule(s)';
            $suggested = 'git submodule update --init';
        }
        if ($driftedSubs !== []) {
            $issues[] = count($driftedSubs) . ' drifted submodule(s)';
            $suggested ??= 'git submodule status';
        }

        $details = [
            'skipped' => false,
            'branch' => $branch,
            'detached_head' => $detached,
            'dirty_count' => $dirtyCount,
            'uninitialized_submodules' => $uninitializedSubs,
            'drifted_submodules' => $driftedSubs,
        ];

        if ($issues === []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: "Clean git tree on '{$branch}'.",
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: $details,
                provenance: Provenance::Measured,
            );
        }

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Warn,
            summary: 'Git hygiene warnings: ' . implode(', ', $issues) . '.',
            fixRiskTier: FixRiskTier::Manual,
            fixAvailable: false,
            suggestedCommand: $suggested,
            details: $details,
            provenance: $submoduleError !== null ? Provenance::Untested : Provenance::Measured,
        );
    }

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
    {
        return new FixResult(
            checkId: $this->id(),
            attempted: false,
            applied: false,
            dryRun: $dryRun,
            riskTier: FixRiskTier::Manual,
            message: 'Refused: git reset, clean, and checkout are never executed automatically.',
            provenance: Provenance::Measured,
        );
    }
}
