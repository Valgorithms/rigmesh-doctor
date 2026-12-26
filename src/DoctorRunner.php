<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor;

use InvalidArgumentException;
use Throwable;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\DoctorReport;
use Valgorithms\Rigmesh\Doctor\Dto\FixReport;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

final class DoctorRunner
{
    /** @var array<string, DiagnosticCheckInterface> */
    private array $checksById = [];

    /** @var list<string> */
    private array $orderedIds = [];

    private readonly OsEnvironment $osEnv;

    /**
     * @param list<DiagnosticCheckInterface> $checks
     */
    public function __construct(
        array $checks,
        ?OsEnvironment $osEnv = null,
        private readonly Provenance $provenance = Provenance::Measured,
    ) {
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
        foreach ($checks as $check) {
            $id = $check->id();
            if ($id === '' || isset($this->checksById[$id])) {
                throw new InvalidArgumentException("Invalid or duplicate diagnostic check id: {$id}");
            }
            $this->checksById[$id] = $check;
            $this->orderedIds[] = $id;
        }
    }

    /**
     * @return list<string>
     */
    public function checkIds(): array
    {
        return $this->orderedIds;
    }

    /**
     * @param list<string>|null $onlyIds
     */
    public function diagnose(?array $onlyIds = null): DoctorReport
    {
        $selectedIds = $this->resolveSelectedIds($onlyIds);
        $started = hrtime(true);
        $results = [];

        foreach ($selectedIds as $id) {
            $results[] = $this->runSingleDiagnose($this->checksById[$id]);
        }

        $totalMs = (hrtime(true) - $started) / 1_000_000;

        return $this->buildDoctorReport($results, $totalMs);
    }

    /**
     * @param list<string>|null $checkIds
     */
    public function fix(?array $checkIds = null, bool $dryRun = false, bool $allowElevated = false): FixReport
    {
        $selectedIds = $this->resolveSelectedIds($checkIds);
        $started = hrtime(true);

        $preReport = $this->diagnose($selectedIds);
        $preById = [];
        foreach ($preReport->checks as $checkResult) {
            $preById[$checkResult->id] = $checkResult;
        }

        $rawFixes = [];
        $appliedIds = [];

        foreach ($selectedIds as $id) {
            $check = $this->checksById[$id];
            $before = $preById[$id];
            $effectiveTier = $before->fixRiskTier !== FixRiskTier::None
                ? $before->fixRiskTier
                : $check->fixRiskTier();

            if ($before->severity === CheckSeverity::Ok) {
                $rawFixes[$id] = new FixResult(
                    checkId: $id,
                    attempted: false,
                    applied: false,
                    dryRun: $dryRun,
                    riskTier: $effectiveTier,
                    message: 'Check is already ok; no repair needed.',
                    suggestedCommand: $before->suggestedCommand,
                    beforeSeverity: $before->severity,
                    afterSeverity: $before->severity,
                    verifiedFixed: false,
                    actions: [],
                    durationMs: 0.0,
                    provenance: $before->provenance,
                );
                continue;
            }

            if (
                $effectiveTier === FixRiskTier::None
                || $effectiveTier === FixRiskTier::Manual
                || !$before->fixAvailable
            ) {
                $rawFixes[$id] = new FixResult(
                    checkId: $id,
                    attempted: false,
                    applied: false,
                    dryRun: $dryRun,
                    riskTier: $effectiveTier,
                    message: 'Skipped: requires manual action.',
                    suggestedCommand: $before->suggestedCommand,
                    beforeSeverity: $before->severity,
                    afterSeverity: $before->severity,
                    verifiedFixed: false,
                    actions: [],
                    durationMs: 0.0,
                    provenance: $before->provenance,
                );
                continue;
            }

            if ($effectiveTier === FixRiskTier::Elevated && !$allowElevated) {
                $rawFixes[$id] = new FixResult(
                    checkId: $id,
                    attempted: false,
                    applied: false,
                    dryRun: $dryRun,
                    riskTier: $effectiveTier,
                    message: 'Skipped: elevated repair requires --allow-elevated or manual command execution.',
                    suggestedCommand: $before->suggestedCommand,
                    beforeSeverity: $before->severity,
                    afterSeverity: $before->severity,
                    verifiedFixed: false,
                    actions: [],
                    durationMs: 0.0,
                    provenance: $before->provenance,
                );
                continue;
            }

            $fixStarted = hrtime(true);
            try {
                $result = $check->fix($dryRun, $allowElevated);
                $fixMs = (hrtime(true) - $fixStarted) / 1_000_000;
                $fixResult = new FixResult(
                    checkId: $id,
                    attempted: $result->attempted,
                    applied: $result->applied,
                    dryRun: $result->dryRun,
                    riskTier: $result->riskTier,
                    message: PrivacySanitizer::sanitizeString($result->message),
                    suggestedCommand: $result->suggestedCommand ?? $before->suggestedCommand,
                    beforeSeverity: $before->severity,
                    afterSeverity: $dryRun ? $before->severity : null,
                    verifiedFixed: false,
                    actions: array_map(
                        static fn (string $a): string => PrivacySanitizer::sanitizeString($a),
                        $result->actions,
                    ),
                    durationMs: $fixMs,
                    provenance: $result->provenance,
                );
            } catch (Throwable $e) {
                $fixMs = (hrtime(true) - $fixStarted) / 1_000_000;
                $fixResult = new FixResult(
                    checkId: $id,
                    attempted: true,
                    applied: false,
                    dryRun: $dryRun,
                    riskTier: $effectiveTier,
                    message: 'Repair failed: ' . PrivacySanitizer::sanitizeString($e->getMessage()),
                    suggestedCommand: $before->suggestedCommand,
                    beforeSeverity: $before->severity,
                    afterSeverity: $before->severity,
                    verifiedFixed: false,
                    actions: [],
                    durationMs: $fixMs,
                    provenance: $this->provenance,
                );
            }

            $rawFixes[$id] = $fixResult;
            if (!$dryRun && $fixResult->applied) {
                $appliedIds[$id] = true;
            }
        }

        if ($dryRun || $appliedIds === []) {
            $postReport = $preReport;
            $postById = $preById;
        } else {
            $postChecks = [];
            $postById = [];
            foreach ($selectedIds as $id) {
                if (isset($appliedIds[$id])) {
                    $updated = $this->runSingleDiagnose($this->checksById[$id]);
                    $postChecks[] = $updated;
                    $postById[$id] = $updated;
                } else {
                    $postChecks[] = $preById[$id];
                    $postById[$id] = $preById[$id];
                }
            }
            $postReport = $this->buildDoctorReport($postChecks, (hrtime(true) - $started) / 1_000_000);
        }

        $fixes = [];
        $attemptedCount = 0;
        $appliedCount = 0;
        $verifiedCount = 0;
        $skippedCount = 0;
        $failedCount = 0;

        foreach ($selectedIds as $id) {
            $raw = $rawFixes[$id];
            $afterSeverity = $dryRun ? $preById[$id]->severity : $postById[$id]->severity;
            $verified = !$dryRun && $raw->applied && $afterSeverity === CheckSeverity::Ok;

            $final = new FixResult(
                checkId: $raw->checkId,
                attempted: $raw->attempted,
                applied: $raw->applied,
                dryRun: $raw->dryRun,
                riskTier: $raw->riskTier,
                message: $raw->message,
                suggestedCommand: $raw->suggestedCommand,
                beforeSeverity: $raw->beforeSeverity,
                afterSeverity: $afterSeverity,
                verifiedFixed: $verified,
                actions: $raw->actions,
                durationMs: $raw->durationMs,
                provenance: $raw->provenance,
            );
            $fixes[] = $final;

            if ($final->attempted) {
                $attemptedCount++;
            } else {
                $skippedCount++;
            }
            if ($final->applied) {
                $appliedCount++;
            }
            if ($final->verifiedFixed) {
                $verifiedCount++;
            }
            // Per spec #5.7: failed = !dryRun && attempted && !applied (distinct from verified_fixed).
            if (!$dryRun && $final->attempted && !$final->applied) {
                $failedCount++;
            }
        }

        $totalMs = (hrtime(true) - $started) / 1_000_000;

        return new FixReport(
            osEnv: $this->osEnv,
            provenance: $this->provenance,
            dryRun: $dryRun,
            allowElevated: $allowElevated,
            fixes: $fixes,
            postReport: $postReport,
            summary: [
                'requested' => count($selectedIds),
                'attempted' => $attemptedCount,
                'applied' => $appliedCount,
                'verified_fixed' => $verifiedCount,
                'skipped' => $skippedCount,
                'failed' => $failedCount,
            ],
            durationMs: $totalMs,
        );
    }

    /**
     * @param list<string>|null $onlyIds
     * @return list<string>
     */
    private function resolveSelectedIds(?array $onlyIds): array
    {
        if ($onlyIds === null) {
            return $this->orderedIds;
        }

        $selected = [];
        $seen = [];
        foreach ($onlyIds as $rawId) {
            $id = trim($rawId);
            if ($id === '' || !isset($this->checksById[$id])) {
                throw new InvalidArgumentException("Unknown diagnostic check id: {$id}");
            }
            if (!isset($seen[$id])) {
                $seen[$id] = true;
                $selected[] = $id;
            }
        }

        return $selected;
    }

    private function runSingleDiagnose(DiagnosticCheckInterface $check): CheckResult
    {
        $started = hrtime(true);
        try {
            $result = $check->diagnose();
            $ms = (hrtime(true) - $started) / 1_000_000;

            return $result->withDurationMs($ms);
        } catch (Throwable $e) {
            $ms = (hrtime(true) - $started) / 1_000_000;

            return new CheckResult(
                id: $check->id(),
                title: $check->title(),
                severity: CheckSeverity::Fail,
                summary: 'Check crashed: ' . PrivacySanitizer::sanitizeString($e->getMessage()),
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                suggestedCommand: null,
                details: ['exception_class' => $e::class],
                durationMs: $ms,
                provenance: $this->provenance,
            );
        }
    }

    /**
     * @param list<CheckResult> $results
     */
    private function buildDoctorReport(array $results, float $totalMs): DoctorReport
    {
        $ok = 0;
        $warn = 0;
        $fail = 0;
        $fixableSafe = 0;
        $fixableElevated = 0;
        $manualActions = 0;
        $toolchains = [];

        foreach ($results as $result) {
            match ($result->severity) {
                CheckSeverity::Ok => $ok++,
                CheckSeverity::Warn => $warn++,
                CheckSeverity::Fail => $fail++,
            };

            if ($result->severity !== CheckSeverity::Ok) {
                if ($result->fixAvailable && $result->fixRiskTier === FixRiskTier::Safe) {
                    $fixableSafe++;
                } elseif ($result->fixAvailable && $result->fixRiskTier === FixRiskTier::Elevated) {
                    $fixableElevated++;
                } elseif ($result->fixRiskTier === FixRiskTier::Manual || $result->suggestedCommand !== null) {
                    $manualActions++;
                }
            }

            if ($result->id === 'toolchains' && isset($result->details['toolchains']) && is_array($result->details['toolchains'])) {
                /** @var array<string, mixed> $toolchains */
                $toolchains = $result->details['toolchains'];
            }
        }

        return new DoctorReport(
            osEnv: $this->osEnv,
            provenance: $this->provenance,
            healthy: $fail === 0,
            checks: $results,
            summary: [
                'total' => count($results),
                'ok' => $ok,
                'warn' => $warn,
                'fail' => $fail,
                'fixable_safe' => $fixableSafe,
                'fixable_elevated' => $fixableElevated,
                'manual_actions' => $manualActions,
            ],
            durationMs: $totalMs,
            toolchains: $toolchains,
        );
    }
}
