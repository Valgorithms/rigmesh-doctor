<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\EnvDoctor;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class ToolchainsCheck implements DiagnosticCheckInterface
{
    /** @var list<string> */
    private const array OPTIONAL_PROVIDERS = ['python'];

    public function __construct(
        private readonly EnvDoctor $envDoctor,
    ) {
    }

    public function id(): string
    {
        return 'toolchains';
    }

    public function title(): string
    {
        return 'Runtime Toolchains';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Manual;
    }

    public function diagnose(): CheckResult
    {
        $report = $this->envDoctor->run();
        $provenance = Provenance::tryFrom((string) ($report['provenance'] ?? 'measured')) ?? Provenance::Measured;
        $toolchains = is_array($report['toolchains'] ?? null) ? $report['toolchains'] : [];

        $failedRequired = [];
        $failedOptional = [];
        foreach ($toolchains as $name => $info) {
            if (!is_string($name) || !is_array($info)) {
                continue;
            }
            if (($info['healthy'] ?? false) === true) {
                continue;
            }
            if (in_array(strtolower($name), self::OPTIONAL_PROVIDERS, true)) {
                $failedOptional[] = $name;
            } else {
                $failedRequired[] = $name;
            }
        }

        if ($failedRequired !== []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Fail,
                summary: 'Unhealthy required toolchains: ' . implode(', ', $failedRequired) . '.',
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                suggestedCommand: 'composer --version && php -v',
                details: [
                    'toolchains' => $toolchains,
                    'failed_required' => $failedRequired,
                    'failed_optional' => $failedOptional,
                ],
                provenance: $provenance,
            );
        }

        if ($failedOptional !== []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Warn,
                summary: 'Optional toolchains unavailable or outdated: ' . implode(', ', $failedOptional) . '.',
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                suggestedCommand: null,
                details: [
                    'toolchains' => $toolchains,
                    'failed_required' => [],
                    'failed_optional' => $failedOptional,
                ],
                provenance: $provenance,
            );
        }

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Ok,
            summary: 'All configured toolchains are healthy.',
            fixRiskTier: FixRiskTier::None,
            fixAvailable: false,
            details: [
                'toolchains' => $toolchains,
                'failed_required' => [],
                'failed_optional' => [],
            ],
            provenance: $provenance,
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
            message: 'Toolchain installation and upgrades require manual action.',
        );
    }
}
