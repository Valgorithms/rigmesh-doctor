<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Dto;

use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final readonly class FixResult
{
    /**
     * @param list<string> $actions
     */
    public function __construct(
        public string $checkId,
        public bool $attempted,
        public bool $applied,
        public bool $dryRun,
        public FixRiskTier $riskTier,
        public string $message,
        public ?string $suggestedCommand = null,
        public ?CheckSeverity $beforeSeverity = null,
        public ?CheckSeverity $afterSeverity = null,
        public bool $verifiedFixed = false,
        public array $actions = [],
        public float $durationMs = 0.0,
        public Provenance $provenance = Provenance::Measured,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'check_id' => $this->checkId,
            'attempted' => $this->attempted,
            'applied' => $this->applied,
            'dry_run' => $this->dryRun,
            'risk_tier' => $this->riskTier->value,
            'message' => $this->message,
            'suggested_command' => $this->suggestedCommand,
            'before_severity' => $this->beforeSeverity?->value,
            'after_severity' => $this->afterSeverity?->value,
            'verified_fixed' => $this->verifiedFixed,
            'actions' => $this->actions,
            'duration_ms' => round($this->durationMs, 3),
            'provenance' => $this->provenance->value,
        ];
    }
}
