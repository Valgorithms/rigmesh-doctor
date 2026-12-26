<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Dto;

use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final readonly class CheckResult
{
    /**
     * @param array<string, mixed> $details
     */
    public function __construct(
        public string $id,
        public string $title,
        public CheckSeverity $severity,
        public string $summary,
        public FixRiskTier $fixRiskTier = FixRiskTier::None,
        public bool $fixAvailable = false,
        public ?string $suggestedCommand = null,
        public array $details = [],
        public float $durationMs = 0.0,
        public Provenance $provenance = Provenance::Measured,
    ) {
    }

    public function withDurationMs(float $durationMs): self
    {
        return new self(
            id: $this->id,
            title: $this->title,
            severity: $this->severity,
            summary: $this->summary,
            fixRiskTier: $this->fixRiskTier,
            fixAvailable: $this->fixAvailable,
            suggestedCommand: $this->suggestedCommand,
            details: $this->details,
            durationMs: $durationMs,
            provenance: $this->provenance,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'title' => $this->title,
            'severity' => $this->severity->value,
            'summary' => $this->summary,
            'fix_risk_tier' => $this->fixRiskTier->value,
            'fix_available' => $this->fixAvailable,
            'suggested_command' => $this->suggestedCommand,
            'details' => $this->details,
            'duration_ms' => round($this->durationMs, 3),
            'provenance' => $this->provenance->value,
        ];
    }
}
