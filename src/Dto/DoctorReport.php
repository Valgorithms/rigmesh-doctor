<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Dto;

use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

final readonly class DoctorReport
{
    public const string SCHEMA = 'rigmesh.doctor.report.v1';

    /**
     * @param list<CheckResult> $checks
     * @param array{total: int, ok: int, warn: int, fail: int, fixable_safe: int, fixable_elevated: int, manual_actions: int} $summary
     * @param array<string, mixed> $toolchains
     */
    public function __construct(
        public OsEnvironment $osEnv,
        public Provenance $provenance,
        public bool $healthy,
        public array $checks,
        public array $summary,
        public float $durationMs,
        public array $toolchains = [],
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $payload = [
            'schema' => self::SCHEMA,
            'provenance' => $this->provenance->value,
            'os_env' => $this->osEnv->value,
            'healthy' => $this->healthy,
            'toolchains' => $this->toolchains,
            'checks' => array_map(
                static fn (CheckResult $check): array => $check->toArray(),
                $this->checks,
            ),
            'summary' => $this->summary,
            'duration_ms' => round($this->durationMs, 3),
        ];

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray($payload);
    }
}
