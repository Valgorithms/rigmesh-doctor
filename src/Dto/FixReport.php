<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Dto;

use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

final readonly class FixReport
{
    public const string SCHEMA = 'rigmesh.doctor.fix.v1';

    /**
     * @param list<FixResult> $fixes
     * @param array{requested: int, attempted: int, applied: int, verified_fixed: int, skipped: int, failed: int} $summary
     */
    public function __construct(
        public OsEnvironment $osEnv,
        public Provenance $provenance,
        public bool $dryRun,
        public bool $allowElevated,
        public array $fixes,
        public DoctorReport $postReport,
        public array $summary,
        public float $durationMs,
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
            'dry_run' => $this->dryRun,
            'allow_elevated' => $this->allowElevated,
            'healthy' => $this->postReport->healthy,
            'fixes' => array_map(
                static fn (FixResult $fix): array => $fix->toArray(),
                $this->fixes,
            ),
            'post_report' => $this->postReport->toArray(),
            'summary' => $this->summary,
            'duration_ms' => round($this->durationMs, 3),
        ];

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray($payload);
    }
}
