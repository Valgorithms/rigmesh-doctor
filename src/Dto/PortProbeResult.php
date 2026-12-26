<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Dto;

final readonly class PortProbeResult
{
    public function __construct(
        public string $protocol,
        public int $port,
        public bool $available,
        public ?string $error = null,
        public string $bindScope = 'loopback',
    ) {
    }
}
