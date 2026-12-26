<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Doctor\Dto\PortProbeResult;

interface PortProbeInterface
{
    public function probe(string $protocol, int $port): PortProbeResult;
}
