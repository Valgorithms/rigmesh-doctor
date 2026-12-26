<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

interface FirewallInspectorInterface
{
    /**
     * @param list<array{name: string, protocol: string, port: int}> $rules
     * @return array{
     *   supported: bool,
     *   active: ?bool,
     *   provenance: Provenance,
     *   rules: list<array{name: string, protocol: string, port: int, present: ?bool}>,
     *   note: string
     * }
     */
    public function inspect(OsEnvironment $osEnv, array $rules): array;
}
