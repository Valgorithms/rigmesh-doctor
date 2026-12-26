<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

interface ProcessInspectorInterface
{
    /**
     * Returns true if PID is confirmed alive, false if confirmed dead, or null if indeterminate/ambiguous.
     */
    public function isPidAlive(int $pid): ?bool;
}
