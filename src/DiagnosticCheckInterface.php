<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor;

use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;

interface DiagnosticCheckInterface
{
    public function id(): string;

    public function title(): string;

    public function fixRiskTier(): FixRiskTier;

    public function diagnose(): CheckResult;

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult;
}
