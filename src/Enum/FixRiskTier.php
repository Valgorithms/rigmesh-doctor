<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Enum;

enum FixRiskTier: string
{
    case None = 'none';
    case Safe = 'safe';
    case Elevated = 'elevated';
    case Manual = 'manual';
}
