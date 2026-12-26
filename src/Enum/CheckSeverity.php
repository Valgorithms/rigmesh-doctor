<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Enum;

enum CheckSeverity: string
{
    case Ok = 'ok';
    case Warn = 'warn';
    case Fail = 'fail';

    public function rank(): int
    {
        return match ($this) {
            self::Ok => 0,
            self::Warn => 1,
            self::Fail => 2,
        };
    }
}
