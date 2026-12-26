<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\DoctorRunner;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\DoctorReport;
use Valgorithms\Rigmesh\Doctor\Dto\FixReport;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class DoctorRunnerTest extends TestCase
{
    public function testDiagnosePreservesLegacyKeysAndHealthySemantics(): void
    {
        $toolchainsCheck = $this->makeCheck(
            id: 'toolchains',
            title: 'Toolchains',
            tier: FixRiskTier::Manual,
            diagnoseFn: static fn (): CheckResult => new CheckResult(
                id: 'toolchains',
                title: 'Toolchains',
                severity: CheckSeverity::Ok,
                summary: 'ok',
                details: ['toolchains' => ['php' => ['healthy' => true]]],
            ),
        );
        $warnCheck = $this->makeCheck(
            id: 'optional_warn',
            title: 'Optional Warn',
            tier: FixRiskTier::Manual,
            diagnoseFn: static fn (): CheckResult => new CheckResult(
                id: 'optional_warn',
                title: 'Optional Warn',
                severity: CheckSeverity::Warn,
                summary: 'minor warning',
                fixRiskTier: FixRiskTier::Manual,
                suggestedCommand: 'echo manual',
            ),
        );

        $runner = new DoctorRunner([$toolchainsCheck, $warnCheck], OsEnvironment::Windows, Provenance::Measured);
        $report = $runner->diagnose();
        $arr = $report->toArray();

        self::assertSame(DoctorReport::SCHEMA, $arr['schema']);
        self::assertSame('measured', $arr['provenance']);
        self::assertSame('windows', $arr['os_env']);
        self::assertTrue($arr['healthy']); // Warn does NOT flip healthy to false
        self::assertSame(['php' => ['healthy' => true]], $arr['toolchains']);
        self::assertSame(2, $arr['summary']['total']);
        self::assertSame(1, $arr['summary']['ok']);
        self::assertSame(1, $arr['summary']['warn']);
        self::assertSame(0, $arr['summary']['fail']);
        self::assertSame(1, $arr['summary']['manual_actions']);
        self::assertSame(['toolchains', 'optional_warn'], $runner->checkIds());
    }

    public function testUnknownCheckIdFailsClosed(): void
    {
        $runner = new DoctorRunner([
            $this->makeCheck('toolchains', 'Toolchains', FixRiskTier::Manual, static fn (): CheckResult => new CheckResult(
                'toolchains',
                'Toolchains',
                CheckSeverity::Ok,
                'ok',
            )),
        ], OsEnvironment::LinuxNative);

        $this->expectException(InvalidArgumentException::class);
        $runner->diagnose(['nonexistent']);
    }

    public function testCheckExceptionIsContainedAndSanitized(): void
    {
        $crashing = $this->makeCheck(
            id: 'boom',
            title: 'Boom',
            tier: FixRiskTier::Safe,
            diagnoseFn: static function (): CheckResult {
                throw new RuntimeException('Failed talking to 192.168.1.42 in C:\\Users\\Alice\\secret');
            },
        );
        $healthy = $this->makeCheck(
            id: 'after',
            title: 'After',
            tier: FixRiskTier::None,
            diagnoseFn: static fn (): CheckResult => new CheckResult('after', 'After', CheckSeverity::Ok, 'still ran'),
        );

        $runner = new DoctorRunner([$crashing, $healthy], OsEnvironment::Windows);
        $arr = $runner->diagnose()->toArray();

        self::assertFalse($arr['healthy']);
        self::assertSame(1, $arr['summary']['fail']);
        self::assertSame(1, $arr['summary']['ok']);
        self::assertStringNotContainsString('192.168.1.42', $arr['checks'][0]['summary']);
        self::assertStringContainsString('[REDACTED_IP]', $arr['checks'][0]['summary']);
        self::assertStringNotContainsString('Alice', $arr['checks'][0]['summary']);
        self::assertStringContainsString('[REDACTED_USER]', $arr['checks'][0]['summary']);
    }

    public function testFixSkipsElevatedWithoutAllowElevatedAndNeverMutatesInDryRun(): void
    {
        $elevatedCalls = 0;
        $elevated = $this->makeCheck(
            id: 'fw',
            title: 'Firewall',
            tier: FixRiskTier::Elevated,
            diagnoseFn: static fn (): CheckResult => new CheckResult(
                'fw',
                'Firewall',
                CheckSeverity::Warn,
                'missing rule',
                FixRiskTier::Elevated,
                true,
                'sudo ufw allow 45120/tcp',
            ),
            fixFn: static function () use (&$elevatedCalls): FixResult {
                $elevatedCalls++;

                return new FixResult('fw', true, true, false, FixRiskTier::Elevated, 'applied');
            },
        );

        $safeState = true;
        $safeCalls = 0;
        $safe = $this->makeCheck(
            id: 'safe_fix',
            title: 'Safe Fix',
            tier: FixRiskTier::Safe,
            diagnoseFn: static function () use (&$safeState): CheckResult {
                return new CheckResult(
                    'safe_fix',
                    'Safe Fix',
                    $safeState ? CheckSeverity::Fail : CheckSeverity::Ok,
                    $safeState ? 'broken' : 'fixed',
                    $safeState ? FixRiskTier::Safe : FixRiskTier::None,
                    $safeState,
                );
            },
            fixFn: static function (bool $dryRun) use (&$safeState, &$safeCalls): FixResult {
                $safeCalls++;
                if ($dryRun) {
                    return new FixResult('safe_fix', true, false, true, FixRiskTier::Safe, 'would fix');
                }
                $safeState = false;

                return new FixResult('safe_fix', true, true, false, FixRiskTier::Safe, 'fixed');
            },
        );

        $runner = new DoctorRunner([$elevated, $safe], OsEnvironment::LinuxNative);

        // Dry run: safe fix called with dryRun=true, state unchanged, elevated NEVER called.
        $dry = $runner->fix(null, dryRun: true, allowElevated: false);
        self::assertSame(0, $elevatedCalls);
        self::assertSame(1, $safeCalls);
        self::assertTrue($safeState);
        self::assertFalse($dry->postReport->healthy);
        self::assertSame(0, $dry->summary['applied']);
        self::assertSame(0, $dry->summary['verified_fixed']);
        self::assertSame(1, $dry->summary['skipped']);
        self::assertSame(0, $dry->summary['failed']); // dry-run is never counted as failed

        // Real run without allowElevated: safe fix applied & verified, elevated still skipped.
        $real = $runner->fix(null, dryRun: false, allowElevated: false);
        $realArr = $real->toArray();
        self::assertSame(FixReport::SCHEMA, $realArr['schema']);
        self::assertSame(0, $elevatedCalls);
        self::assertTrue($real->postReport->healthy);
        self::assertSame(1, $real->summary['applied']);
        self::assertSame(1, $real->summary['verified_fixed']);
        self::assertSame(1, $real->summary['skipped']);
        self::assertSame(0, $real->summary['failed']);
    }

    public function testFixCountsFailedSeparatelyFromVerifiedFixed(): void
    {
        $diagnoseCalls = 0;
        $appliedButStillWarn = $this->makeCheck(
            id: 'partial',
            title: 'Partial',
            tier: FixRiskTier::Safe,
            diagnoseFn: static function () use (&$diagnoseCalls): CheckResult {
                $diagnoseCalls++;

                return new CheckResult('partial', 'Partial', CheckSeverity::Warn, 'still warn', FixRiskTier::Safe, true);
            },
            fixFn: static fn (): FixResult => new FixResult('partial', true, true, false, FixRiskTier::Safe, 'ran'),
        );
        $throwsOnFix = $this->makeCheck(
            id: 'thrower',
            title: 'Thrower',
            tier: FixRiskTier::Safe,
            diagnoseFn: static fn (): CheckResult => new CheckResult('thrower', 'Thrower', CheckSeverity::Fail, 'bad', FixRiskTier::Safe, true),
            fixFn: static function (): FixResult {
                throw new RuntimeException('disk error');
            },
        );
        $untouched = $this->makeCheck(
            id: 'untouched',
            title: 'Untouched',
            tier: FixRiskTier::Manual,
            diagnoseFn: static function () use (&$untouchedCount): CheckResult {
                $untouchedCount++;

                return new CheckResult('untouched', 'Untouched', CheckSeverity::Warn, 'manual', FixRiskTier::Manual, false);
            },
        );
        $untouchedCount = 0;

        $runner = new DoctorRunner([$appliedButStillWarn, $throwsOnFix, $untouched], OsEnvironment::LinuxNative);
        $report = $runner->fix();

        self::assertSame(2, $report->summary['attempted']);
        self::assertSame(1, $report->summary['applied']);
        self::assertSame(0, $report->summary['verified_fixed']);
        self::assertSame(1, $report->summary['failed']);
        self::assertSame(1, $report->summary['skipped']);
        // Only the applied check is re-diagnosed post-fix.
        self::assertSame(2, $diagnoseCalls);
        self::assertSame(1, $untouchedCount);
    }

    public function testPrivacySanitizerRedactsSecretsInReport(): void
    {
        $check = $this->makeCheck(
            id: 'leak',
            title: 'Leak',
            tier: FixRiskTier::None,
            diagnoseFn: static fn (): CheckResult => new CheckResult(
                id: 'leak',
                title: 'Leak',
                severity: CheckSeverity::Ok,
                summary: 'checked 10.0.0.5',
                details: [
                    'secret_token' => 'top-secret-value',
                    'hostname' => 'my-desktop-pc',
                    'bind_scope' => 'loopback',
                ],
            ),
        );

        $arr = (new DoctorRunner([$check], OsEnvironment::Windows))->diagnose()->toArray();
        self::assertSame('[REDACTED]', $arr['checks'][0]['details']['secret_token']);
        self::assertSame('[REDACTED]', $arr['checks'][0]['details']['hostname']);
        self::assertSame('loopback', $arr['checks'][0]['details']['bind_scope']);
        self::assertSame('checked [REDACTED_IP]', $arr['checks'][0]['summary']);
    }

    /**
     * @param callable(): CheckResult $diagnoseFn
     * @param (callable(bool, bool): FixResult)|null $fixFn
     */
    private function makeCheck(
        string $id,
        string $title,
        FixRiskTier $tier,
        callable $diagnoseFn,
        ?callable $fixFn = null,
    ): DiagnosticCheckInterface {
        return new class($id, $title, $tier, $diagnoseFn, $fixFn) implements DiagnosticCheckInterface {
            /**
             * @param callable(): CheckResult $diagnoseFn
             * @param (callable(bool, bool): FixResult)|null $fixFn
             */
            public function __construct(
                private readonly string $id,
                private readonly string $title,
                private readonly FixRiskTier $tier,
                private readonly mixed $diagnoseFn,
                private readonly mixed $fixFn,
            ) {
            }

            public function id(): string
            {
                return $this->id;
            }

            public function title(): string
            {
                return $this->title;
            }

            public function fixRiskTier(): FixRiskTier
            {
                return $this->tier;
            }

            public function diagnose(): CheckResult
            {
                return ($this->diagnoseFn)();
            }

            public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
            {
                if ($this->fixFn !== null) {
                    return ($this->fixFn)($dryRun, $allowElevated);
                }

                return new FixResult($this->id, false, false, $dryRun, $this->tier, 'manual');
            }
        };
    }
}
