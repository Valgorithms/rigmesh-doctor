<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Closure;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class NativeBinariesCheck implements DiagnosticCheckInterface
{
    /** @var list<string> */
    public const array DEFAULT_BINARY_IDS = [
        'rigmesh_stream_host',
        'rigmesh_hid_bridge',
        'rigmesh_audio_engine',
        'rigmesh_tun_bridge',
    ];

    private readonly string $repoRoot;
    private readonly OsEnvironment $osEnv;

    /** @var Closure(bool, list<string>): array{applied?: bool, actions?: list<string>, message?: string}|null */
    private readonly ?Closure $syncCallback;

    /**
     * @param list<string>|null $binaryIds
     * @param (callable(bool, list<string>): array{applied?: bool, actions?: list<string>, message?: string})|null $syncCallback
     */
    public function __construct(
        string $repoRoot,
        ?OsEnvironment $osEnv = null,
        private readonly ?array $binaryIds = null,
        ?callable $syncCallback = null,
        private readonly ?string $binDirOverride = null,
    ) {
        $this->repoRoot = rtrim($repoRoot, '/\\');
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
        $this->syncCallback = $syncCallback !== null ? Closure::fromCallable($syncCallback) : null;
    }

    public function id(): string
    {
        return 'native_binaries';
    }

    public function title(): string
    {
        return 'Native Helper Binaries';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return $this->syncCallback !== null ? FixRiskTier::Safe : FixRiskTier::Manual;
    }

    public function diagnose(): CheckResult
    {
        $ids = $this->binaryIds ?? self::DEFAULT_BINARY_IDS;
        $binDir = $this->resolveBinDir();
        $ext = $this->osEnv === OsEnvironment::Windows ? '.exe' : '';

        $statuses = [];
        $missing = [];
        $notExecutable = [];

        foreach ($ids as $binId) {
            $path = $binDir . DIRECTORY_SEPARATOR . $binId . $ext;
            $versionFile = $path . '.version';
            $present = is_file($path) && !is_link($path);
            $executable = $present && ($this->osEnv === OsEnvironment::Windows || is_executable($path));
            $version = null;
            if ($present && is_file($versionFile) && !is_link($versionFile)) {
                $rawVer = @file_get_contents($versionFile);
                if (is_string($rawVer) && trim($rawVer) !== '') {
                    $version = substr(trim($rawVer), 0, 64);
                }
            }

            if (!$present) {
                $missing[] = $binId;
            } elseif (!$executable) {
                $notExecutable[] = $binId;
            }

            $statuses[] = [
                'id' => $binId,
                'present' => $present,
                'executable' => $executable,
                'version' => $version,
            ];
        }

        if ($missing === [] && $notExecutable === []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: sprintf('All %d native helper binary(ies) are present and executable.', count($ids)),
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: ['binaries' => $statuses, 'missing' => [], 'not_executable' => []],
                provenance: Provenance::Measured,
            );
        }

        $parts = [];
        if ($missing !== []) {
            $parts[] = count($missing) . ' missing (' . implode(', ', $missing) . ')';
        }
        if ($notExecutable !== []) {
            $parts[] = count($notExecutable) . ' not executable (' . implode(', ', $notExecutable) . ')';
        }

        $canSync = $this->syncCallback !== null && $missing !== [];

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Warn,
            summary: 'Native helper binaries need attention: ' . implode('; ', $parts) . '. Pure-PHP fallbacks remain available.',
            fixRiskTier: $canSync ? FixRiskTier::Safe : FixRiskTier::Manual,
            fixAvailable: $canSync,
            suggestedCommand: 'php bin/rigmesh update-binaries',
            details: [
                'binaries' => $statuses,
                'missing' => $missing,
                'not_executable' => $notExecutable,
            ],
            provenance: Provenance::Measured,
        );
    }

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
    {
        if ($this->syncCallback === null) {
            return new FixResult(
                checkId: $this->id(),
                attempted: false,
                applied: false,
                dryRun: $dryRun,
                riskTier: FixRiskTier::Manual,
                message: 'No native binary sync callback configured; run update-binaries manually.',
                suggestedCommand: 'php bin/rigmesh update-binaries',
                provenance: Provenance::Measured,
            );
        }

        $diag = $this->diagnose();
        /** @var list<string> $missing */
        $missing = is_array($diag->details['missing'] ?? null) ? array_values($diag->details['missing']) : [];
        if ($missing === []) {
            return new FixResult(
                checkId: $this->id(),
                attempted: false,
                applied: false,
                dryRun: $dryRun,
                riskTier: FixRiskTier::Safe,
                message: 'No missing native binaries to sync.',
                provenance: Provenance::Measured,
            );
        }

        $res = ($this->syncCallback)($dryRun, $missing);
        $actions = [];
        if (isset($res['actions']) && is_array($res['actions'])) {
            foreach ($res['actions'] as $action) {
                if (is_string($action)) {
                    $actions[] = $action;
                }
            }
        }

        return new FixResult(
            checkId: $this->id(),
            attempted: true,
            applied: !$dryRun && (($res['applied'] ?? false) === true),
            dryRun: $dryRun,
            riskTier: FixRiskTier::Safe,
            message: is_string($res['message'] ?? null)
                ? $res['message']
                : ($dryRun ? 'Dry run complete; no binaries downloaded.' : 'Native binary sync executed.'),
            suggestedCommand: 'php bin/rigmesh update-binaries',
            actions: $actions,
            provenance: Provenance::Measured,
        );
    }

    private function resolveBinDir(): string
    {
        if ($this->binDirOverride !== null && $this->binDirOverride !== '') {
            return rtrim($this->binDirOverride, '/\\');
        }

        $sub = $this->osEnv === OsEnvironment::Windows ? 'windows-x64' : 'linux-x64';

        return $this->repoRoot . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . $sub;
    }
}
