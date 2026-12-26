<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Closure;
use Valgorithms\Rigmesh\Doctor\Adapter\FilesystemInspectorInterface;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class VendorMirrorsCheck implements DiagnosticCheckInterface
{
    private readonly string $repoRoot;

    /** @var Closure(bool, list<string>): array{applied?: bool, actions?: list<string>, message?: string}|null */
    private readonly ?Closure $mirrorSyncCallback;

    /**
     * @param list<string>|null $requiredPackages Package names like "valgorithms/rigmesh-protocol"
     * @param (callable(bool, list<string>): array{applied?: bool, actions?: list<string>, message?: string})|null $mirrorSyncCallback
     */
    public function __construct(
        string $repoRoot,
        private readonly FilesystemInspectorInterface $fsInspector,
        private readonly ?array $requiredPackages = null,
        ?callable $mirrorSyncCallback = null,
    ) {
        $this->repoRoot = rtrim($repoRoot, '/\\');
        $this->mirrorSyncCallback = $mirrorSyncCallback !== null ? Closure::fromCallable($mirrorSyncCallback) : null;
    }

    public function id(): string
    {
        return 'vendor_mirrors';
    }

    public function title(): string
    {
        return 'Vendor Mirrors & Nested Vendors';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Safe;
    }

    public function diagnose(): CheckResult
    {
        $packages = $this->resolveRequiredPackages();
        $missing = [];
        $broken = [];

        foreach ($packages as $pkg) {
            $slug = $this->packageSlug($pkg);
            $vendorPkgPath = $this->repoRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'valgorithms' . DIRECTORY_SEPARATOR . $slug;
            $composerJson = $vendorPkgPath . DIRECTORY_SEPARATOR . 'composer.json';

            // Read-only diagnose uses pure-PHP is_link() to avoid spawning ~28 PowerShell processes on Windows.
            if (!file_exists($vendorPkgPath) && !is_link($vendorPkgPath)) {
                $missing[] = $pkg;
                continue;
            }
            if (!is_dir($vendorPkgPath) || !is_file($composerJson)) {
                $broken[] = $pkg;
            }
        }

        $staleNested = $this->findStaleNestedVendors(checkReparseViaInspector: false);

        if ($missing === [] && $broken === [] && $staleNested === []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: sprintf('All %d vendor mirror(s) are intact with no stale nested vendors.', count($packages)),
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: [
                    'packages_checked' => count($packages),
                    'missing_mirrors' => [],
                    'broken_mirrors' => [],
                    'stale_nested_vendors' => [],
                ],
                provenance: Provenance::Measured,
            );
        }

        $hasFail = ($missing !== [] || $broken !== []);
        $parts = [];
        if ($missing !== []) {
            $parts[] = count($missing) . ' missing mirror(s)';
        }
        if ($broken !== []) {
            $parts[] = count($broken) . ' broken mirror(s)';
        }
        if ($staleNested !== []) {
            $parts[] = count($staleNested) . ' stale nested component vendor dir(s)';
        }

        $canFix = $staleNested !== [] || $broken !== [] || $this->mirrorSyncCallback !== null;

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: $hasFail ? CheckSeverity::Fail : CheckSeverity::Warn,
            summary: 'Vendor issues detected: ' . implode(', ', $parts) . '.',
            fixRiskTier: $canFix ? FixRiskTier::Safe : FixRiskTier::Manual,
            fixAvailable: $canFix,
            suggestedCommand: 'composer install --no-interaction',
            details: [
                'packages_checked' => count($packages),
                'missing_mirrors' => $missing,
                'broken_mirrors' => $broken,
                'stale_nested_vendors' => array_map(
                    fn (string $p): string => $this->relativeLabel($p),
                    $staleNested,
                ),
            ],
            provenance: Provenance::Measured,
        );
    }

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
    {
        $packages = $this->resolveRequiredPackages();
        $missing = [];
        $broken = [];
        $brokenPaths = [];

        foreach ($packages as $pkg) {
            $slug = $this->packageSlug($pkg);
            $vendorPkgPath = $this->repoRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'valgorithms' . DIRECTORY_SEPARATOR . $slug;
            $composerJson = $vendorPkgPath . DIRECTORY_SEPARATOR . 'composer.json';

            if (!file_exists($vendorPkgPath) && !$this->fsInspector->isSymlinkOrJunction($vendorPkgPath)) {
                $missing[] = $pkg;
                continue;
            }
            if (!is_dir($vendorPkgPath) || !is_file($composerJson)) {
                $broken[] = $pkg;
                $brokenPaths[$pkg] = $vendorPkgPath;
            }
        }

        $staleNested = $this->findStaleNestedVendors();
        $actions = [];
        $applied = false;
        $hadFailure = false;

        foreach ($staleNested as $nestedPath) {
            $label = $this->relativeLabel($nestedPath);
            if ($dryRun) {
                $actions[] = "Would safely remove {$label}.";
                continue;
            }
            $ok = $this->removePathSafely($nestedPath);
            if ($ok) {
                $applied = true;
                $actions[] = "Removed stale nested vendor {$label}.";
            } else {
                $hadFailure = true;
                $actions[] = "Refused or failed to remove {$label} (reparse check or unlink failed).";
            }
        }

        foreach ($brokenPaths as $pkg => $brokenPath) {
            $label = $this->relativeLabel($brokenPath);
            if ($dryRun) {
                $actions[] = "Would safely remove broken mirror {$label}.";
                continue;
            }
            $ok = $this->removePathSafely($brokenPath);
            if ($ok) {
                $applied = true;
                $actions[] = "Removed broken mirror {$label}.";
            } else {
                $hadFailure = true;
                $actions[] = "Refused or failed to remove broken mirror {$label}.";
            }
        }

        $needsSync = array_values(array_unique([...$missing, ...$broken]));
        $syncMessage = null;
        if ($needsSync !== [] && $this->mirrorSyncCallback !== null) {
            $syncRes = ($this->mirrorSyncCallback)($dryRun, $needsSync);
            if (isset($syncRes['actions']) && is_array($syncRes['actions'])) {
                foreach ($syncRes['actions'] as $action) {
                    if (is_string($action)) {
                        $actions[] = $action;
                    }
                }
            }
            if (($syncRes['applied'] ?? false) === true && !$dryRun) {
                $applied = true;
            }
            if (isset($syncRes['message']) && is_string($syncRes['message'])) {
                $syncMessage = $syncRes['message'];
            }
        }

        $suggested = $needsSync !== [] && $this->mirrorSyncCallback === null
            ? 'composer install --no-interaction'
            : null;

        if ($dryRun) {
            return new FixResult(
                checkId: $this->id(),
                attempted: true,
                applied: false,
                dryRun: true,
                riskTier: FixRiskTier::Safe,
                message: 'Dry run complete; no vendor directories were modified.',
                suggestedCommand: $suggested,
                actions: $actions,
                provenance: Provenance::Measured,
            );
        }

        $message = $syncMessage ?? ($applied
            ? 'Cleaned vendor issues' . ($hadFailure ? ' with some failures.' : '.')
            : ($hadFailure ? 'Failed to safely remove one or more vendor paths.' : 'No vendor changes were applied.'));

        return new FixResult(
            checkId: $this->id(),
            attempted: true,
            applied: $applied,
            dryRun: false,
            riskTier: FixRiskTier::Safe,
            message: $message,
            suggestedCommand: $suggested,
            actions: $actions,
            provenance: Provenance::Measured,
        );
    }

    private function removePathSafely(string $path): bool
    {
        if ($this->fsInspector->isSymlinkOrJunction($path)) {
            return $this->fsInspector->unlinkJunctionOrSymlink($path);
        }

        return $this->fsInspector->removeDirectorySafely($path);
    }

    /**
     * @return list<string>
     */
    private function resolveRequiredPackages(): array
    {
        if ($this->requiredPackages !== null) {
            return $this->requiredPackages;
        }

        $composerPath = $this->repoRoot . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($composerPath) || is_link($composerPath)) {
            return [];
        }

        $raw = @file_get_contents($composerPath);
        if (!is_string($raw)) {
            return [];
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !is_array($decoded['require'] ?? null)) {
            return [];
        }

        $packages = [];
        foreach (array_keys($decoded['require']) as $name) {
            if (is_string($name) && str_starts_with(strtolower($name), 'valgorithms/')) {
                $packages[] = strtolower($name);
            }
        }
        sort($packages);

        return $packages;
    }

    /**
     * @return list<string>
     */
    private function findStaleNestedVendors(bool $checkReparseViaInspector = true): array
    {
        $componentsDir = $this->repoRoot . DIRECTORY_SEPARATOR . 'components';
        $isComponentsLink = $checkReparseViaInspector
            ? $this->fsInspector->isSymlinkOrJunction($componentsDir)
            : is_link($componentsDir);
        if (!is_dir($componentsDir) || $isComponentsLink) {
            return [];
        }

        $items = @scandir($componentsDir);
        if (!is_array($items)) {
            return [];
        }

        $found = [];
        foreach ($items as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $compPath = $componentsDir . DIRECTORY_SEPARATOR . $entry;
            $isCompLink = $checkReparseViaInspector
                ? $this->fsInspector->isSymlinkOrJunction($compPath)
                : is_link($compPath);
            if ($isCompLink || !is_dir($compPath)) {
                continue;
            }
            $nestedVendor = $compPath . DIRECTORY_SEPARATOR . 'vendor';
            $isNestedLink = $checkReparseViaInspector
                ? $this->fsInspector->isSymlinkOrJunction($nestedVendor)
                : is_link($nestedVendor);
            if (file_exists($nestedVendor) || $isNestedLink) {
                $found[] = $nestedVendor;
            }
        }
        sort($found);

        return $found;
    }

    private function packageSlug(string $packageName): string
    {
        $parts = explode('/', strtolower(trim($packageName)));

        return end($parts) ?: '';
    }

    private function relativeLabel(string $path): string
    {
        $prefix = rtrim(str_replace('\\', '/', $this->repoRoot), '/') . '/';
        $norm = str_replace('\\', '/', $path);
        if (str_starts_with(strtolower($norm), strtolower($prefix))) {
            return substr($norm, strlen($prefix));
        }

        return basename($norm);
    }
}
