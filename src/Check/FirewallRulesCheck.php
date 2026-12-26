<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Closure;
use Valgorithms\Rigmesh\Doctor\Adapter\FirewallInspectorInterface;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class FirewallRulesCheck implements DiagnosticCheckInterface
{
    /** @var list<array{name: string, protocol: string, port: int}> */
    public const array STANDARD_RULES = [
        ['name' => 'Rigmesh Mesh TCP 45120', 'protocol' => 'TCP', 'port' => 45120],
        ['name' => 'Rigmesh Mesh UDP 45120', 'protocol' => 'UDP', 'port' => 45120],
        ['name' => 'Rigmesh LAN Discovery UDP 45121', 'protocol' => 'UDP', 'port' => 45121],
    ];

    private readonly OsEnvironment $osEnv;

    /** @var Closure(bool, list<array{name: string, protocol: string, port: int}>): array{applied?: bool, actions?: list<string>, message?: string}|null */
    private readonly ?Closure $elevatedApplyCallback;

    /**
     * @param (callable(bool, list<array{name: string, protocol: string, port: int}>): array{applied?: bool, actions?: list<string>, message?: string})|null $elevatedApplyCallback
     */
    public function __construct(
        private readonly FirewallInspectorInterface $inspector,
        ?OsEnvironment $osEnv = null,
        ?callable $elevatedApplyCallback = null,
    ) {
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
        $this->elevatedApplyCallback = $elevatedApplyCallback !== null ? Closure::fromCallable($elevatedApplyCallback) : null;
    }

    public function id(): string
    {
        return 'firewall_rules';
    }

    public function title(): string
    {
        return 'Firewall Rules';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Elevated;
    }

    public function diagnose(): CheckResult
    {
        $inspection = $this->inspector->inspect($this->osEnv, self::STANDARD_RULES);
        $missing = [];
        $unknown = [];

        foreach ($inspection['rules'] as $rule) {
            if ($rule['present'] === false) {
                $missing[] = $rule;
            } elseif ($rule['present'] === null) {
                $unknown[] = $rule;
            }
        }

        if (!$inspection['supported'] && $missing === []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: $inspection['note'],
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: [
                    'supported' => false,
                    'active' => $inspection['active'],
                    'rules' => $inspection['rules'],
                    'missing_rules' => [],
                ],
                provenance: Provenance::Untested,
            );
        }

        if ($missing !== []) {
            $names = array_map(static fn (array $r): string => $r['name'], $missing);

            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Warn,
                summary: 'Missing firewall rule(s): ' . implode(', ', $names) . '.',
                fixRiskTier: FixRiskTier::Elevated,
                fixAvailable: $this->elevatedApplyCallback !== null,
                suggestedCommand: $this->suggestedFirewallCommand($missing),
                details: [
                    'supported' => $inspection['supported'],
                    'active' => $inspection['active'],
                    'rules' => $inspection['rules'],
                    'missing_rules' => $names,
                ],
                provenance: $inspection['provenance'],
            );
        }

        if ($unknown !== []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Warn,
                summary: $inspection['note'],
                fixRiskTier: FixRiskTier::Elevated,
                fixAvailable: false,
                suggestedCommand: $this->suggestedFirewallCommand(self::STANDARD_RULES),
                details: [
                    'supported' => $inspection['supported'],
                    'active' => $inspection['active'],
                    'rules' => $inspection['rules'],
                    'missing_rules' => [],
                ],
                provenance: Provenance::Untested,
            );
        }

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Ok,
            summary: $inspection['note'],
            fixRiskTier: FixRiskTier::None,
            fixAvailable: false,
            details: [
                'supported' => $inspection['supported'],
                'active' => $inspection['active'],
                'rules' => $inspection['rules'],
                'missing_rules' => [],
            ],
            provenance: $inspection['provenance'],
        );
    }

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
    {
        // Inspect once to avoid running 6 netsh spawns on Windows.
        $inspection = $this->inspector->inspect($this->osEnv, self::STANDARD_RULES);
        $missingRules = [];
        foreach ($inspection['rules'] as $rule) {
            if ($rule['present'] === false) {
                $missingRules[] = [
                    'name' => $rule['name'],
                    'protocol' => $rule['protocol'],
                    'port' => $rule['port'],
                ];
            }
        }
        $suggested = $this->suggestedFirewallCommand($missingRules !== [] ? $missingRules : self::STANDARD_RULES);

        if (!$allowElevated) {
            return new FixResult(
                checkId: $this->id(),
                attempted: false,
                applied: false,
                dryRun: $dryRun,
                riskTier: FixRiskTier::Elevated,
                message: 'Refused: modifying firewall rules requires explicit allowElevated=true.',
                suggestedCommand: $suggested,
                provenance: Provenance::Measured,
            );
        }

        if ($this->elevatedApplyCallback === null) {
            return new FixResult(
                checkId: $this->id(),
                attempted: false,
                applied: false,
                dryRun: $dryRun,
                riskTier: FixRiskTier::Elevated,
                message: 'No elevated firewall apply callback configured; run the suggested command manually.',
                suggestedCommand: $suggested,
                provenance: Provenance::Measured,
            );
        }

        if ($missingRules === []) {
            return new FixResult(
                checkId: $this->id(),
                attempted: false,
                applied: false,
                dryRun: $dryRun,
                riskTier: FixRiskTier::Elevated,
                message: 'No missing firewall rules detected.',
                provenance: Provenance::Measured,
            );
        }

        $res = ($this->elevatedApplyCallback)($dryRun, $missingRules);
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
            riskTier: FixRiskTier::Elevated,
            message: is_string($res['message'] ?? null)
                ? $res['message']
                : ($dryRun ? 'Dry run complete; no firewall rules modified.' : 'Firewall rule repair executed.'),
            suggestedCommand: $suggested,
            actions: $actions,
            provenance: Provenance::Measured,
        );
    }

    /**
     * @param list<array{name: string, protocol: string, port: int}> $rules
     */
    private function suggestedFirewallCommand(array $rules): string
    {
        if ($this->osEnv === OsEnvironment::Windows) {
            return 'powershell -ExecutionPolicy Bypass -File scripts/start-windows.ps1';
        }

        $cmds = [];
        foreach ($rules as $rule) {
            $cmds[] = 'sudo ufw allow ' . $rule['port'] . '/' . strtolower($rule['protocol']);
        }

        return implode(' && ', $cmds);
    }
}
