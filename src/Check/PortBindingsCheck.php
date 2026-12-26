<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Valgorithms\Rigmesh\Doctor\Adapter\PortProbeInterface;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Env\HostOsDetector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class PortBindingsCheck implements DiagnosticCheckInterface
{
    /** @var list<array{protocol: string, port: int, role: string}> */
    public const array DEFAULT_PORTS = [
        ['protocol' => 'tcp', 'port' => 45120, 'role' => 'mesh_tcp'],
        ['protocol' => 'udp', 'port' => 45121, 'role' => 'lan_discovery_udp'],
        ['protocol' => 'tcp', 'port' => 45130, 'role' => 'ipc_tcp_primary'],
        ['protocol' => 'tcp', 'port' => 45131, 'role' => 'ipc_tcp_secondary'],
    ];

    private readonly OsEnvironment $osEnv;

    /**
     * @param array<int, string> $expectedBoundPorts Map of port => owner label (e.g. [45120 => 'desktop_host'])
     * @param list<array{protocol: string, port: int, role: string}>|null $ports
     */
    public function __construct(
        private readonly PortProbeInterface $portProbe,
        private readonly array $expectedBoundPorts = [],
        ?OsEnvironment $osEnv = null,
        private readonly ?array $ports = null,
    ) {
        $this->osEnv = $osEnv ?? HostOsDetector::detect();
    }

    public function id(): string
    {
        return 'port_bindings';
    }

    public function title(): string
    {
        return 'Local Port Bindings';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Manual;
    }

    public function diagnose(): CheckResult
    {
        $targets = $this->ports ?? self::DEFAULT_PORTS;
        $entries = [];
        $conflicts = [];

        foreach ($targets as $target) {
            $proto = strtolower($target['protocol']);
            $port = $target['port'];
            $probe = $this->portProbe->probe($proto, $port);
            $expectedOwner = $this->expectedBoundPorts[$port] ?? null;

            if ($probe->available) {
                $status = 'available';
            } elseif ($expectedOwner !== null) {
                $status = 'bound_by_self';
            } else {
                $status = 'in_use';
                $conflicts[] = "{$proto}/{$port}";
            }

            // Avoid PrivacySanitizer colliding keys (host, address, ip, *mac*).
            $entries[] = [
                'protocol' => $proto,
                'port' => $port,
                'role' => $target['role'],
                'bind_scope' => $probe->bindScope,
                'status' => $status,
                'expected_owner' => $expectedOwner,
                'error' => $probe->error,
            ];
        }

        if ($conflicts === []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: sprintf('All %d required loopback port(s) are available or held by this instance.', count($entries)),
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: ['ports' => $entries, 'conflicts' => []],
                provenance: Provenance::Measured,
            );
        }

        $cmd = $this->osEnv === OsEnvironment::Windows
            ? 'netstat -ano | findstr :4512'
            : 'ss -ltnup | grep 4512';

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Warn,
            summary: 'Unexpected busy port(s): ' . implode(', ', $conflicts) . '.',
            fixRiskTier: FixRiskTier::Manual,
            fixAvailable: false,
            suggestedCommand: $cmd,
            details: ['ports' => $entries, 'conflicts' => $conflicts],
            provenance: Provenance::Measured,
        );
    }

    public function fix(bool $dryRun = false, bool $allowElevated = false): FixResult
    {
        return new FixResult(
            checkId: $this->id(),
            attempted: false,
            applied: false,
            dryRun: $dryRun,
            riskTier: FixRiskTier::Manual,
            message: 'Port conflicts require stopping the owning process manually.',
        );
    }
}
