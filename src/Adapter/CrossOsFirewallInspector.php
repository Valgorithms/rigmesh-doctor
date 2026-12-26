<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Adapter;

use Valgorithms\Rigmesh\Env\Toolchain\CommandRunnerInterface;
use Valgorithms\Rigmesh\Env\Toolchain\ProcOpenCommandRunner;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class CrossOsFirewallInspector implements FirewallInspectorInterface
{
    private readonly CommandRunnerInterface $runner;

    public function __construct(?CommandRunnerInterface $runner = null)
    {
        $this->runner = $runner ?? new ProcOpenCommandRunner();
    }

    public function inspect(OsEnvironment $osEnv, array $rules): array
    {
        if ($osEnv === OsEnvironment::Windows) {
            return $this->inspectWindows($rules);
        }

        if ($osEnv === OsEnvironment::LinuxNative || $osEnv === OsEnvironment::Wsl2) {
            return $this->inspectLinux($rules);
        }

        return [
            'supported' => false,
            'active' => null,
            'provenance' => Provenance::Untested,
            'rules' => array_map(
                static fn (array $r): array => [...$r, 'present' => null],
                $rules,
            ),
            'note' => 'Firewall inspection is not implemented for this operating system.',
        ];
    }

    /**
     * @param list<array{name: string, protocol: string, port: int}> $rules
     * @return array{supported: bool, active: ?bool, provenance: Provenance, rules: list<array{name: string, protocol: string, port: int, present: ?bool}>, note: string}
     */
    private function inspectWindows(array $rules): array
    {
        $results = [];
        $anyUnknown = false;

        foreach ($rules as $rule) {
            $res = $this->runner->run([
                'netsh',
                'advfirewall',
                'firewall',
                'show',
                'rule',
                'name=' . $rule['name'],
            ]);

            if ($res->exitCode === 0 && stripos($res->stdout, $rule['name']) !== false) {
                $results[] = [...$rule, 'present' => true];
            } elseif ($res->exitCode === 1) {
                $results[] = [...$rule, 'present' => false];
            } else {
                $results[] = [...$rule, 'present' => null];
                $anyUnknown = true;
            }
        }

        return [
            'supported' => true,
            'active' => true,
            'provenance' => $anyUnknown ? Provenance::Untested : Provenance::Measured,
            'rules' => $results,
            'note' => $anyUnknown
                ? 'One or more Windows Firewall rules could not be determined.'
                : 'Inspected targeted Windows Firewall rules via netsh.',
        ];
    }

    /**
     * @param list<array{name: string, protocol: string, port: int}> $rules
     * @return array{supported: bool, active: ?bool, provenance: Provenance, rules: list<array{name: string, protocol: string, port: int, present: ?bool}>, note: string}
     */
    private function inspectLinux(array $rules): array
    {
        $ufw = $this->runner->run(['ufw', 'status']);
        if ($ufw->exitCode === 0 && trim($ufw->stdout) !== '') {
            $out = strtolower($ufw->stdout);
            if (str_contains($out, 'inactive')) {
                return [
                    'supported' => true,
                    'active' => false,
                    'provenance' => Provenance::Measured,
                    'rules' => array_map(static fn (array $r): array => [...$r, 'present' => true], $rules),
                    'note' => 'ufw is installed and inactive.',
                ];
            }

            if (str_contains($out, 'active')) {
                $evaluated = [];
                foreach ($rules as $rule) {
                    $needle = strtolower($rule['port'] . '/' . $rule['protocol']);
                    $present = preg_match('/^' . preg_quote($needle, '/') . '(?:\s+\(v6\))?\s+allow(?:\s+in)?\b/m', $out) === 1;
                    $evaluated[] = [...$rule, 'present' => $present];
                }

                return [
                    'supported' => true,
                    'active' => true,
                    'provenance' => Provenance::Measured,
                    'rules' => $evaluated,
                    'note' => 'Inspected active ufw rules.',
                ];
            }
        }

        $fwCmd = $this->runner->run(['firewall-cmd', '--list-ports']);
        if ($fwCmd->exitCode === 0) {
            $ports = strtolower($fwCmd->stdout);
            $evaluated = [];
            foreach ($rules as $rule) {
                $needle = strtolower($rule['port'] . '/' . $rule['protocol']);
                $evaluated[] = [...$rule, 'present' => str_contains($ports, $needle)];
            }

            return [
                'supported' => true,
                'active' => true,
                'provenance' => Provenance::Measured,
                'rules' => $evaluated,
                'note' => 'Inspected firewalld allowed ports.',
            ];
        }

        return [
            'supported' => false,
            'active' => null,
            'provenance' => Provenance::Untested,
            'rules' => array_map(static fn (array $r): array => [...$r, 'present' => null], $rules),
            'note' => 'No readable ufw or firewall-cmd status available (requires privilege or CLI absent).',
        ];
    }
}
