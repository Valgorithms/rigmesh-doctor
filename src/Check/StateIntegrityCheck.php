<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Validates Rigmesh state JSON files without leaking keys/endpoints or widening security scopes.
 */
final class StateIntegrityCheck implements DiagnosticCheckInterface
{
    private const string PEER_ID_PATTERN = '/^[A-Za-z0-9._-]{1,128}$/';

    /** @var list<string> */
    private const array VALID_AUTONOMY_TIERS = ['off', 'observe', 'operator', 'full'];

    private readonly string $stateDir;

    public function __construct(string $stateDir)
    {
        $this->stateDir = rtrim($stateDir, '/\\');
    }

    public function id(): string
    {
        return 'state_integrity';
    }

    public function title(): string
    {
        return 'State File Integrity';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Manual;
    }

    public function diagnose(): CheckResult
    {
        $errors = [];
        $warnings = [];
        $suggestedCommands = [];
        $files = [];
        $now = time();

        // 1. identity.json
        $identity = $this->readStateJson('identity.json');
        $files['identity'] = $identity['status'];
        if ($identity['status'] === 'symlink' || $identity['status'] === 'invalid') {
            $errors[] = 'identity.json: ' . $identity['reason'];
        } elseif ($identity['status'] === 'ok' && is_array($identity['data'])) {
            $pubRaw = $identity['data']['public_key_b64'] ?? null;
            $secRaw = $identity['data']['secret_key_b64'] ?? null;
            $peerId = $identity['data']['peer_id'] ?? null;
            $pub = is_string($pubRaw) ? base64_decode($pubRaw, true) : false;
            $sec = is_string($secRaw) ? base64_decode($secRaw, true) : false;

            if (!is_string($pub) || strlen($pub) !== 32) {
                $errors[] = 'identity.json: public_key_b64 must decode to 32 bytes.';
                $files['identity'] = 'invalid';
            } elseif (!is_string($sec) || strlen($sec) !== 64) {
                $errors[] = 'identity.json: secret_key_b64 must decode to 64 bytes.';
                $files['identity'] = 'invalid';
            } elseif (!is_string($peerId) || trim($peerId) === '') {
                $errors[] = 'identity.json: peer_id must be a non-empty string.';
                $files['identity'] = 'invalid';
            }
        }

        // 2. trust.json
        $trust = $this->readStateJson('trust.json');
        $files['trust'] = $trust['status'];
        $peerCount = 0;
        $ownerMissingKeyboard = [];
        if ($trust['status'] === 'symlink' || $trust['status'] === 'invalid') {
            $errors[] = 'trust.json: ' . $trust['reason'];
        } elseif ($trust['status'] === 'ok' && is_array($trust['data'])) {
            $peers = $trust['data']['peers'] ?? null;
            if (!is_array($peers) || !array_is_list($peers)) {
                $errors[] = 'trust.json: peers must be a list.';
                $files['trust'] = 'invalid';
            } else {
                $peerCount = count($peers);
                foreach ($peers as $idx => $row) {
                    if (!is_array($row)) {
                        $errors[] = "trust.json: peers[{$idx}] must be an object.";
                        $files['trust'] = 'invalid';
                        continue;
                    }
                    $peerId = is_string($row['peer_id'] ?? null) ? trim($row['peer_id']) : '';
                    $tier = is_string($row['trust_tier'] ?? null) ? strtolower(trim($row['trust_tier'])) : 'owner_device';
                    $revoked = ($row['revoked'] ?? false) === true;
                    $expiresAt = isset($row['expires_at_unix']) && is_int($row['expires_at_unix']) ? $row['expires_at_unix'] : null;
                    $expired = $expiresAt !== null && $expiresAt <= $now;
                    $scopes = is_array($row['scopes'] ?? null) ? $row['scopes'] : [];
                    $normScopes = [];
                    foreach ($scopes as $scope) {
                        if (is_string($scope)) {
                            $normScopes[] = strtolower(trim($scope));
                        }
                    }

                    if (!$revoked && !$expired && $tier === 'owner_device' && !in_array('input_keyboard', $normScopes, true)) {
                        if ($peerId !== '' && preg_match(self::PEER_ID_PATTERN, $peerId) === 1) {
                            $ownerMissingKeyboard[] = $peerId;
                            $suggestedCommands[] = "php bin/rigmesh peer-grant-scope {$peerId} input_keyboard";
                            $warnings[] = "Active owner_device peer '{$peerId}' is missing input_keyboard scope.";
                        } else {
                            $ownerMissingKeyboard[] = 'invalid_peer_id';
                            $warnings[] = "Active owner_device peer at index {$idx} is missing input_keyboard scope (peer_id rejected by safe format check).";
                        }
                    }
                }
            }
        }

        // 3. desktop_prefs.json
        $prefs = $this->readStateJson('desktop_prefs.json');
        $files['desktop_prefs'] = $prefs['status'];
        if ($prefs['status'] === 'symlink' || $prefs['status'] === 'invalid') {
            $errors[] = 'desktop_prefs.json: ' . $prefs['reason'];
        } elseif ($prefs['status'] === 'ok' && is_array($prefs['data'])) {
            $data = $prefs['data'];
            if (array_key_exists('ai_autonomy_tier', $data)) {
                $tier = is_string($data['ai_autonomy_tier']) ? strtolower(trim($data['ai_autonomy_tier'])) : '';
                if (!in_array($tier, self::VALID_AUTONOMY_TIERS, true)) {
                    $errors[] = 'desktop_prefs.json: ai_autonomy_tier is invalid.';
                    $files['desktop_prefs'] = 'invalid';
                }
            }
            $bounds = [
                'default_width' => [160, 7680],
                'default_height' => [120, 4320],
                'default_fps' => [1, 240],
                'default_bitrate_kbps' => [100, 100_000],
            ];
            foreach ($bounds as $key => [$min, $max]) {
                if (array_key_exists($key, $data)) {
                    $val = $data[$key];
                    if (!is_int($val) || $val < $min || $val > $max) {
                        $errors[] = "desktop_prefs.json: {$key} is out of bounds ({$min}..{$max}).";
                        $files['desktop_prefs'] = 'invalid';
                    }
                }
            }
        }

        // 4. peers.json (count only — never emit raw endpoints or IP addresses)
        $peersFile = $this->readStateJson('peers.json');
        $files['peers'] = $peersFile['status'];
        $endpointCount = 0;
        if ($peersFile['status'] === 'symlink' || $peersFile['status'] === 'invalid') {
            $errors[] = 'peers.json: ' . $peersFile['reason'];
        } elseif ($peersFile['status'] === 'ok' && is_array($peersFile['data'])) {
            if (array_key_exists('endpoints', $peersFile['data'])) {
                $endpoints = $peersFile['data']['endpoints'];
                if (!is_array($endpoints) || ($endpoints !== [] && array_is_list($endpoints))) {
                    $errors[] = 'peers.json: endpoints must be a map.';
                    $files['peers'] = 'invalid';
                } else {
                    $endpointCount = count($endpoints);
                }
            }
        }

        $details = [
            'files' => $files,
            'trusted_peer_count' => $peerCount,
            'endpoint_count' => $endpointCount,
            'owner_peers_missing_keyboard' => count($ownerMissingKeyboard),
            'errors' => $errors,
            'warnings' => $warnings,
        ];

        if ($errors !== []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Fail,
                summary: implode(' ', $errors),
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                suggestedCommand: $suggestedCommands[0] ?? null,
                details: $details,
                provenance: Provenance::Measured,
            );
        }

        if ($warnings !== []) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Warn,
                summary: implode(' ', $warnings),
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                suggestedCommand: $suggestedCommands[0] ?? null,
                details: $details,
                provenance: Provenance::Measured,
            );
        }

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Ok,
            summary: 'All present state files are valid and intact.',
            fixRiskTier: FixRiskTier::None,
            fixAvailable: false,
            details: $details,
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
            message: 'Refused: state files and peer security scopes are never modified or widened automatically.',
            provenance: Provenance::Measured,
        );
    }

    /**
     * @return array{status: 'absent'|'symlink'|'invalid'|'ok', data: ?array<mixed>, reason: string}
     */
    private function readStateJson(string $filename): array
    {
        $path = $this->stateDir . DIRECTORY_SEPARATOR . $filename;
        if (is_link($path)) {
            return ['status' => 'symlink', 'data' => null, 'reason' => 'Refusing symlinked state file.'];
        }
        if (!file_exists($path)) {
            return ['status' => 'absent', 'data' => null, 'reason' => 'File not present.'];
        }
        if (!is_file($path) || !is_readable($path)) {
            return ['status' => 'invalid', 'data' => null, 'reason' => 'State file is unreadable or not a regular file.'];
        }

        $raw = @file_get_contents($path);
        if (!is_string($raw)) {
            return ['status' => 'invalid', 'data' => null, 'reason' => 'Failed to read state file.'];
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || json_last_error() !== JSON_ERROR_NONE) {
            return ['status' => 'invalid', 'data' => null, 'reason' => 'Malformed JSON.'];
        }

        if ($decoded !== [] && array_is_list($decoded)) {
            return ['status' => 'invalid', 'data' => null, 'reason' => 'Expected JSON object.'];
        }

        return ['status' => 'ok', 'data' => $decoded, 'reason' => 'ok'];
    }
}
