<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Doctor\Check;

use Closure;
use JsonException;
use Valgorithms\Rigmesh\Doctor\DiagnosticCheckInterface;
use Valgorithms\Rigmesh\Doctor\Dto\CheckResult;
use Valgorithms\Rigmesh\Doctor\Dto\FixResult;
use Valgorithms\Rigmesh\Doctor\Enum\CheckSeverity;
use Valgorithms\Rigmesh\Doctor\Enum\FixRiskTier;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Verifies the SHA-256 hash chain of agent_audit.jsonl via streaming line reads.
 * Never truncates, edits, or follows symlinked audit logs.
 */
final class AuditChainCheck implements DiagnosticCheckInterface
{
    private const array CANONICAL_AGENT_AUDIT_KEYS = [
        'schema',
        'prev_hash',
        'ts_unix',
        'actor_peer_id',
        'op',
        'tier_active',
        'allowed',
        'reason',
        'args_summary',
        'provenance',
    ];

    private readonly string $auditPath;

    /** @var Closure(string): array<string, mixed>|null */
    private readonly ?Closure $verifier;

    /**
     * @param (callable(string): array<string, mixed>)|null $verifier
     */
    public function __construct(
        string $stateDirOrAuditFile,
        ?callable $verifier = null,
    ) {
        $trimmed = rtrim(trim($stateDirOrAuditFile), '/\\');
        $this->auditPath = str_ends_with(strtolower($trimmed), '.jsonl')
            ? $trimmed
            : $trimmed . DIRECTORY_SEPARATOR . 'agent_audit.jsonl';
        $this->verifier = $verifier !== null ? Closure::fromCallable($verifier) : null;
    }

    public function id(): string
    {
        return 'audit_chain';
    }

    public function title(): string
    {
        return 'Agent Audit Log Chain';
    }

    public function fixRiskTier(): FixRiskTier
    {
        return FixRiskTier::Manual;
    }

    public function diagnose(): CheckResult
    {
        // Always check is_link() BEFORE is_file().
        if (is_link($this->auditPath)) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Fail,
                summary: 'Refusing symlinked agent audit log.',
                fixRiskTier: FixRiskTier::Manual,
                fixAvailable: false,
                details: ['verified' => false, 'entry_count' => 0, 'symlink' => true],
                provenance: Provenance::Measured,
            );
        }

        if (!file_exists($this->auditPath)) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: 'No agent audit log present yet.',
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: ['verified' => true, 'entry_count' => 0, 'chain_checked' => false],
                provenance: Provenance::Measured,
            );
        }

        $verification = $this->verifier !== null
            ? ($this->verifier)($this->auditPath)
            : $this->verifyStreaming($this->auditPath);

        $verified = ($verification['verified'] ?? false) === true;
        $entryCount = is_int($verification['entry_count'] ?? null) ? $verification['entry_count'] : 0;
        $chainChecked = ($verification['chain_checked'] ?? false) === true;
        $errors = is_array($verification['errors'] ?? null) ? array_values($verification['errors']) : [];
        $provenance = Provenance::tryFrom((string) ($verification['provenance'] ?? 'measured')) ?? Provenance::Measured;

        if ($verified) {
            return new CheckResult(
                id: $this->id(),
                title: $this->title(),
                severity: CheckSeverity::Ok,
                summary: "Audit chain verified ({$entryCount} entr" . ($entryCount === 1 ? 'y' : 'ies') . ').',
                fixRiskTier: FixRiskTier::None,
                fixAvailable: false,
                details: [
                    'verified' => true,
                    'entry_count' => $entryCount,
                    'chain_checked' => $chainChecked,
                    'errors' => [],
                ],
                provenance: $provenance,
            );
        }

        $reason = isset($errors[0]) && is_string($errors[0]) ? $errors[0] : 'Audit chain integrity failure.';

        return new CheckResult(
            id: $this->id(),
            title: $this->title(),
            severity: CheckSeverity::Fail,
            summary: "Audit log integrity check failed: {$reason}",
            fixRiskTier: FixRiskTier::Manual,
            fixAvailable: false,
            details: [
                'verified' => false,
                'entry_count' => $entryCount,
                'chain_checked' => $chainChecked,
                'errors' => $errors,
            ],
            provenance: $provenance,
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
            message: 'Refused: audit logs are append-only evidence and are never truncated or rewritten automatically.',
            provenance: Provenance::Measured,
        );
    }

    /**
     * Streaming line-by-line SHA-256 chain verifier matching RigmeshMcpServer::verifyAuditEntries().
     *
     * @return array{ok: bool, verified: bool, entry_count: int, chain_checked: bool, errors: list<string>, provenance: string}
     */
    private function verifyStreaming(string $path): array
    {
        if (is_link($path)) {
            return [
                'ok' => true,
                'verified' => false,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => ['Refusing symlink audit file.'],
                'provenance' => Provenance::Measured->value,
            ];
        }

        if (!is_file($path) || !is_readable($path)) {
            return [
                'ok' => true,
                'verified' => false,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => ['Audit file is not readable.'],
                'provenance' => Provenance::Measured->value,
            ];
        }

        $fh = @fopen($path, 'rb');
        if (!is_resource($fh)) {
            return [
                'ok' => true,
                'verified' => false,
                'entry_count' => 0,
                'chain_checked' => false,
                'errors' => ['Failed to open audit file.'],
                'provenance' => Provenance::Measured->value,
            ];
        }

        $prevHash = str_repeat('0', 64);
        $entryCount = 0;
        $checkedChain = false;
        $errors = [];

        try {
            $lineNo = 0;
            while (($line = fgets($fh)) !== false) {
                $lineNo++;
                $trimmed = trim($line);
                if ($trimmed === '') {
                    continue;
                }

                try {
                    $entry = json_decode($trimmed, true, 32, JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                    $errors[] = "line {$lineNo}: malformed JSON";
                    break;
                }

                if (!is_array($entry) || ($entry !== [] && array_is_list($entry))) {
                    $errors[] = "line {$lineNo}: expected object";
                    break;
                }

                $entryCount++;
                if (array_key_exists('prev_hash', $entry) || array_key_exists('hash', $entry)) {
                    $checkedChain = true;
                    $declaredPrev = is_string($entry['prev_hash'] ?? null) ? $entry['prev_hash'] : '';
                    if ($declaredPrev !== '' && !hash_equals($prevHash, $declaredPrev)) {
                        $errors[] = "line {$lineNo}: prev_hash mismatch";
                        break;
                    }

                    $copy = $entry;
                    $declaredHash = is_string($copy['hash'] ?? null) ? $copy['hash'] : '';
                    unset($copy['hash']);

                    try {
                        $encoded = json_encode($copy, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
                    } catch (JsonException) {
                        $errors[] = "line {$lineNo}: unable to re-encode entry for hash check";
                        break;
                    }
                    $expectedHash = hash('sha256', $encoded);
                    $matched = $declaredHash !== '' && hash_equals($expectedHash, $declaredHash);

                    if (!$matched && $declaredHash !== '' && ($copy['schema'] ?? null) === 'rigmesh.agent_audit.v1') {
                        try {
                            $matched = $this->matchesCanonicalAgentAuditHash($copy, $declaredHash);
                        } catch (JsonException) {
                            $errors[] = "line {$lineNo}: unable to re-encode canonical entry for hash check";
                            break;
                        }
                    }

                    if (!$matched) {
                        $errors[] = "line {$lineNo}: hash mismatch";
                        break;
                    }

                    $prevHash = $declaredHash;
                }
            }
        } finally {
            fclose($fh);
        }

        return [
            'ok' => true,
            'verified' => $errors === [],
            'entry_count' => $entryCount,
            'chain_checked' => $checkedChain,
            'errors' => $errors,
            'provenance' => Provenance::Measured->value,
        ];
    }

    /**
     * @param array<array-key, mixed> $copy
     */
    private function matchesCanonicalAgentAuditHash(array $copy, string $declaredHash): bool
    {
        if (count($copy) !== count(self::CANONICAL_AGENT_AUDIT_KEYS)) {
            return false;
        }

        $canonical = [];
        foreach (self::CANONICAL_AGENT_AUDIT_KEYS as $ck) {
            if (!array_key_exists($ck, $copy)) {
                return false;
            }
            $canonical[$ck] = $copy[$ck];
        }

        if (is_array($canonical['args_summary']) && $canonical['args_summary'] !== [] && !array_is_list($canonical['args_summary'])) {
            ksort($canonical['args_summary']);
        }

        $canonicalHash = hash('sha256', (string) json_encode($canonical, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

        return hash_equals($canonicalHash, $declaredHash);
    }
}
