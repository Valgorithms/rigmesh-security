<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Audit;

use InvalidArgumentException;
use JsonException;
use RuntimeException;
use stdClass;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;

/**
 * Append-only, Ed25519-signed, SHA-256 hash-chained JSONL audit log.
 *
 * Metadata and string fields are sanitized via PrivacySanitizer plus additional
 * secret, token, password, filesystem path, and IP redaction rules before
 * hashing and signing so records remain safe for inspection and export.
 */
final class SignedAuditLog
{
    public const string SCHEMA = 'rigmesh.audit.receipt.v1';
    public const string GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    private const string REDACTED_PATH = '[REDACTED_PATH]';
    private const string REDACTED_TOKEN = '[REDACTED_TOKEN]';
    private const string REDACTED_IP = '[REDACTED_IP]';

    /** @var list<string> */
    private const array ENTRY_KEYS = [
        'schema',
        'seq',
        'timestamp_unix',
        'actor_peer_id',
        'op',
        'scope',
        'outcome',
        'metadata',
        'prev_hash',
        'entry_hash',
        'signer_peer_id',
        'public_key_b64',
        'signature_b64',
    ];

    /** @var list<string> */
    private const array SENSITIVE_KEY_EXACT_COMPOUNDS = [
        'api_key',
        'private_key',
        'secret_key',
        'session_key',
        'signing_key',
        'access_key',
        'encryption_key',
        'master_key',
        'auth_key',
        'client_secret',
        'machine_name',
        'dns_name',
        'owner_name',
        'home_dir',
        'working_dir',
        'work_dir',
        'root_dir',
        'install_dir',
        'data_dir',
        'user_dir',
    ];

    public function __construct(
        private readonly string $path,
        private readonly DeviceIdentity $identity,
    ) {
        self::assertSafePath($this->path);
    }

    /**
     * Appends a signed, hash-chained audit receipt to the JSONL log.
     *
     * @param array<array-key, mixed> $metadata
     * @return array{
     *   schema: string,
     *   seq: int,
     *   timestamp_unix: int,
     *   actor_peer_id: string,
     *   op: string,
     *   scope: string,
     *   outcome: string,
     *   metadata: array<array-key, mixed>,
     *   prev_hash: string,
     *   entry_hash: string,
     *   signer_peer_id: string,
     *   public_key_b64: string,
     *   signature_b64: string
     * }
     */
    public function append(
        string $actorPeerId,
        string $op,
        string $scope,
        string $outcome,
        array $metadata = [],
        ?int $timestampUnix = null,
    ): array {
        $actorPeerId = self::sanitizeField($actorPeerId, 'actor_peer_id');
        $op = self::sanitizeField($op, 'op');
        $scope = self::sanitizeField($scope, 'scope');
        $outcome = self::sanitizeField($outcome, 'outcome');
        $sanitizedMetadata = self::sanitizeMetadata($metadata);
        $ts = $timestampUnix ?? time();

        self::assertSafePath($this->path);
        $dir = dirname($this->path);
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Failed to create audit log directory.');
        }

        self::assertSafePath($this->path);
        $handle = @fopen($this->path, 'c+b');
        if ($handle === false) {
            throw new RuntimeException('Failed to open audit log file for appending.');
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new RuntimeException('Failed to acquire lock on audit log file.');
            }

            // Re-check symlink status after opening/locking.
            self::assertSafePath($this->path);

            [$nextSeq, $prevHash, $needsLeadingNewline] = self::readChainTipFromHandle($handle);

            $publicKeyB64 = base64_encode($this->identity->publicKey);
            $body = [
                'schema' => self::SCHEMA,
                'seq' => $nextSeq,
                'timestamp_unix' => $ts,
                'actor_peer_id' => $actorPeerId,
                'op' => $op,
                'scope' => $scope,
                'outcome' => $outcome,
                'metadata' => $sanitizedMetadata === [] ? new stdClass() : $sanitizedMetadata,
                'prev_hash' => $prevHash,
                'signer_peer_id' => $this->identity->peerId,
                'public_key_b64' => $publicKeyB64,
            ];

            $canonical = self::canonicalJson($body);
            $entryHash = hash('sha256', $canonical);
            $signatureB64 = base64_encode($this->identity->sign($canonical));

            $record = [
                'schema' => self::SCHEMA,
                'seq' => $nextSeq,
                'timestamp_unix' => $ts,
                'actor_peer_id' => $actorPeerId,
                'op' => $op,
                'scope' => $scope,
                'outcome' => $outcome,
                'metadata' => $sanitizedMetadata === [] ? new stdClass() : $sanitizedMetadata,
                'prev_hash' => $prevHash,
                'entry_hash' => $entryHash,
                'signer_peer_id' => $this->identity->peerId,
                'public_key_b64' => $publicKeyB64,
                'signature_b64' => $signatureB64,
            ];

            $line = json_encode(
                $record,
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION
            ) . "\n";

            if (fseek($handle, 0, SEEK_END) !== 0) {
                throw new RuntimeException('Failed to seek to end of audit log file.');
            }

            $payload = ($needsLeadingNewline ? "\n" : '') . $line;
            $written = 0;
            $total = strlen($payload);
            while ($written < $total) {
                $chunk = fwrite($handle, substr($payload, $written));
                if ($chunk === false || $chunk === 0) {
                    throw new RuntimeException('Failed to write audit log entry.');
                }
                $written += $chunk;
            }
            fflush($handle);
            @chmod($this->path, 0600);

            return [
                'schema' => self::SCHEMA,
                'seq' => $nextSeq,
                'timestamp_unix' => $ts,
                'actor_peer_id' => $actorPeerId,
                'op' => $op,
                'scope' => $scope,
                'outcome' => $outcome,
                'metadata' => $sanitizedMetadata,
                'prev_hash' => $prevHash,
                'entry_hash' => $entryHash,
                'signer_peer_id' => $this->identity->peerId,
                'public_key_b64' => $publicKeyB64,
                'signature_b64' => $signatureB64,
            ];
        } finally {
            @flock($handle, LOCK_UN);
            @fclose($handle);
        }
    }

    /**
     * Verifies a JSONL audit log's sequence continuity, SHA-256 hash chain, and Ed25519 signatures.
     *
     * @return array{
     *   ok: bool,
     *   entries_verified: int,
     *   head_hash: string,
     *   error?: string,
     *   failed_seq?: int
     * }
     */
    public static function verify(string $path, ?string $expectedPublicKeyB64 = null): array
    {
        if ($path === '' || str_contains($path, "\0")) {
            return [
                'ok' => false,
                'entries_verified' => 0,
                'head_hash' => self::GENESIS_HASH,
                'error' => 'Invalid audit log path.',
            ];
        }

        clearstatcache(true, $path);
        if (is_link($path)) {
            return [
                'ok' => false,
                'entries_verified' => 0,
                'head_hash' => self::GENESIS_HASH,
                'error' => 'Audit log target must not be a symlink.',
            ];
        }

        if (!is_file($path)) {
            return [
                'ok' => false,
                'entries_verified' => 0,
                'head_hash' => self::GENESIS_HASH,
                'error' => 'Unable to read audit log file.',
            ];
        }

        $expectedPublicKey = null;
        if ($expectedPublicKeyB64 !== null) {
            $decodedExpected = base64_decode($expectedPublicKeyB64, true);
            if (!is_string($decodedExpected) || strlen($decodedExpected) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                return [
                    'ok' => false,
                    'entries_verified' => 0,
                    'head_hash' => self::GENESIS_HASH,
                    'error' => 'Invalid expected Ed25519 public key.',
                ];
            }
            $expectedPublicKey = $decodedExpected;
        }

        $raw = @file_get_contents($path);
        if (!is_string($raw)) {
            return [
                'ok' => false,
                'entries_verified' => 0,
                'head_hash' => self::GENESIS_HASH,
                'error' => 'Unable to read audit log file.',
            ];
        }

        $lines = self::splitJsonlLines($raw);
        if ($lines === []) {
            return [
                'ok' => true,
                'entries_verified' => 0,
                'head_hash' => self::GENESIS_HASH,
            ];
        }

        $expectedSeq = 1;
        $prevHash = self::GENESIS_HASH;
        $verified = 0;

        foreach ($lines as $line) {
            if ($line === '') {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Unexpected blank line in audit log.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            try {
                $decoded = json_decode($line, false, 64, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Malformed JSON entry in audit log.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            if (!$decoded instanceof stdClass) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Audit log entry must be a JSON object.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            $keys = array_keys(get_object_vars($decoded));
            $expectedKeys = self::ENTRY_KEYS;
            sort($keys, SORT_STRING);
            sort($expectedKeys, SORT_STRING);
            if ($keys !== $expectedKeys) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Audit log entry contains missing or unexpected fields.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            $reportedSeq = is_int($decoded->seq) ? $decoded->seq : $expectedSeq;

            if ($decoded->schema !== self::SCHEMA) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Unsupported audit log schema.',
                    'failed_seq' => $reportedSeq,
                ];
            }

            if (!is_int($decoded->seq) || $decoded->seq !== $expectedSeq) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => "Sequence mismatch: expected {$expectedSeq}.",
                    'failed_seq' => $reportedSeq,
                ];
            }

            if (
                !is_int($decoded->timestamp_unix)
                || !is_string($decoded->actor_peer_id) || $decoded->actor_peer_id === ''
                || !is_string($decoded->op) || $decoded->op === ''
                || !is_string($decoded->scope) || $decoded->scope === ''
                || !is_string($decoded->outcome) || $decoded->outcome === ''
                || !$decoded->metadata instanceof stdClass
                || !is_string($decoded->prev_hash)
                || !is_string($decoded->entry_hash)
                || !is_string($decoded->signer_peer_id) || $decoded->signer_peer_id === ''
                || !is_string($decoded->public_key_b64)
                || !is_string($decoded->signature_b64)
            ) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Audit log entry has invalid field types.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            if (!self::isSha256Hex($decoded->prev_hash) || !hash_equals($prevHash, $decoded->prev_hash)) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Hash chain prev_hash continuity check failed.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            if (!self::isSha256Hex($decoded->entry_hash)) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Audit log entry_hash is not a valid SHA-256 hex digest.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            $publicKey = base64_decode($decoded->public_key_b64, true);
            $signature = base64_decode($decoded->signature_b64, true);
            if (
                !is_string($publicKey) || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
                || !is_string($signature) || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            ) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Invalid Ed25519 key or signature encoding.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            if ($expectedPublicKey !== null && !hash_equals($expectedPublicKey, $publicKey)) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Entry public key does not match expected signer key.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            if (!hash_equals(DeviceIdentity::peerIdFromPublicKey($publicKey), $decoded->signer_peer_id)) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Entry signer_peer_id does not match public key.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            $body = [
                'schema' => $decoded->schema,
                'seq' => $decoded->seq,
                'timestamp_unix' => $decoded->timestamp_unix,
                'actor_peer_id' => $decoded->actor_peer_id,
                'op' => $decoded->op,
                'scope' => $decoded->scope,
                'outcome' => $decoded->outcome,
                'metadata' => $decoded->metadata,
                'prev_hash' => $decoded->prev_hash,
                'signer_peer_id' => $decoded->signer_peer_id,
                'public_key_b64' => $decoded->public_key_b64,
            ];

            $canonical = self::canonicalJson($body);
            $recomputedHash = hash('sha256', $canonical);
            if (!hash_equals($recomputedHash, $decoded->entry_hash)) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Entry hash verification failed.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            if (!DeviceIdentity::verify($canonical, $signature, $publicKey)) {
                return [
                    'ok' => false,
                    'entries_verified' => $verified,
                    'head_hash' => $prevHash,
                    'error' => 'Ed25519 signature verification failed.',
                    'failed_seq' => $expectedSeq,
                ];
            }

            $prevHash = $decoded->entry_hash;
            $verified++;
            $expectedSeq++;
        }

        return [
            'ok' => true,
            'entries_verified' => $verified,
            'head_hash' => $prevHash,
        ];
    }

    /**
     * @param array<array-key, mixed> $metadata
     * @return array<array-key, mixed>
     */
    public static function sanitizeMetadata(array $metadata): array
    {
        $preSanitized = self::preSanitizeArray($metadata);
        $sanitized = PrivacySanitizer::sanitizeArray($preSanitized);

        return self::postSanitizeArray($sanitized);
    }

    private static function assertSafePath(string $path): void
    {
        if ($path === '' || str_contains($path, "\0")) {
            throw new InvalidArgumentException('Audit log path must be a non-empty string without null bytes.');
        }

        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new RuntimeException('Audit log target must not be a symlink.');
        }
        if (is_dir($path)) {
            throw new RuntimeException('Audit log target must be a file, not a directory.');
        }
    }

    /**
     * Reads only the trailing JSONL record from an open file handle in O(1) amortized I/O,
     * doubling the backward window only when a single tail record exceeds 8 KiB.
     *
     * @param resource $handle
     * @return array{0: int, 1: string, 2: bool} [nextSeq, prevHash, needsLeadingNewline]
     */
    private static function readChainTipFromHandle($handle): array
    {
        $stat = fstat($handle);
        $size = is_array($stat) ? (int) ($stat['size'] ?? 0) : 0;
        if ($size <= 0) {
            return [1, self::GENESIS_HASH, false];
        }

        $window = min($size, 8_192);
        while (true) {
            if (fseek($handle, -$window, SEEK_END) !== 0) {
                throw new RuntimeException('Failed to seek audit log tail.');
            }
            $chunk = stream_get_contents($handle);
            if (!is_string($chunk)) {
                throw new RuntimeException('Failed to read existing audit log state.');
            }
            if ($window >= $size) {
                return self::readChainTip($chunk);
            }
            $body = (string) preg_replace('/(?:\r?\n)$/', '', $chunk);
            $nlPos = strrpos($body, "\n");
            if ($nlPos !== false) {
                return self::readChainTip(substr($chunk, $nlPos + 1));
            }
            $window = min($size, $window * 2);
        }
    }

    /**
     * @return array{0: int, 1: string, 2: bool} [nextSeq, prevHash, needsLeadingNewline]
     */
    private static function readChainTip(string $raw): array
    {
        if ($raw === '') {
            return [1, self::GENESIS_HASH, false];
        }

        $lines = self::splitJsonlLines($raw);
        if ($lines === []) {
            return [1, self::GENESIS_HASH, false];
        }

        $lastLine = $lines[count($lines) - 1];
        if ($lastLine === '') {
            throw new RuntimeException('Existing audit log ends with an unexpected blank line.');
        }

        try {
            $decoded = json_decode($lastLine, false, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new RuntimeException('Existing audit log tail entry is malformed JSON.');
        }

        if (
            !$decoded instanceof stdClass
            || !isset($decoded->seq, $decoded->entry_hash)
            || !is_int($decoded->seq)
            || $decoded->seq < 1
            || !is_string($decoded->entry_hash)
            || !self::isSha256Hex($decoded->entry_hash)
        ) {
            throw new RuntimeException('Existing audit log tail entry is invalid.');
        }

        $needsLeadingNewline = !str_ends_with($raw, "\n") && !str_ends_with($raw, "\r");

        return [$decoded->seq + 1, $decoded->entry_hash, $needsLeadingNewline];
    }

    /**
     * Splits JSONL text on CRLF or LF and removes a trailing newline terminator.
     *
     * @return list<string>
     */
    private static function splitJsonlLines(string $raw): array
    {
        if ($raw === '') {
            return [];
        }

        $trimmedEnd = (string) preg_replace('/(?:\r?\n)$/', '', $raw);
        if ($trimmedEnd === '') {
            return [];
        }

        $parts = preg_split('/\r?\n/', $trimmedEnd);
        if (!is_array($parts)) {
            throw new RuntimeException('Failed to split audit log lines.');
        }

        return array_values($parts);
    }

    private static function sanitizeField(string $value, string $fieldName): string
    {
        $trimmed = trim($value);
        if ($trimmed === '') {
            throw new InvalidArgumentException("Audit log field '{$fieldName}' must not be empty.");
        }

        $cleaned = self::preSanitizeString($trimmed);
        $cleaned = PrivacySanitizer::sanitizeString($cleaned);
        $cleaned = self::postSanitizeString($cleaned);

        return $cleaned;
    }

    /**
     * Redacts extra sensitive keys and compressed IPv6 literals prior to PrivacySanitizer.
     *
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private static function preSanitizeArray(array $data): array
    {
        $out = [];
        foreach ($data as $key => $value) {
            if (is_string($key) && (PrivacySanitizer::isSensitiveKey($key) || self::isExtraSensitiveKey($key))) {
                $out[$key] = PrivacySanitizer::REDACTED;
                continue;
            }

            if (is_array($value)) {
                $out[$key] = self::preSanitizeArray($value);
            } elseif (is_string($value)) {
                $out[$key] = self::preSanitizeString($value);
            } elseif (is_int($value) || is_float($value) || is_bool($value) || $value === null) {
                $out[$key] = $value;
            } else {
                throw new InvalidArgumentException('Audit log metadata may only contain arrays and scalar/null values.');
            }
        }

        return $out;
    }

    /**
     * Redacts filesystem paths, auth headers, token formats, and inline secret assignments after PrivacySanitizer.
     *
     * @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private static function postSanitizeArray(array $data): array
    {
        $out = [];
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $out[$key] = self::postSanitizeArray($value);
            } elseif (is_string($value)) {
                $out[$key] = self::postSanitizeString($value);
            } else {
                $out[$key] = $value;
            }
        }

        return $out;
    }

    private static function isExtraSensitiveKey(string $key): bool
    {
        $normalized = trim($key);
        $snake = (string) preg_replace('/([A-Z]+)([A-Z][a-z])/', '$1_$2', $normalized);
        $snake = strtolower((string) preg_replace('/([a-z0-9])([A-Z])/', '$1_$2', $snake));
        $snake = (string) preg_replace('/[-\s.]+/', '_', $snake);

        foreach (self::SENSITIVE_KEY_EXACT_COMPOUNDS as $fragment) {
            if (str_contains($snake, $fragment)) {
                return true;
            }
        }

        return preg_match(
            '/(?:^|_)(?:(?:file|dir|local|remote|full|abs|rel|root|work|home|install|data|base|sub)?path|pwd|pass|passphrase|credential|credentials|bearer|cookie|jwt|auth|invite|endpoint|addr|ip|fqdn|user|home|cwd|dir|directory|folder|host)(?:$|_)/',
            $snake
        ) === 1;
    }

    private static function preSanitizeString(string $text): string
    {
        // Redact compressed IPv6 literals (including ::1, fe80::1, 2001:db8::1, ::ffff:192.0.2.1)
        // before PrivacySanitizer's IPv6 regex runs so no trailing ":1" fragments remain.
        $text = (string) preg_replace_callback(
            '/(?<![0-9A-Fa-f:])(?:::|(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4}:)(?:[0-9A-Fa-f:.]*)(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Fa-f:])/',
            static function (array $matches): string {
                $candidate = $matches[0];
                if (!str_contains($candidate, '::')) {
                    return $candidate;
                }
                $withoutZone = explode('%', $candidate, 2)[0];
                if (filter_var($withoutZone, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                    return self::REDACTED_IP;
                }

                $trimmed = rtrim($candidate, '.');
                if ($trimmed !== $candidate) {
                    $trimmedNoZone = explode('%', $trimmed, 2)[0];
                    if (filter_var($trimmedNoZone, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                        return self::REDACTED_IP . substr($candidate, strlen($trimmed));
                    }
                }

                return $candidate;
            },
            $text
        );

        return $text;
    }

    private static function postSanitizeString(string $text): string
    {
        // Redact URL userinfo credentials (e.g., https://user:pass@host/...)
        $text = (string) preg_replace(
            '/(:\/\/)[^\/\s:@]+:[^\/\s@]+@/',
            '$1' . PrivacySanitizer::REDACTED . '@',
            $text
        );

        // Redact HTTP Bearer/Basic authorization values
        $text = (string) preg_replace(
            '/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/-]+=*/i',
            '$1 ' . PrivacySanitizer::REDACTED,
            $text
        );

        // Redact inline secret/token/password assignments
        $text = (string) preg_replace(
            '/\b(secret|token|password|passwd|api[_-]?key|private[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret|passphrase|credential)\s*([:=])\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)/i',
            '$1$2' . PrivacySanitizer::REDACTED,
            $text
        );

        // Redact JWTs and common provider token formats
        $text = (string) preg_replace(
            '/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/',
            self::REDACTED_TOKEN,
            $text
        );
        $text = (string) preg_replace(
            '/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{35})\b/',
            self::REDACTED_TOKEN,
            $text
        );

        // Redact Windows UNC paths
        $text = (string) preg_replace(
            '/(?<![A-Za-z0-9])\\\\\\\\[^\\\\\s"\'<>|,;)]+\\\\[^\s"\'<>|,;)]+/',
            self::REDACTED_PATH,
            $text
        );

        // Redact Windows drive paths (forward or backslash)
        $text = (string) preg_replace(
            '/(?<![A-Za-z0-9])[A-Za-z]:[\\\\\/][^\s"\'<>|,;)]*/',
            self::REDACTED_PATH,
            $text
        );

        // Redact tilde home paths
        $text = (string) preg_replace(
            '/(?:^|(?<=[\s"\'=:(\[,]))~[\\\\\/][^\s"\'<>|,;)]*/',
            self::REDACTED_PATH,
            $text
        );

        // Redact known POSIX system/user root paths (1 or more segments)
        $text = (string) preg_replace(
            '/(?:^|(?<=[\s"\'=:(\[,]))\/(?:home|Users|root|etc|var|opt|tmp|usr|mnt|srv|proc|sys|run|private|Volumes|Library|Applications|data|workspace)(?:\/[^\s"\'<>|,;)]*)*/i',
            self::REDACTED_PATH,
            $text
        );

        // Redact remaining multi-segment absolute POSIX paths
        $text = (string) preg_replace(
            '/(?:^|(?<=[\s"\'=:(\[,]))\/(?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]+/',
            self::REDACTED_PATH,
            $text
        );

        return $text;
    }

    /**
     * @param array<string, mixed> $body
     */
    private static function canonicalJson(array $body): string
    {
        $canonical = self::canonicalizeValue($body);

        return json_encode(
            $canonical,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION
        );
    }

    private static function canonicalizeValue(mixed $value): mixed
    {
        if ($value instanceof stdClass) {
            $vars = get_object_vars($value);
            ksort($vars, SORT_STRING);
            $obj = new stdClass();
            foreach ($vars as $k => $v) {
                $obj->{$k} = self::canonicalizeValue($v);
            }

            return $obj;
        }

        if (is_array($value)) {
            if (array_is_list($value)) {
                return array_map([self::class, 'canonicalizeValue'], $value);
            }

            ksort($value, SORT_STRING);
            $obj = new stdClass();
            foreach ($value as $k => $v) {
                $obj->{(string) $k} = self::canonicalizeValue($v);
            }

            return $obj;
        }

        return $value;
    }

    private static function isSha256Hex(string $value): bool
    {
        return strlen($value) === 64 && preg_match('/^[0-9a-f]{64}$/', $value) === 1;
    }
}
