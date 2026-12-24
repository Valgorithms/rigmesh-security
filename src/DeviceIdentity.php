<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use InvalidArgumentException;
use RuntimeException;

/**
 * Persistent Ed25519 cryptographic identity for a rigmesh host.
 */
final readonly class DeviceIdentity
{
    public string $peerId;

    public function __construct(
        public string $publicKey,
        private string $secretKey,
    ) {
        if (strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new InvalidArgumentException('Invalid Ed25519 public key length.');
        }
        if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new InvalidArgumentException('Invalid Ed25519 secret key length.');
        }

        $this->peerId = self::peerIdFromPublicKey($publicKey);
    }

    public static function generate(): self
    {
        $pair = sodium_crypto_sign_keypair();

        return new self(
            publicKey: sodium_crypto_sign_publickey($pair),
            secretKey: sodium_crypto_sign_secretkey($pair),
        );
    }

    public static function peerIdFromPublicKey(string $publicKey): string
    {
        return 'peer_' . substr(hash('sha256', $publicKey), 0, 24);
    }

    public function sign(string $message): string
    {
        return sodium_crypto_sign_detached($message, $this->secretKey);
    }

    public static function verify(string $message, string $signature, string $publicKey): bool
    {
        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
    }

    public function saveToFile(string $path): void
    {
        $dir = dirname($path);
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException("Failed to create identity directory: {$dir}");
        }

        $payload = json_encode([
            'schema' => 'rigmesh.identity.v1',
            'peer_id' => $this->peerId,
            'public_key_b64' => base64_encode($this->publicKey),
            'secret_key_b64' => base64_encode($this->secretKey),
        ], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);

        $tmp = $path . '.tmp.' . bin2hex(random_bytes(4));
        if (file_put_contents($tmp, $payload) === false) {
            throw new RuntimeException("Failed to write identity file: {$path}");
        }
        @chmod($tmp, 0600);
        if (!rename($tmp, $path)) {
            @unlink($tmp);
            throw new RuntimeException("Failed to finalize identity file: {$path}");
        }
        @chmod($path, 0600);
    }

    public static function loadFromFile(string $path): self
    {
        $raw = @file_get_contents($path);
        if (!is_string($raw)) {
            throw new RuntimeException("Unable to read identity file: {$path}");
        }

        $decoded = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException('Malformed identity file.');
        }

        $pub = base64_decode((string) ($decoded['public_key_b64'] ?? ''), true);
        $sec = base64_decode((string) ($decoded['secret_key_b64'] ?? ''), true);
        if (!is_string($pub) || !is_string($sec)) {
            throw new RuntimeException('Corrupt base64 key material.');
        }

        return new self($pub, $sec);
    }
}
