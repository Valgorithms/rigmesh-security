<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use InvalidArgumentException;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;

/**
 * Forward-secret, mutually authenticated AEAD session supporting XChaCha20-Poly1305 (default),
 * hardware-accelerated AES-256-GCM, and AEGIS-256, with strict monotonic replay protection
 * (default for TCP) or a 64-packet anti-replay sliding window (for UDP/WAN), optional
 * length-bucketed payload padding for public networks, and deterministic forward-secret rekeying.
 */
final class SecureSession
{
    public const int MAX_PADDING_BUCKET_BYTES = 4_096;

    private int $sendSeq = 0;
    private int $recvSeq = 0;
    private int $replayWindowMask = 0;
    private int $bytesEncrypted = 0;
    private int $bytesDecrypted = 0;

    public function __construct(
        public readonly string $remotePeerId,
        private readonly string $txKey,
        private readonly string $rxKey,
        private readonly string $txSalt,
        private readonly string $rxSalt,
        private readonly string $txDirTag,
        private readonly string $rxDirTag,
        private readonly bool $allowOutOfOrderWindow = false,
        public readonly CipherSuite $cipherSuite = CipherSuite::XChaCha20Poly1305,
        public readonly int $paddingBucketBytes = 0,
    ) {
        if (strlen($txKey) !== 32 || strlen($rxKey) !== 32) {
            throw new RuntimeException('Invalid AEAD session key length.');
        }
        if (strlen($txSalt) !== 16 || strlen($rxSalt) !== 16) {
            throw new RuntimeException('Invalid AEAD nonce salt length.');
        }
        if ($paddingBucketBytes < 0 || $paddingBucketBytes > self::MAX_PADDING_BUCKET_BYTES) {
            throw new InvalidArgumentException('Padding bucket must be between 0 and ' . self::MAX_PADDING_BUCKET_BYTES . ' bytes.');
        }
        if (!self::isCipherAvailable($cipherSuite)) {
            throw new RuntimeException("Cipher suite '{$cipherSuite->value}' is not available on this host.");
        }
    }

    /**
     * @return list<CipherSuite>
     */
    public static function supportedCipherSuites(): array
    {
        $suites = [CipherSuite::XChaCha20Poly1305];
        if (self::isCipherAvailable(CipherSuite::Aes256Gcm)) {
            $suites[] = CipherSuite::Aes256Gcm;
        }
        if (self::isCipherAvailable(CipherSuite::Aegis256)) {
            $suites[] = CipherSuite::Aegis256;
        }

        return $suites;
    }

    public static function isCipherAvailable(CipherSuite $suite): bool
    {
        return match ($suite) {
            CipherSuite::XChaCha20Poly1305 => function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt'),
            CipherSuite::Aes256Gcm => function_exists('sodium_crypto_aead_aes256gcm_is_available')
                && sodium_crypto_aead_aes256gcm_is_available(),
            CipherSuite::Aegis256 => function_exists('sodium_crypto_aead_aegis256_encrypt')
                && function_exists('sodium_crypto_aead_aegis256_decrypt'),
        };
    }

    public function sendSeq(): int
    {
        return $this->sendSeq;
    }

    public function recvSeq(): int
    {
        return $this->recvSeq;
    }

    public function bytesEncrypted(): int
    {
        return $this->bytesEncrypted;
    }

    public function bytesDecrypted(): int
    {
        return $this->bytesDecrypted;
    }

    public function needsRekey(int $maxBytes = 268_435_456, int $maxPackets = 1_000_000): bool
    {
        return ($this->bytesEncrypted + $this->bytesDecrypted) >= $maxBytes
            || $this->sendSeq >= $maxPackets
            || $this->recvSeq >= $maxPackets;
    }

    /**
     * Derive a fresh forward-secret SecureSession for the next key epoch using keyed BLAKE2b.
     */
    public function rekey(int $epoch = 1): self
    {
        $txKey = sodium_crypto_generichash("RIGMESH-REKEY-KEY|{$this->txDirTag}|{$epoch}", $this->txKey, 32);
        $rxKey = sodium_crypto_generichash("RIGMESH-REKEY-KEY|{$this->rxDirTag}|{$epoch}", $this->rxKey, 32);
        $txSalt = sodium_crypto_generichash("RIGMESH-REKEY-SALT|{$this->txDirTag}|{$epoch}", $this->txSalt, 16);
        $rxSalt = sodium_crypto_generichash("RIGMESH-REKEY-SALT|{$this->rxDirTag}|{$epoch}", $this->rxSalt, 16);

        return new self(
            remotePeerId: $this->remotePeerId,
            txKey: $txKey,
            rxKey: $rxKey,
            txSalt: $txSalt,
            rxSalt: $rxSalt,
            txDirTag: $this->txDirTag,
            rxDirTag: $this->rxDirTag,
            allowOutOfOrderWindow: $this->allowOutOfOrderWindow,
            cipherSuite: $this->cipherSuite,
            paddingBucketBytes: $this->paddingBucketBytes,
        );
    }

    /**
     * Encrypt plaintext into [8-byte uint64 seq || AEAD ciphertext+tag].
     */
    public function encrypt(string $plaintext): string
    {
        $seq = ++$this->sendSeq;
        $seqBytes = pack('J', $seq);
        $ad = $this->txDirTag . $seqBytes;
        $inner = $this->applyPadding($plaintext);
        $nonce = $this->buildNonce($this->txSalt, $this->txDirTag, $seqBytes);

        $ciphertext = match ($this->cipherSuite) {
            CipherSuite::XChaCha20Poly1305 => sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($inner, $ad, $nonce, $this->txKey),
            CipherSuite::Aes256Gcm => sodium_crypto_aead_aes256gcm_encrypt($inner, $ad, $nonce, $this->txKey),
            CipherSuite::Aegis256 => sodium_crypto_aead_aegis256_encrypt($inner, $ad, $nonce, $this->txKey),
        };

        $this->bytesEncrypted += strlen($inner);

        return $seqBytes . $ciphertext;
    }

    /**
     * Decrypt and verify sequence replay protection. Replay window state is only updated
     * AFTER AEAD authentication succeeds so tampered packets can never shift the window.
     */
    public function decrypt(string $packet): string
    {
        $tagBytes = match ($this->cipherSuite) {
            CipherSuite::XChaCha20Poly1305 => SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES,
            CipherSuite::Aes256Gcm => SODIUM_CRYPTO_AEAD_AES256GCM_ABYTES,
            CipherSuite::Aegis256 => SODIUM_CRYPTO_AEAD_AEGIS256_ABYTES,
        };

        if (strlen($packet) < 8 + $tagBytes) {
            throw new RuntimeException('Encrypted packet too short.');
        }

        $seqBytes = substr($packet, 0, 8);
        /** @var array{1: int} $unpacked */
        $unpacked = unpack('J', $seqBytes);
        $seq = $unpacked[1];

        if ($seq <= 0) {
            throw new RuntimeException('Replay or invalid zero sequence packet rejected.');
        }

        if (!$this->allowOutOfOrderWindow) {
            if ($seq <= $this->recvSeq) {
                throw new RuntimeException('Replay or out-of-order encrypted packet rejected.');
            }
        } elseif ($this->recvSeq > 0 && $seq <= $this->recvSeq) {
            $diff = $this->recvSeq - $seq;
            if ($diff >= 64) {
                throw new RuntimeException('Replay or stale encrypted packet outside window rejected.');
            }
            if (($this->replayWindowMask & (1 << $diff)) !== 0) {
                throw new RuntimeException('Replay duplicate encrypted packet rejected.');
            }
        }

        $ciphertext = substr($packet, 8);
        $nonce = $this->buildNonce($this->rxSalt, $this->rxDirTag, $seqBytes);
        $ad = $this->rxDirTag . $seqBytes;

        $inner = match ($this->cipherSuite) {
            CipherSuite::XChaCha20Poly1305 => sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, $ad, $nonce, $this->rxKey),
            CipherSuite::Aes256Gcm => sodium_crypto_aead_aes256gcm_decrypt($ciphertext, $ad, $nonce, $this->rxKey),
            CipherSuite::Aegis256 => sodium_crypto_aead_aegis256_decrypt($ciphertext, $ad, $nonce, $this->rxKey),
        };
        if (!is_string($inner)) {
            throw new RuntimeException('AEAD authentication tag verification failed.');
        }

        $plaintext = $this->stripPadding($inner);

        if (!$this->allowOutOfOrderWindow) {
            $this->recvSeq = $seq;
        } elseif ($this->recvSeq === 0) {
            $this->recvSeq = $seq;
            $this->replayWindowMask = 1;
        } elseif ($seq > $this->recvSeq) {
            $shift = $seq - $this->recvSeq;
            if ($shift >= 64) {
                $this->replayWindowMask = 1;
            } else {
                $this->replayWindowMask = (($this->replayWindowMask << $shift) | 1);
            }
            $this->recvSeq = $seq;
        } else {
            $diff = $this->recvSeq - $seq;
            $this->replayWindowMask |= (1 << $diff);
        }

        $this->bytesDecrypted += strlen($inner);

        return $plaintext;
    }

    private function buildNonce(string $salt, string $dirTag, string $seqBytes): string
    {
        return match ($this->cipherSuite) {
            CipherSuite::XChaCha20Poly1305 => $salt . $seqBytes, // 16 + 8 = 24 bytes
            CipherSuite::Aes256Gcm => substr($salt, 0, 4) . $seqBytes, // 4 + 8 = 12 bytes
            CipherSuite::Aegis256 => sodium_crypto_generichash('RIGMESH-AEGIS256-NPUB|' . $dirTag, $salt, 24) . $seqBytes, // 24 + 8 = 32 bytes
        };
    }

    private function applyPadding(string $plaintext): string
    {
        if ($this->paddingBucketBytes <= 0) {
            return $plaintext;
        }

        $len = strlen($plaintext);
        $raw = pack('N', $len) . $plaintext;
        $bucket = $this->paddingBucketBytes;
        $target = (int) (ceil(max(1, strlen($raw)) / $bucket) * $bucket);
        $padLen = $target - strlen($raw);

        return $padLen > 0 ? $raw . random_bytes($padLen) : $raw;
    }

    private function stripPadding(string $inner): string
    {
        if ($this->paddingBucketBytes <= 0) {
            return $inner;
        }

        if (strlen($inner) < 4) {
            throw new RuntimeException('Padded AEAD payload too short.');
        }

        /** @var array{1: int} $unpacked */
        $unpacked = unpack('N', substr($inner, 0, 4));
        $realLen = $unpacked[1];
        if ($realLen < 0 || $realLen > strlen($inner) - 4) {
            throw new RuntimeException('Invalid padded AEAD payload length.');
        }

        return substr($inner, 4, $realLen);
    }
}
