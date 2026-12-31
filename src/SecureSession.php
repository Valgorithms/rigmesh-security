<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use InvalidArgumentException;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;

/**
 * Forward-secret, mutually authenticated AEAD session supporting XChaCha20-Poly1305 (default),
 * hardware-accelerated AES-256-GCM, and AEGIS-256, with strict monotonic replay protection
 * (default for TCP) or a 512-packet anti-replay sliding window (for UDP/WAN), optional
 * length-bucketed payload padding for public networks, and deterministic forward-secret rekeying.
 */
final class SecureSession
{
    public const int MAX_PADDING_BUCKET_BYTES = 4_096;
    public const int REPLAY_WINDOW_SIZE = 512;

    private const int REPLAY_WORD_BITS = 32;
    private const int REPLAY_WORD_COUNT = self::REPLAY_WINDOW_SIZE / self::REPLAY_WORD_BITS;
    private const int REPLAY_WORD_MASK = 0xFFFFFFFF;

    private int $sendSeq = 0;
    private int $recvSeq = 0;
    /** @var list<int> 16 x 32-bit words covering diffs [0, 511], masked to 0xFFFFFFFF */
    private array $replayWindowWords = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    private int $bytesEncrypted = 0;
    private int $bytesDecrypted = 0;

    private readonly string $txNoncePrefix;
    private readonly string $rxNoncePrefix;
    private readonly int $tagBytes;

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

        $this->txNoncePrefix = self::deriveNoncePrefix($cipherSuite, $txSalt, $txDirTag);
        $this->rxNoncePrefix = self::deriveNoncePrefix($cipherSuite, $rxSalt, $rxDirTag);
        $this->tagBytes = match ($cipherSuite) {
            CipherSuite::XChaCha20Poly1305 => SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES,
            CipherSuite::Aes256Gcm => SODIUM_CRYPTO_AEAD_AES256GCM_ABYTES,
            CipherSuite::Aegis256 => SODIUM_CRYPTO_AEAD_AEGIS256_ABYTES,
        };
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
        $nonce = $this->txNoncePrefix . $seqBytes;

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
        if (strlen($packet) < 8 + $this->tagBytes) {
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
            if ($diff >= self::REPLAY_WINDOW_SIZE) {
                throw new RuntimeException('Replay or stale encrypted packet outside window rejected.');
            }
            if ($this->isReplayBitSet($diff)) {
                throw new RuntimeException('Replay duplicate encrypted packet rejected.');
            }
        }

        $ciphertext = substr($packet, 8);
        $nonce = $this->rxNoncePrefix . $seqBytes;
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
            $this->replayWindowWords[0] = 1;
        } elseif ($seq > $this->recvSeq) {
            $this->shiftReplayWindow($seq - $this->recvSeq);
            $this->recvSeq = $seq;
        } else {
            $this->setReplayBit($this->recvSeq - $seq);
        }

        $this->bytesDecrypted += strlen($inner);

        return $plaintext;
    }

    private function isReplayBitSet(int $diff): bool
    {
        $wordIdx = $diff >> 5;
        $bitIdx = $diff & 31;

        return (($this->replayWindowWords[$wordIdx] >> $bitIdx) & 1) !== 0;
    }

    private function setReplayBit(int $diff): void
    {
        $wordIdx = $diff >> 5;
        $bitIdx = $diff & 31;
        $this->replayWindowWords[$wordIdx] = ($this->replayWindowWords[$wordIdx] | (1 << $bitIdx)) & self::REPLAY_WORD_MASK;
    }

    private function shiftReplayWindow(int $shift): void
    {
        if ($shift >= self::REPLAY_WINDOW_SIZE) {
            for ($i = 1; $i < self::REPLAY_WORD_COUNT; $i++) {
                $this->replayWindowWords[$i] = 0;
            }
            $this->replayWindowWords[0] = 1;
            return;
        }

        $wordShift = $shift >> 5;
        $bitShift = $shift & 31;

        if ($bitShift === 0) {
            for ($i = self::REPLAY_WORD_COUNT - 1; $i >= $wordShift; $i--) {
                $this->replayWindowWords[$i] = $this->replayWindowWords[$i - $wordShift];
            }
        } else {
            $rightShift = self::REPLAY_WORD_BITS - $bitShift;
            for ($i = self::REPLAY_WORD_COUNT - 1; $i >= $wordShift; $i--) {
                $high = ($this->replayWindowWords[$i - $wordShift] << $bitShift) & self::REPLAY_WORD_MASK;
                $low = $i > $wordShift
                    ? ($this->replayWindowWords[$i - $wordShift - 1] >> $rightShift) & self::REPLAY_WORD_MASK
                    : 0;
                $this->replayWindowWords[$i] = ($high | $low) & self::REPLAY_WORD_MASK;
            }
        }

        for ($i = $wordShift - 1; $i >= 0; $i--) {
            $this->replayWindowWords[$i] = 0;
        }

        $this->replayWindowWords[0] |= 1;
    }

    private static function deriveNoncePrefix(CipherSuite $suite, string $salt, string $dirTag): string
    {
        return match ($suite) {
            CipherSuite::XChaCha20Poly1305 => $salt, // 16 + 8 = 24 bytes
            CipherSuite::Aes256Gcm => substr($salt, 0, 4), // 4 + 8 = 12 bytes
            CipherSuite::Aegis256 => sodium_crypto_generichash('RIGMESH-AEGIS256-NPUB|' . $dirTag, $salt, 24), // 24 + 8 = 32 bytes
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
