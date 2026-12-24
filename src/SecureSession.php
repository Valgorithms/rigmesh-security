<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use RuntimeException;

/**
 * Forward-secret, mutually authenticated XChaCha20-Poly1305 AEAD session with strict monotonic
 * replay protection (default for TCP) or a 64-packet anti-replay sliding window (for UDP/WAN).
 */
final class SecureSession
{
    private int $sendSeq = 0;
    private int $recvSeq = 0;
    private int $replayWindowMask = 0;

    public function __construct(
        public readonly string $remotePeerId,
        private readonly string $txKey,
        private readonly string $rxKey,
        private readonly string $txSalt,
        private readonly string $rxSalt,
        private readonly string $txDirTag,
        private readonly string $rxDirTag,
        private readonly bool $allowOutOfOrderWindow = false,
    ) {
        if (strlen($txKey) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES ||
            strlen($rxKey) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new RuntimeException('Invalid AEAD session key length.');
        }
        if (strlen($txSalt) !== 16 || strlen($rxSalt) !== 16) {
            throw new RuntimeException('Invalid AEAD nonce salt length.');
        }
    }

    /**
     * Encrypt plaintext into [8-byte uint64 seq || AEAD ciphertext+tag].
     */
    public function encrypt(string $plaintext): string
    {
        $seq = ++$this->sendSeq;
        $seqBytes = pack('J', $seq);
        $nonce = $this->txSalt . $seqBytes;
        $ad = $this->txDirTag . $seqBytes;

        $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $ad, $nonce, $this->txKey);

        return $seqBytes . $ciphertext;
    }

    /**
     * Decrypt and verify sequence replay protection. Replay window state is only updated
     * AFTER AEAD authentication succeeds so tampered packets can never shift the window.
     */
    public function decrypt(string $packet): string
    {
        if (strlen($packet) < 8 + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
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
        $nonce = $this->rxSalt . $seqBytes;
        $ad = $this->rxDirTag . $seqBytes;

        $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, $ad, $nonce, $this->rxKey);
        if (!is_string($plaintext)) {
            throw new RuntimeException('AEAD authentication tag verification failed.');
        }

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

        return $plaintext;
    }
}
