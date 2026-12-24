<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use RuntimeException;

/**
 * Forward-secret, mutually authenticated XChaCha20-Poly1305 AEAD session with strict monotonic replay protection.
 */
final class SecureSession
{
    private int $sendSeq = 0;
    private int $recvSeq = 0;

    public function __construct(
        public readonly string $remotePeerId,
        private readonly string $txKey,
        private readonly string $rxKey,
        private readonly string $txSalt,
        private readonly string $rxSalt,
        private readonly string $txDirTag,
        private readonly string $rxDirTag,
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
     * Decrypt and verify strict monotonic sequence number to block replay and reordering.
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

        if ($seq <= $this->recvSeq) {
            throw new RuntimeException('Replay or out-of-order encrypted packet rejected.');
        }

        $ciphertext = substr($packet, 8);
        $nonce = $this->rxSalt . $seqBytes;
        $ad = $this->rxDirTag . $seqBytes;

        $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, $ad, $nonce, $this->rxKey);
        if (!is_string($plaintext)) {
            throw new RuntimeException('AEAD authentication tag verification failed.');
        }

        $this->recvSeq = $seq;

        return $plaintext;
    }
}
