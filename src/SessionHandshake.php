<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use InvalidArgumentException;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;

/**
 * Two-message mutually authenticated X25519 + Ed25519 key-exchange handshake establishing a SecureSession.
 *
 * Backward compatible with RIGMESH-HS-V1 peers (defaulting to XChaCha20-Poly1305 with no padding).
 * When preferred cipher suites or padding buckets are configured, upgrades to downgrade-resistant
 * RIGMESH-HS-V2 signing the advertised ciphers and padding requirement into the Ed25519 transcript.
 */
final class SessionHandshake
{
    private const string TRANSCRIPT_DOMAIN = 'RIGMESH-HS-V1';
    private const string TRANSCRIPT_DOMAIN_V2 = 'RIGMESH-HS-V2';

    private string $kxKeypair;
    private string $kxPublic;
    private string $nonceSalt;
    /** @var list<CipherSuite>|null */
    private readonly ?array $preferredCiphers;
    private readonly int $paddingBucketBytes;

    /**
     * @param list<CipherSuite>|null $preferredCiphers
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly bool $isServer,
        ?array $preferredCiphers = null,
        int $paddingBucketBytes = 0,
    ) {
        if ($paddingBucketBytes < 0 || $paddingBucketBytes > SecureSession::MAX_PADDING_BUCKET_BYTES) {
            throw new InvalidArgumentException('Padding bucket must be between 0 and ' . SecureSession::MAX_PADDING_BUCKET_BYTES . ' bytes.');
        }

        if ($preferredCiphers !== null) {
            $filtered = [];
            foreach ($preferredCiphers as $suite) {
                if (SecureSession::isCipherAvailable($suite) && !in_array($suite, $filtered, true)) {
                    $filtered[] = $suite;
                }
            }
            if ($filtered === []) {
                throw new InvalidArgumentException('At least one locally supported CipherSuite must be provided.');
            }
            $this->preferredCiphers = $filtered;
        } else {
            $this->preferredCiphers = null;
        }

        $this->paddingBucketBytes = $paddingBucketBytes;
        $this->kxKeypair = sodium_crypto_kx_keypair();
        $this->kxPublic = sodium_crypto_kx_publickey($this->kxKeypair);
        $this->nonceSalt = random_bytes(16);
    }

    /**
     * Produce initial handshake message containing our Ed25519 pubkey, ephemeral X25519 pubkey,
     * nonce salt, and Ed25519 signature over the transcript.
     *
     * @return array<string, mixed>
     */
    public function createHello(): array
    {
        $role = $this->isServer ? 'server' : 'client';
        if ($this->preferredCiphers === null && $this->paddingBucketBytes === 0) {
            $transcript = self::helloTranscript($role, $this->identity->publicKey, $this->kxPublic, $this->nonceSalt);
            $sig = $this->identity->sign($transcript);

            return [
                'role' => $role,
                'ed25519_pub' => base64_encode($this->identity->publicKey),
                'x25519_pub' => base64_encode($this->kxPublic),
                'salt' => base64_encode($this->nonceSalt),
                'sig' => base64_encode($sig),
            ];
        }

        $ciphers = $this->preferredCiphers ?? [CipherSuite::XChaCha20Poly1305];
        $cipherNames = array_values(array_map(static fn (CipherSuite $c): string => $c->value, $ciphers));
        $transcript = self::helloTranscriptV2(
            $role,
            $this->identity->publicKey,
            $this->kxPublic,
            $this->nonceSalt,
            $cipherNames,
            $this->paddingBucketBytes,
        );
        $sig = $this->identity->sign($transcript);

        return [
            'hs_version' => 2,
            'role' => $role,
            'ed25519_pub' => base64_encode($this->identity->publicKey),
            'x25519_pub' => base64_encode($this->kxPublic),
            'salt' => base64_encode($this->nonceSalt),
            'ciphers' => $cipherNames,
            'padding_bucket' => $this->paddingBucketBytes,
            'sig' => base64_encode($sig),
        ];
    }

    /**
     * Verify peer's Hello against the TrustStore and derive directional forward-secret AEAD session keys.
     *
     * @param array<string, mixed> $peerHello
     */
    public function complete(array $peerHello, bool $allowOutOfOrderWindow = false, ?int $nowUnix = null): SecureSession
    {
        $expectedPeerRole = $this->isServer ? 'client' : 'server';
        if (($peerHello['role'] ?? '') !== $expectedPeerRole) {
            throw new RuntimeException('Handshake role mismatch.');
        }

        $peerEdPub = base64_decode((string) ($peerHello['ed25519_pub'] ?? ''), true);
        $peerKxPub = base64_decode((string) ($peerHello['x25519_pub'] ?? ''), true);
        $peerSalt = base64_decode((string) ($peerHello['salt'] ?? ''), true);
        $peerSig = base64_decode((string) ($peerHello['sig'] ?? ''), true);

        if (!is_string($peerEdPub) || !is_string($peerKxPub) || !is_string($peerSalt) || !is_string($peerSig)) {
            throw new RuntimeException('Malformed handshake payload.');
        }
        if (strlen($peerKxPub) !== SODIUM_CRYPTO_KX_PUBLICKEYBYTES || strlen($peerSalt) !== 16) {
            throw new RuntimeException('Invalid ephemeral handshake lengths.');
        }

        $peerId = DeviceIdentity::peerIdFromPublicKey($peerEdPub);
        $trusted = $this->trustStore->get($peerId);
        if ($trusted === null || $trusted->revoked || $trusted->isExpired($nowUnix) || !hash_equals($trusted->publicKey, $peerEdPub)) {
            throw new RuntimeException("Peer '{$peerId}' is not trusted, expired, or has been revoked.");
        }

        $peerVersion = (int) ($peerHello['hs_version'] ?? 1);
        $negotiatedCipher = CipherSuite::XChaCha20Poly1305;
        $negotiatedPadding = 0;

        if ($peerVersion === 2) {
            $rawCiphers = $peerHello['ciphers'] ?? null;
            if (!is_array($rawCiphers) || $rawCiphers === []) {
                throw new RuntimeException('V2 handshake missing cipher list.');
            }
            $peerCipherNames = [];
            $peerCiphers = [];
            foreach ($rawCiphers as $raw) {
                $name = (string) $raw;
                $peerCipherNames[] = $name;
                $parsed = CipherSuite::tryFrom($name);
                if ($parsed !== null && !in_array($parsed, $peerCiphers, true)) {
                    $peerCiphers[] = $parsed;
                }
            }
            $peerPadding = (int) ($peerHello['padding_bucket'] ?? 0);
            if ($peerPadding < 0 || $peerPadding > SecureSession::MAX_PADDING_BUCKET_BYTES) {
                throw new RuntimeException('Invalid peer padding bucket.');
            }

            $transcript = self::helloTranscriptV2(
                $expectedPeerRole,
                $peerEdPub,
                $peerKxPub,
                $peerSalt,
                $peerCipherNames,
                $peerPadding,
            );
            if (!DeviceIdentity::verify($transcript, $peerSig, $peerEdPub)) {
                throw new RuntimeException('Peer handshake signature verification failed.');
            }

            $localCiphers = $this->preferredCiphers ?? [CipherSuite::XChaCha20Poly1305];
            $serverOrder = $this->isServer ? $localCiphers : $peerCiphers;
            $clientOrder = $this->isServer ? $peerCiphers : $localCiphers;

            $selected = null;
            foreach ($serverOrder as $candidate) {
                if (in_array($candidate, $clientOrder, true) && SecureSession::isCipherAvailable($candidate)) {
                    $selected = $candidate;
                    break;
                }
            }
            if ($selected === null) {
                throw new RuntimeException('No mutually supported AEAD cipher suite.');
            }
            $negotiatedCipher = $selected;
            $negotiatedPadding = ($this->preferredCiphers !== null || $this->paddingBucketBytes > 0)
                ? max($this->paddingBucketBytes, $peerPadding)
                : 0;
        } elseif ($peerVersion === 1) {
            $transcript = self::helloTranscript($expectedPeerRole, $peerEdPub, $peerKxPub, $peerSalt);
            if (!DeviceIdentity::verify($transcript, $peerSig, $peerEdPub)) {
                throw new RuntimeException('Peer handshake signature verification failed.');
            }
            $localCiphers = $this->preferredCiphers ?? [CipherSuite::XChaCha20Poly1305];
            if (!in_array(CipherSuite::XChaCha20Poly1305, $localCiphers, true)) {
                throw new RuntimeException('Legacy V1 peer requires xchacha20-poly1305.');
            }
        } else {
            throw new RuntimeException("Unsupported handshake version: {$peerVersion}.");
        }

        if ($this->isServer) {
            [$rxKey, $txKey] = sodium_crypto_kx_server_session_keys($this->kxKeypair, $peerKxPub);
            $txDir = 'S2C';
            $rxDir = 'C2S';
        } else {
            [$rxKey, $txKey] = sodium_crypto_kx_client_session_keys($this->kxKeypair, $peerKxPub);
            $txDir = 'C2S';
            $rxDir = 'S2C';
        }

        return new SecureSession(
            remotePeerId: $peerId,
            txKey: $txKey,
            rxKey: $rxKey,
            txSalt: $this->nonceSalt,
            rxSalt: $peerSalt,
            txDirTag: $txDir,
            rxDirTag: $rxDir,
            allowOutOfOrderWindow: $allowOutOfOrderWindow,
            cipherSuite: $negotiatedCipher,
            paddingBucketBytes: $negotiatedPadding,
        );
    }

    private static function helloTranscript(string $role, string $edPub, string $kxPub, string $salt): string
    {
        return self::TRANSCRIPT_DOMAIN . '|' . $role . '|' . $edPub . '|' . $kxPub . '|' . $salt;
    }

    /**
     * @param list<string> $cipherNames
     */
    private static function helloTranscriptV2(
        string $role,
        string $edPub,
        string $kxPub,
        string $salt,
        array $cipherNames,
        int $paddingBucketBytes,
    ): string {
        return self::TRANSCRIPT_DOMAIN_V2
            . '|' . $role
            . '|' . $edPub
            . '|' . $kxPub
            . '|' . $salt
            . '|' . implode(',', $cipherNames)
            . '|' . $paddingBucketBytes;
    }
}
