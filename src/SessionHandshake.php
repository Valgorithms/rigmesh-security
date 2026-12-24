<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use RuntimeException;

/**
 * Two-message mutually authenticated X25519 + Ed25519 key-exchange handshake establishing a SecureSession.
 */
final class SessionHandshake
{
    private const string TRANSCRIPT_DOMAIN = 'RIGMESH-HS-V1';

    private string $kxKeypair;
    private string $kxPublic;
    private string $nonceSalt;

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly bool $isServer,
    ) {
        $this->kxKeypair = sodium_crypto_kx_keypair();
        $this->kxPublic = sodium_crypto_kx_publickey($this->kxKeypair);
        $this->nonceSalt = random_bytes(16);
    }

    /**
     * Produce initial handshake message containing our Ed25519 pubkey, ephemeral X25519 pubkey,
     * nonce salt, and Ed25519 signature over the transcript.
     *
     * @return array<string, string>
     */
    public function createHello(): array
    {
        $role = $this->isServer ? 'server' : 'client';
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

        $transcript = self::helloTranscript($expectedPeerRole, $peerEdPub, $peerKxPub, $peerSalt);
        if (!DeviceIdentity::verify($transcript, $peerSig, $peerEdPub)) {
            throw new RuntimeException('Peer handshake signature verification failed.');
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
        );
    }

    private static function helloTranscript(string $role, string $edPub, string $kxPub, string $salt): string
    {
        return self::TRANSCRIPT_DOMAIN . '|' . $role . '|' . $edPub . '|' . $kxPub . '|' . $salt;
    }
}
