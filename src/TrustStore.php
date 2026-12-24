<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;

/**
 * Explicit per-peer trust store with individual peer revocation.
 */
final class TrustStore
{
    /** @var array<string, TrustedPeer> */
    private array $peers = [];

    /**
     * @param list<CapabilityScope> $grantedScopes
     */
    public function trust(string $publicKey, string $label, array $grantedScopes = []): TrustedPeer
    {
        $peerId = DeviceIdentity::peerIdFromPublicKey($publicKey);
        $peer = new TrustedPeer($peerId, $publicKey, $label, $grantedScopes, false);
        $this->peers[$peerId] = $peer;

        return $peer;
    }

    public function revoke(string $peerId): bool
    {
        if (!isset($this->peers[$peerId])) {
            return false;
        }

        $old = $this->peers[$peerId];
        $this->peers[$peerId] = new TrustedPeer($old->peerId, $old->publicKey, $old->label, [], true);

        return true;
    }

    public function get(string $peerId): ?TrustedPeer
    {
        return $this->peers[$peerId] ?? null;
    }

    public function isTrusted(string $peerId): bool
    {
        $peer = $this->peers[$peerId] ?? null;

        return $peer !== null && !$peer->revoked;
    }

    /**
     * @return list<TrustedPeer>
     */
    public function all(): array
    {
        return array_values($this->peers);
    }
}
