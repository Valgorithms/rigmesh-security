<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;

/**
 * Explicit per-peer trust store with trust tiers, expiration, and individual peer revocation.
 */
final class TrustStore
{
    /** @var array<string, TrustedPeer> */
    private array $peers = [];

    /**
     * @param list<CapabilityScope> $grantedScopes
     * @param list<string> $allowedApplications
     */
    public function trust(
        string $publicKey,
        string $label,
        array $grantedScopes = [],
        PeerTrustTier $trustTier = PeerTrustTier::OwnerDevice,
        ?int $expiresAtUnix = null,
        array $allowedApplications = [],
    ): TrustedPeer {
        $peerId = DeviceIdentity::peerIdFromPublicKey($publicKey);
        $peer = new TrustedPeer($peerId, $publicKey, $label, $grantedScopes, false, $trustTier, $expiresAtUnix, $allowedApplications);
        $this->peers[$peerId] = $peer;

        return $peer;
    }

    public function revoke(string $peerId): bool
    {
        if (!isset($this->peers[$peerId])) {
            return false;
        }

        $old = $this->peers[$peerId];
        $this->peers[$peerId] = new TrustedPeer(
            $old->peerId,
            $old->publicKey,
            $old->label,
            [],
            true,
            $old->trustTier,
            $old->expiresAtUnix,
            $old->allowedApplications,
        );

        return true;
    }

    public function get(string $peerId): ?TrustedPeer
    {
        return $this->peers[$peerId] ?? null;
    }

    public function isTrusted(string $peerId, ?int $nowUnix = null): bool
    {
        $peer = $this->peers[$peerId] ?? null;

        return $peer !== null && !$peer->revoked && !$peer->isExpired($nowUnix);
    }

    /**
     * @return list<TrustedPeer>
     */
    public function all(): array
    {
        return array_values($this->peers);
    }
}
