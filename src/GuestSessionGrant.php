<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;

/**
 * Single-use time-boxed invite grant for friend or guest resource sharing.
 */
final readonly class GuestSessionGrant
{
    /**
     * @param list<CapabilityScope> $grantedScopes
     * @param list<string> $allowedApplications
     */
    public function __construct(
        public string $inviteCode,
        public string $sessionId,
        public PeerTrustTier $trustTier,
        public array $grantedScopes,
        public array $allowedApplications,
        public int $issuedAtUnix,
        public int $expiresAtUnix,
        public int $idleTimeoutSeconds = 900,
        public int $maxBitrateKbps = 25_000,
        public bool $wanAllowed = false,
    ) {
    }
}
