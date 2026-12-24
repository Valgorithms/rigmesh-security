<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;

final readonly class TrustedPeer
{
    /**
     * @param list<CapabilityScope> $grantedScopes
     * @param list<string> $allowedApplications
     */
    public function __construct(
        public string $peerId,
        public string $publicKey,
        public string $label,
        public array $grantedScopes = [],
        public bool $revoked = false,
        public PeerTrustTier $trustTier = PeerTrustTier::OwnerDevice,
        public ?int $expiresAtUnix = null,
        public array $allowedApplications = [],
    ) {
    }

    public function isExpired(?int $nowUnix = null): bool
    {
        if ($this->expiresAtUnix === null) {
            return false;
        }
        $now = $nowUnix ?? time();

        return $now > $this->expiresAtUnix;
    }

    public function hasScope(CapabilityScope $scope): bool
    {
        if ($this->revoked) {
            return false;
        }

        foreach ($this->grantedScopes as $granted) {
            if ($granted === $scope) {
                return true;
            }
        }

        return false;
    }
}
