<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;

final readonly class TrustedPeer
{
    /**
     * @param list<CapabilityScope> $grantedScopes
     */
    public function __construct(
        public string $peerId,
        public string $publicKey,
        public string $label,
        public array $grantedScopes = [],
        public bool $revoked = false,
    ) {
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
