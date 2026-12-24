<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

final readonly class PolicyDecision
{
    public function __construct(
        public bool $allowed,
        public string $reason,
    ) {
    }
}
