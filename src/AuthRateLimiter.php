<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

/**
 * Sliding-window authentication failure rate limiter to block pairing/handshake brute force.
 */
final class AuthRateLimiter
{
    /** @var array<string, list<float>> */
    private array $failures = [];

    public function __construct(
        private readonly int $maxFailures = 5,
        private readonly float $windowSeconds = 60.0,
    ) {
    }

    public function isBlocked(string $sourceKey, ?float $now = null): bool
    {
        $t = $now ?? microtime(true);
        $this->prune($sourceKey, $t);

        return count($this->failures[$sourceKey] ?? []) >= $this->maxFailures;
    }

    public function recordFailure(string $sourceKey, ?float $now = null): void
    {
        $t = $now ?? microtime(true);
        $this->prune($sourceKey, $t);
        $this->failures[$sourceKey][] = $t;
    }

    public function recordSuccess(string $sourceKey): void
    {
        unset($this->failures[$sourceKey]);
    }

    private function prune(string $sourceKey, float $now): void
    {
        if (!isset($this->failures[$sourceKey])) {
            return;
        }

        $cutoff = $now - $this->windowSeconds;
        $kept = array_values(array_filter(
            $this->failures[$sourceKey],
            static fn (float $ts): bool => $ts >= $cutoff
        ));

        if ($kept === []) {
            unset($this->failures[$sourceKey]);
        } else {
            $this->failures[$sourceKey] = $kept;
        }
    }
}
