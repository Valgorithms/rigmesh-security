<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

/**
 * Sliding-window authentication failure rate limiter to block pairing/handshake brute force.
 */
final class AuthRateLimiter
{
    public const int DEFAULT_MAX_TRACKED_KEYS = 4_096;

    /** @var array<string, list<float>> */
    private array $failures = [];

    private int $opsSinceSweep = 0;

    public function __construct(
        private readonly int $maxFailures = 5,
        private readonly float $windowSeconds = 60.0,
        private readonly int $maxTrackedKeys = self::DEFAULT_MAX_TRACKED_KEYS,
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
        if (++$this->opsSinceSweep >= 64 || count($this->failures) >= $this->maxTrackedKeys) {
            $this->sweepExpired($t);
        } else {
            $this->prune($sourceKey, $t);
        }

        if (!isset($this->failures[$sourceKey]) && $this->maxTrackedKeys > 0 && count($this->failures) >= $this->maxTrackedKeys) {
            $oldestKey = array_key_first($this->failures);
            if ($oldestKey !== null) {
                unset($this->failures[$oldestKey]);
            }
        }

        $this->failures[$sourceKey][] = $t;
    }

    public function recordSuccess(string $sourceKey): void
    {
        unset($this->failures[$sourceKey]);
    }

    public function trackedKeyCount(): int
    {
        return count($this->failures);
    }

    private function sweepExpired(float $now): void
    {
        $this->opsSinceSweep = 0;
        foreach (array_keys($this->failures) as $key) {
            $this->prune((string) $key, $now);
        }
    }

    private function prune(string $sourceKey, float $now): void
    {
        if (!isset($this->failures[$sourceKey])) {
            return;
        }

        $cutoff = $now - $this->windowSeconds;
        $kept = [];
        foreach ($this->failures[$sourceKey] as $ts) {
            if ($ts >= $cutoff) {
                $kept[] = $ts;
            }
        }

        if ($kept === []) {
            unset($this->failures[$sourceKey]);
        } else {
            $this->failures[$sourceKey] = $kept;
        }
    }
}
